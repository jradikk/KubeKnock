package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"kubeknock/internal/agent"
	"kubeknock/internal/cniapi"
	"kubeknock/internal/cniapi/cnipb"
	"kubeknock/internal/cniinstall"
	"kubeknock/internal/config"
	"kubeknock/internal/datapath"
	"kubeknock/internal/eventlog"
	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/inventory"
	"kubeknock/internal/kube"
	"kubeknock/internal/link"
	"kubeknock/internal/node"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/policy"
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

const (
	// hostRoot is the node's file system, seen through its first process. The pod
	// needs hostPID for the network namespaces anyway, so this saves a mount of /.
	hostRoot    = "/proc/1/root"
	pluginPath  = "/usr/local/bin/cni-plugin" // in our image
	eventBuffer = 8192
	dnsGrace    = 60 * time.Second
	maxStats    = 50_000 // groups of connections that wait to be reported
	policyPoll  = 2 * time.Second
	stuckAfter  = 90 * time.Second // the manager makes a pass at least every 15 s
)

func socketPath() string { return "/run/" + product.Slug() + "/cni.sock" }

// detachedMark tells the agent to leave the node alone. It outlives a restart of
// the node, because only the person who detached can say when to end it.
func detachedMark() string { return hostRoot + "/var/lib/" + product.Slug() + "/detached" }

// cacheFile holds the last rules from the server, for a start without it.
func cacheFile(c *config.Agent) string {
	return filepath.Join(hostRoot, c.Agent.StateDir, "rules")
}

const sweepEvery = 2 * time.Second

func every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}

func failOpen(c *config.Agent) func(string) bool {
	return func(ns string) bool {
		p, ok := c.Defaults.NamespaceFailurePolicy[ns]
		if !ok {
			p = c.Defaults.FailurePolicy
		}
		return p == "open"
	}
}

func detached() bool { _, err := os.Stat(detachedMark()); return err == nil }

var errDetached = errors.New("detached on request")

type env struct{ node, namespace, daemonSet string }

func readEnv() (e env, err error) {
	for k, p := range map[string]*string{"NODE_NAME": &e.node, "POD_NAMESPACE": &e.namespace, "DAEMONSET_NAME": &e.daemonSet} {
		if *p = os.Getenv(k); *p == "" {
			err = errors.Join(err, fmt.Errorf("environment variable %s is not set", k))
		}
	}
	return e, err
}

// installer returns nil if the CNI plugin is switched off.
func installer(ctx context.Context, c *config.Agent, rt *node.Runtime, namespace string) (*cniinstall.Installer, error) {
	if !c.CNI.Enabled {
		return nil, nil
	}
	conf, bin := c.CNI.ConfDir, c.CNI.BinDir
	if conf == "" || bin == "" {
		dc, db, err := rt.CNIDirs(ctx)
		if err != nil {
			return nil, fmt.Errorf("find the CNI directories: %w; set cni.confDir and cni.binDir", err)
		}
		if conf == "" {
			conf = dc
		}
		if bin == "" {
			bin = db
		}
	}
	slog.Info("CNI directories", "configuration", conf, "plugins", bin)
	return &cniinstall.Installer{ConfDir: filepath.Join(hostRoot, conf), BinDir: filepath.Join(hostRoot, bin), Name: product.Slug(), Binary: pluginPath,
		Entry:   map[string]any{"socket": socketPath(), "onAgentUnavailable": c.CNI.OnAgentUnavailable, "neverBlock": []string{"kube-system", namespace}},
		OnState: func(error) {}}, nil
}

func run(ctx context.Context, path string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	e, err := readEnv()
	if err != nil {
		return err
	}
	if detached() {
		return idle(ctx, c.Metrics.Address)
	}
	// Enforcing with rules that cannot be read would be a guess. The rules that are
	// already in the pods stay in place while we fail.
	pol, sum, err := loadPolicy(c.Agent.RulesDir)
	if err != nil {
		return err
	}
	var last atomic.Pointer[link.Snapshot] // from the server
	rc, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	rc.UserAgent = product.Slug() + "-agent/" + product.Version
	client, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	meta, err := metadata.NewForConfig(rc)
	if err != nil {
		return err
	}
	rt, err := node.OpenRuntime(hostRoot, c.CNI.RuntimeSocket, "/proc")
	if err != nil {
		return err
	}
	defer rt.Close()
	att, err := datapath.New(product.Slug(), c.Mask)
	if err != nil {
		return err
	}
	resolvers := c.Cluster.Resolvers
	if len(resolvers) == 0 {
		if resolvers, err = resolversFrom("/etc/resolv.conf"); err != nil {
			return err
		}
	}
	slog.Info("starting", "version", product.Version, "node", e.node, "cluster", c.Cluster.Name, "resolvers", resolvers, "rules", len(pol.Rules))

	m := newMetrics()
	events := newSink(&ocsf.Writer{Product: product.Name, Out: os.Stdout}, m)
	log := eventlog.New(c.Level, c.Logging.AggregationInterval.Duration, events.add)
	inv := inventory.New()
	mesh := node.NewMesh(inv, e.node, c.Mesh.Namespace, c.Mesh.DaemonSet, hostRoot+"/sys/fs/cgroup")
	var held *hold.Table
	var attempts, stats *hold.Attempts
	if c.Server.Address != "" {
		stats = hold.NewAttempts(hold.MaxPending)
		stats.Total = maxStats
	}
	if c.Defaults.OnUnmatched == rules.OnUnmatchedHold {
		held = hold.NewTable(hold.Limits{PerPod: c.Hold.MaxPerPod, PerNode: c.Hold.MaxPerNode, TCPAge: c.Hold.PacketMaxAge.TCP.Duration, UDPAge: c.Hold.PacketMaxAge.UDP.Duration}, time.Now)
		attempts = hold.NewAttempts(hold.MaxPending)
		m.holding(held)
	}
	eng := agent.NewEngine(agent.Settings{Held: held, Attempts: attempts, Stats: stats, Cluster: c.Cluster.Name, AgentMode: c.Agent.Mode, DefaultMode: c.Defaults.Mode, OnUnmatched: c.Defaults.OnUnmatched,
		FailOpen: failOpen(c), Resolvers: resolvers, DNSGrace: dnsGrace, Unenforced: []string{"kube-system", e.namespace}}, inv, log, mesh, m, time.Now)
	eng.SetPolicy(pol)
	m.policy(len(pol.Rules), nil)
	if err := setNodeAddrs(eng); err != nil {
		return err
	}
	src, err := kube.New(client, meta, inv)
	if err != nil {
		return err
	}
	var lastPass atomic.Int64
	var status atomic.Pointer[node.Status]
	mgr := node.NewManager(node.Config{Node: e.node, Inventory: inv, Engine: eng, Attacher: att, Finder: rt,
		Skip:        func(*inventory.Pod) bool { return false },
		Unprotected: func(uid string) bool { return cniapi.TakeUnprotected(hostRoot+socketPath(), uid) },
		Fetch: func(ctx context.Context, ns, name string) (*inventory.Pod, error) {
			return src.FetchPod(ctx, client, ns, name)
		},
		Covered: func(uid string) bool { s := last.Load(); return c.Server.Address == "" || s != nil && s.Pods[uid] },
		OnSync:  func(s node.Status) { lastPass.Store(time.Now().Unix()); status.Store(&s); m.sync(s) }})
	inst, err := installer(ctx, c, rt, e.namespace)
	if err != nil {
		return err
	}
	var syncer *link.Syncer
	if c.Server.Address != "" {
		creds := link.NewCredentials(link.Config{Address: c.Server.Address, CAFile: c.Server.CAFile, TokenFile: c.Server.TokenFile, Cluster: c.Cluster.Name, Role: agentv1.Role_ROLE_NODE_AGENT, Now: time.Now})
		syncer = &link.Syncer{Creds: creds, Interval: c.Sync.Interval.Duration, CacheFile: cacheFile(c),
			Status: func() *agentv1.AgentStatus {
				s := status.Load()
				if s == nil {
					return &agentv1.AgentStatus{Version: product.Version}
				}
				return &agentv1.AgentStatus{Version: product.Version, PodsProtected: uint32(s.Attached), PodsFailed: uint32(s.Failed), RulesRestored: s.Tampered}
			},
			Apply: func(s *link.Snapshot) {
				eng.SetPolicy(s.Policy)
				last.Store(s)
				mgr.Kick()
				m.policy(len(s.Policy.Rules), nil)
				slog.Info("rules loaded", "revision", s.Revision, "rules", len(s.Policy.Rules), "modes", len(s.Policy.Modes))
			},
			Connected: func(up bool) { m.server(up, creds.Expires()) }, Attempts: attempts, Stats: stats}
		if found, err := syncer.LoadCache(); err != nil {
			slog.Error("the saved rules cannot be read", "error", err)
		} else if !found {
			slog.Warn("no saved rules; the default mode applies until the server answers", "mode", c.Defaults.Mode)
		}
	}

	// Everything below ends with this context. The first failure stops the agent,
	// and the kubelet starts it again.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	start := func(what string, fn func() error) {
		wg.Go(func() {
			if err := fn(); err != nil && ctx.Err() == nil {
				cancel(fmt.Errorf("%s: %w", what, err))
			}
		})
	}
	healthy := func() bool { return time.Since(time.Unix(lastPass.Load(), 0)) < stuckAfter }
	start("metrics", func() error { return serveHTTP(ctx, c.Metrics.Address, m, healthy) })
	start("events", func() error { return events.run(ctx, log, c.Logging.AggregationInterval.Duration) })
	start("detach", func() error {
		for t := time.NewTicker(time.Second); ; {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				if detached() {
					return errDetached
				}
			}
		}
	})
	if syncer != nil { // before the inventory, so that the rules are there when pods are attached
		start("server", func() error { syncer.Run(ctx); return nil })
	}
	if held != nil {
		start("held connections", func() error { every(ctx, sweepEvery, held.Sweep); return nil })
	}
	uninstalled := watchUninstall(ctx, client, e)
	ready := make(chan struct{})
	start("inventory", func() error { return src.Run(ctx, func() { close(ready) }) })
	select {
	case <-ready:
		start("pods", func() error { mgr.Run(ctx); return nil })
		start("CNI socket", func() error {
			l, err := cniapi.Listen(hostRoot + socketPath())
			if err != nil {
				return err
			}
			return cniapi.Serve(ctx, l, func(ctx context.Context, r *cnipb.AddRequest, fd int) error {
				return mgr.Added(ctx, r.PodUid, r.PodNamespace, r.PodName, fd)
			})
		})
		if inst != nil {
			inst.OnState = m.cni
			start("CNI installer", func() error { return inst.Run(ctx) })
		}
		start("rule files", func() error { return watchPolicy(ctx, c.Agent.RulesDir, sum, eng, mgr, m) })
	case <-ctx.Done():
	}
	<-ctx.Done()
	wg.Wait()
	uninstall := uninstalled()
	detachAll := uninstall || errors.Is(context.Cause(ctx), errDetached)
	slog.Info("stopping", "uninstall", uninstall, "detach", detachAll)
	err = mgr.Stop(detachAll)
	if detachAll {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err = errors.Join(err, cleanNode(cctx, rt, att, inst))
	}
	if uninstall {
		err = errors.Join(err, link.RemoveCache(cacheFile(c)), os.RemoveAll(filepath.Dir(detachedMark())))
	}
	events.close(log)
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		err = errors.Join(cause, err)
	}
	return err
}

// idle does nothing but say so, until somebody runs "attach".
func idle(ctx context.Context, addr string) error {
	const msg = "this node is NOT protected: it was detached on request; run \"agent attach\" to protect it again"
	slog.Error(msg)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := newMetrics()
	m.detached.Set(1)
	errc := make(chan error, 1)
	go func() { errc <- serveHTTP(ctx, addr, m, func() bool { return true }) }()
	poll, remind := time.NewTicker(time.Second), time.NewTicker(10*time.Minute)
	defer poll.Stop()
	defer remind.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case <-remind.C:
			slog.Error(msg)
		case <-poll.C:
			if !detached() {
				slog.Info("attached again; restarting")
				return nil
			}
		}
	}
}

func attach() error {
	if err := os.Remove(detachedMark()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	slog.Warn("the agent protects this node again")
	return nil
}

// detach is the break-glass command. It works without the API and the server.
func detach(ctx context.Context, path string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	rt, err := node.OpenRuntime(hostRoot, c.CNI.RuntimeSocket, "/proc")
	if err != nil {
		return err
	}
	defer rt.Close()
	att, err := datapath.New(product.Slug(), c.Mask)
	if err != nil {
		return err
	}
	inst, err := installer(ctx, c, rt, "")
	if err != nil {
		slog.Warn("the CNI entry stays", "error", err)
	}
	slog.Warn("removing all rules from this node on request")
	// First tell a running agent, or it would restore what we remove.
	if err := os.MkdirAll(filepath.Dir(detachedMark()), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(detachedMark(), nil, 0o600); err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	return cleanNode(ctx, rt, att, inst)
}

// cleanNode removes everything that we may have left on the node, also from pods
// that this process never attached to.
func cleanNode(ctx context.Context, rt *node.Runtime, att *datapath.NFTables, inst *cniinstall.Installer) (err error) {
	if inst != nil {
		err = inst.Uninstall() // first, so that no new pod gets rules
	}
	boxes, e := rt.Sandboxes(ctx)
	err = errors.Join(err, e)
	n := 0
	for uid, box := range boxes {
		fd, e := rt.OpenNetNS(ctx, box)
		if e != nil {
			err = errors.Join(err, fmt.Errorf("pod %s: %w", uid, e))
			continue
		}
		if own, e := sameNamespace(fd, "/proc/1/ns/net"); e != nil || own {
			err = errors.Join(err, e) // a hostNetwork pod: never touch the node itself
		} else if e := att.RemoveRules(fd); e != nil {
			err = errors.Join(err, fmt.Errorf("pod %s: %w", uid, e))
		} else {
			n++
		}
		_ = unix.Close(fd)
	}
	err = errors.Join(err, os.RemoveAll(filepath.Dir(hostRoot+socketPath())))
	slog.Info("rules removed", "pods", n)
	return err
}

func sameNamespace(fd int, path string) (bool, error) {
	var a, b unix.Stat_t
	if err := errors.Join(unix.Fstat(fd, &a), unix.Stat(path, &b)); err != nil {
		return false, err
	}
	return a.Ino == b.Ino && a.Dev == b.Dev, nil
}

// watchUninstall watches our own DaemonSet. When the agent is told to stop, this
// is the difference between a restart, where the rules must stay, and an uninstall.
func watchUninstall(ctx context.Context, client kubernetes.Interface, e env) func() bool {
	var gone atomic.Bool
	f := informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithNamespace(e.namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + e.daemonSet }))
	set := func(o any) {
		if m, ok := o.(metav1.Object); ok {
			gone.Store(m.GetDeletionTimestamp() != nil)
		}
	}
	_, err := f.Apps().V1().DaemonSets().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: set, UpdateFunc: func(_, o any) { set(o) }, DeleteFunc: func(any) { gone.Store(true) }})
	if err != nil {
		slog.Error("an uninstall will not be noticed", "error", err)
	}
	f.Start(ctx.Done())
	return gone.Load
}

func setNodeAddrs(eng *agent.Engine) error {
	l, err := net.InterfaceAddrs() // of the node, because the agent uses its network
	if err != nil {
		return err
	}
	var out []netip.Addr
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			out = append(out, p.Addr().Unmap())
		}
	}
	eng.SetNodeAddrs(out)
	return nil
}

func resolversFrom(path string) (out []netip.Addr, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if w := strings.Fields(s.Text()); len(w) > 1 && w[0] == "nameserver" {
			if a, err := netip.ParseAddr(w[1]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no DNS server in %s; set cluster.resolvers", path)
	}
	return out, nil
}

// loadPolicy also returns a checksum of the files, to notice changes cheaply.
func loadPolicy(dir string) (*policy.Policy, [32]byte, error) {
	if dir == "" {
		return &policy.Policy{}, [32]byte{}, nil
	}
	sum, err := checksum(dir)
	if err != nil {
		return nil, sum, err
	}
	p, err := policy.LoadDir(dir)
	return p, sum, err
}

func checksum(dir string) (sum [32]byte, err error) {
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return sum, nil
	}
	h := sha256.New()
	for _, e := range es {
		if x := filepath.Ext(e.Name()); x != ".yaml" && x != ".yml" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return sum, err
		}
		fmt.Fprintf(h, "%s %d\n", e.Name(), len(b))
		h.Write(b)
	}
	return [32]byte(h.Sum(nil)), err
}

func watchPolicy(ctx context.Context, dir string, last [32]byte, eng *agent.Engine, mgr *node.Manager, m *metrics) error {
	t := time.NewTicker(policyPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := setNodeAddrs(eng); err != nil {
			slog.Warn("addresses of the node", "error", err)
		}
		if dir == "" {
			continue
		}
		sum, err := checksum(dir)
		if err == nil && sum == last {
			continue
		}
		var p *policy.Policy
		if err == nil {
			p, err = policy.LoadDir(dir)
		}
		last = sum
		if err != nil {
			m.policy(0, err)
			slog.Error("the new rules are invalid; the old ones stay in force", "error", err)
			continue
		}
		eng.SetPolicy(p)
		mgr.Kick()
		m.policy(len(p.Rules), nil)
		slog.Info("rules loaded", "rules", len(p.Rules), "modes", len(p.Modes))
	}
}

func serveHTTP(ctx context.Context, addr string, m *metrics, healthy func() bool) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !healthy() {
			http.Error(w, "the pods of this node were not checked recently", http.StatusServiceUnavailable)
		}
	})
	s := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	defer context.AfterFunc(ctx, func() { _ = s.Close() })()
	if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

var _ agent.Recorder = (*metrics)(nil)
