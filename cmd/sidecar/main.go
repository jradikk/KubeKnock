// Command sidecar is the agent inside a single pod. It has no access to the node or
// the Kubernetes API, so everything it knows about others comes from the server.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"kubeknock/internal/agent"
	"kubeknock/internal/config"
	"kubeknock/internal/datapath"
	"kubeknock/internal/eventlog"
	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/inventory"
	"kubeknock/internal/link"
	"kubeknock/internal/node"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/otlp"
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
	"kubeknock/internal/sidecar"
	"kubeknock/internal/sockdiag"
)

const (
	tokenFile  = "/var/run/secrets/server/token"
	readyFile  = "/run/agent/ready"
	meshFile   = "/run/agent/ambient"
	rulesFile  = "/run/agent/rules" // in memory; gone with the pod
	attachWait = 20 * time.Second
	// rulesWait is how long the application waits for the first answer of the server.
	// After that it starts without rules, as a pod does under an agent on the node.
	rulesWait = 10 * time.Second
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil))) // stdout is for events only
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	err := errors.New("usage: sidecar run|ready|version")
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "run":
			err = run(ctx)
		case "ready":
			_, err = os.Stat(readyFile)
		case "version":
			fmt.Println(product.Name, product.Version)
			return
		}
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type recorder struct{}

func (recorder) Decision(rules.Action, rules.Action, time.Duration) {}

func localAddrs() (out []netip.Addr) {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

func run(ctx context.Context) error {
	// The volume outlives a restart of this container, but its promise does not.
	if err := os.Remove(readyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c, err := config.Parse([]byte(os.Getenv("AGENT_CONFIG")))
	if err != nil {
		return err
	}
	self := inventory.Pod{UID: os.Getenv("POD_UID"), Namespace: os.Getenv("POD_NAMESPACE"), Name: os.Getenv("POD_NAME"), ServiceAccount: os.Getenv("SERVICE_ACCOUNT"),
		Workload: rules.Workload{Kind: "Pod", Name: os.Getenv("POD_NAME")}, ProbePorts: sidecar.ParsePorts(os.Getenv("PROBE_PORTS")), IPs: localAddrs()}
	if self.UID == "" || self.Namespace == "" || self.Name == "" || c.Server.Address == "" {
		return errors.New("POD_UID, POD_NAMESPACE, POD_NAME and a server are required")
	}
	set, err := agent.NewSettings(c, config.Sidecar)
	if err != nil {
		return err
	}
	own := sidecar.NewOwnConns()
	set.Own = own.Is
	diag, err := sockdiag.Open()
	if err != nil {
		return err
	}
	defer diag.Close()
	mesh := &sidecar.Mesh{Listener: sidecar.ListenerOf(func(proto uint8, local, remote netip.AddrPort) (uint64, bool) {
		s, err := diag.Lookup(proto, local, remote)
		if err != nil || s == nil {
			return 0, false
		}
		return s.CgroupID, true
	}, localAddrs)}
	if err := mesh.Detect(meshFile); err != nil {
		return err
	}
	var lost atomic.Uint64
	var out io.Writer = os.Stdout
	export, err := eventlog.Exporter(c.Logging.OTLP.Enabled, otlp.Config{Endpoint: c.Logging.OTLP.Endpoint, CA: []byte(c.Logging.OTLP.CA), Service: product.Slug() + "-sidecar",
		Attributes: map[string]string{"k8s.cluster.name": c.Cluster.Name, "k8s.namespace.name": self.Namespace, "k8s.pod.name": self.Name}, Lost: func() { lost.Add(1) },
		Dial: own.Dial}, &out)
	if err != nil {
		return err
	}
	events := eventlog.NewSink(&ocsf.Writer{Product: product.Name, Out: out}, func() { lost.Add(1) })
	log := eventlog.New(c.Level, c.Logging.AggregationInterval.Duration, events.Add)
	inv := sidecar.NewInventory(self)
	eng := agent.NewEngine(set, inv.Store, log, mesh, recorder{}, time.Now)
	eng.SetNodeAddrs(sidecar.NodeAddrs(os.Getenv("HOST_IPS")))
	att, err := datapath.NewOwn(product.Slug(), c.Mask)
	if err != nil {
		return err
	}
	var status atomic.Pointer[node.Status]
	attached := make(chan struct{})
	isAttached := sync.OnceFunc(func() { close(attached) })
	mgr := node.NewManager(node.Config{Node: sidecar.Node, Inventory: inv.Store, Engine: eng, Attacher: att, Finder: sidecar.Finder{UID: self.UID},
		Skip: func(*inventory.Pod) bool { return false }, Unprotected: func(string) bool { return false },
		OnSync: func(s node.Status) {
			status.Store(&s)
			if s.Attached == 1 {
				isAttached()
			}
		}})
	known := make(chan struct{})
	isKnown := sync.OnceFunc(func() { close(known) })
	creds := link.NewCredentials(link.Config{Address: c.Server.Address, CA: []byte(os.Getenv("SERVER_CA")), TokenFile: tokenFile, Cluster: c.Cluster.Name, Role: agentv1.Role_ROLE_SIDECAR, Now: time.Now,
		Dial: func(ctx context.Context, a string) (net.Conn, error) { return own.Dial(ctx, "tcp", a) }})
	syncer := &link.Syncer{Creds: creds, Interval: c.Sync.Interval.Duration, CacheFile: rulesFile, Attempts: set.Attempts, Stats: set.Stats,
		Status: func() *agentv1.AgentStatus {
			s := status.Load()
			return &agentv1.AgentStatus{Version: product.Version, PodsProtected: uint32(s.Attached), PodsFailed: uint32(s.Failed), RulesRestored: s.Tampered}
		},
		Apply: func(s *link.Snapshot) {
			// The peers come first, so that no rule is used before they are known.
			inv.Apply(s)
			eng.SetPolicy(s.Policy)
			mgr.Kick()
			slog.Info("rules loaded", "revision", s.Revision, "rules", len(s.Policy.Rules), "peers", len(s.Peers), "services", len(s.Services), "known", s.Self != nil)
			if s.Self != nil {
				isKnown()
			}
		},
		Connected: func(up bool) { slog.Info("server", "connected", up) }}
	for _, a := range set.Resolvers {
		syncer.Resolvers = append(syncer.Resolvers, a.String())
	}
	slog.Info("starting", "version", product.Version, "cluster", c.Cluster.Name, "pod", self.Namespace+"/"+self.Name, "resolvers", set.Resolvers, "ambient", mesh.Enabled)

	// After a restart of this container, the application runs already. It must not
	// get the default mode because the server is away.
	if _, err := syncer.LoadCache(); err != nil {
		slog.Error("the saved rules cannot be read", "error", err)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wg.Go(func() { mgr.Run(ctx) })
	wg.Go(func() { _ = events.Run(ctx, log, c.Logging.AggregationInterval.Duration) })
	select {
	case <-attached: // before the first connection, which is our own
	case <-ctx.Done():
		return nil
	case <-time.After(attachWait):
		return errors.New("the pod could not be protected; see the messages above")
	}
	wg.Go(func() { syncer.Run(ctx) })
	if export != nil {
		wg.Go(func() { export.Run(ctx) })
	}
	if set.Held != nil {
		wg.Go(func() { set.Held.Run(ctx) })
	}
	select {
	case <-known:
	case <-ctx.Done():
		return nil
	case <-time.After(rulesWait):
		slog.Warn("the server has not sent the rules of this pod yet; the application starts without them", "mode", c.Defaults.Mode)
	}
	// The mode of the pod is loaded within one pass.
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(filepath.Clean(readyFile), nil, 0o600); err != nil {
		return err
	}
	<-ctx.Done()
	wg.Wait()
	slog.Info("stopping", "events_lost", lost.Load())
	err = mgr.Stop(false) // the rules stay, so that a restart leaves no gap
	events.Close(log)
	if export != nil {
		export.Close()
	}
	return err
}
