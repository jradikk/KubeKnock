package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"kubeknock/internal/agent"
	"kubeknock/internal/datapath"
	"kubeknock/internal/inventory"
	"kubeknock/internal/policy"
)

// Finder finds the network namespaces of running pods.
type Finder interface {
	Sandboxes(ctx context.Context) (map[string]string, error)
	OpenNetNS(ctx context.Context, sandbox string) (int, error)
}

const (
	settle   = 100 * time.Millisecond // collects a burst of changes into one pass
	resync   = 15 * time.Second
	metaWait = 2 * time.Second
	ruleWait = 2 * time.Second // for the server to send the rules of a new pod
)

// Status describes the pods of the node, for metrics and health.
type Status struct {
	Attached, Failed int
	Tampered         uint64 // times that rules had to be restored
	Late             uint64 // pods that started before they were protected
	Queued           uint64 // packets that wait for a decision, as of the last check
	Dropped          uint64 // packets lost by full queues
}

type attached struct {
	pod     datapath.Pod
	engine  *agent.PodEngine
	ns      uint64
	sandbox string // empty if attached by the CNI plugin and not seen in the runtime yet
	info    *inventory.Pod
	policy  *policy.Policy
	mode    datapath.Mode
	since   time.Time
	checked time.Time
	queued  uint64 // when last checked, like the next one
	dropped uint64
}

// Manager attaches the datapath to every pod of the node.
type Manager struct {
	node   string
	inv    *inventory.Store
	eng    *agent.Engine
	att    datapath.Attacher
	find   Finder
	skip   func(*inventory.Pod) bool
	kick   chan struct{}
	onSync func(Status)
	missed func(uid string) bool
	cover  func(uid string) bool
	fetch  func(ctx context.Context, namespace, name string) (*inventory.Pod, error)

	mu       sync.Mutex // guards everything below and serialises changes to pods
	pods     map[string]*attached
	tampered uint64
	late     uint64
	dropped  uint64
	first    bool // the first pass is done
	stopped  bool
}

// Config holds what a manager works with.
type Config struct {
	Node      string
	Inventory *inventory.Store
	Engine    *agent.Engine
	Attacher  datapath.Attacher
	Finder    Finder
	// Skip excludes pods, for example those that a sidecar protects.
	Skip func(*inventory.Pod) bool
	// Fetch reads a pod that the inventory does not have yet.
	Fetch func(ctx context.Context, namespace, name string) (*inventory.Pod, error)
	// Unprotected reports, once, whether the CNI plugin had to let the pod start
	// without protection.
	Unprotected func(uid string) bool
	// Covered reports whether the rules in force were selected with this pod in mind.
	// nil means that they always are.
	Covered func(uid string) bool
	// OnSync is called after every pass.
	OnSync func(Status)
}

// NewManager returns a manager.
func NewManager(c Config) *Manager {
	return &Manager{node: c.Node, inv: c.Inventory, eng: c.Engine, att: c.Attacher, find: c.Finder, skip: c.Skip, fetch: c.Fetch, onSync: c.OnSync, missed: c.Unprotected, cover: c.Covered, kick: make(chan struct{}, 1), pods: map[string]*attached{}}
}

// Kick asks for a pass soon, for example after the policy changed.
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Run keeps all pods attached until the context ends. The rules stay in place then.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(resync)
	defer t.Stop()
	for {
		changed := m.inv.Changed()
		m.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-m.kick:
		case <-t.C:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(settle):
		}
	}
}

func (m *Manager) pass(ctx context.Context) {
	boxes, err := m.find.Sandboxes(ctx)
	if err != nil {
		slog.Error("cannot list the pods of this node", "error", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	st := Status{}
	want := map[string]*inventory.Pod{}
	for _, p := range m.inv.PodsOnNode(m.node) {
		if !p.HostNetwork && !m.skip(p) {
			want[p.UID] = p
		}
	}
	for uid, a := range m.pods {
		switch {
		case want[uid] != nil:
			m.update(a, want[uid])
		case err == nil && boxes[uid] == "" && time.Since(a.since) > resync:
			// Gone from the API and from the node.
			_ = a.pod.Close()
			a.engine.Close(true)
			delete(m.pods, uid)
		}
	}
	if err != nil {
		m.report(st, len(want))
		return
	}
	for uid, p := range want {
		a, box := m.pods[uid], boxes[uid]
		if box == "" || a != nil && a.sandbox == box {
			continue
		}
		if err := m.attachSandbox(ctx, p, box); err != nil {
			if now, e := m.find.Sandboxes(ctx); e == nil && now[uid] != box {
				continue // it ended in the meantime
			}
			st.Failed++
			slog.Error("the pod is not protected", "pod", p.Namespace+"/"+p.Name, "error", err)
		} else if m.missed(uid) || a == nil && m.first {
			m.late++
			slog.Error("the pod started unprotected; it is protected from now on", "pod", p.Namespace+"/"+p.Name)
		}
	}
	m.first = true
	m.report(st, 0)
}

func (m *Manager) report(st Status, failed int) {
	st.Attached, st.Failed, st.Tampered, st.Late = len(m.pods), max(st.Failed, failed-len(m.pods)), m.tampered, m.late
	st.Dropped = m.dropped
	for _, a := range m.pods {
		st.Queued += a.queued
	}
	m.onSync(st)
}

func (m *Manager) attachSandbox(ctx context.Context, p *inventory.Pod, box string) error {
	fd, err := m.find.OpenNetNS(ctx, box)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return m.attach(p, fd, box)
}

// attach takes over a namespace, unless that is already done.
func (m *Manager) attach(p *inventory.Pod, fd int, box string) error {
	ns, err := nsID(fd)
	if err != nil {
		return err
	}
	if a := m.pods[p.UID]; a != nil {
		if a.ns == ns {
			if box != "" {
				a.sandbox = box
			}
			m.update(a, p)
			return nil
		}
		_ = a.pod.Close() // the sandbox was recreated
		a.engine.Close(false)
		delete(m.pods, p.UID)
	}
	pol := m.eng.Policy()
	e := m.eng.NewPod(p)
	mode := e.Update(p)
	d, err := m.att.Attach(fd, mode, e)
	if err != nil {
		e.Close(false)
		return fmt.Errorf("attach: %w", err)
	}
	e.SetPod(d)
	m.pods[p.UID] = &attached{pod: d, engine: e, ns: ns, sandbox: box, info: p, policy: pol, mode: mode, since: time.Now(), checked: time.Now()}
	slog.Info("attached", "pod", p.Namespace+"/"+p.Name, "enforce", mode.Enforce)
	return nil
}

// update brings an attached pod in line with the inventory and the policy.
func (m *Manager) update(a *attached, p *inventory.Pod) {
	name := p.Namespace + "/" + p.Name
	if pol := m.eng.Policy(); a.info != p || a.policy != pol {
		mode := a.engine.Update(p)
		if mode != a.mode {
			if err := a.pod.SetMode(mode); err != nil {
				slog.Error("cannot change the mode", "pod", name, "error", err)
				return // info and policy stay old, so the next pass tries again
			}
			a.mode = mode
		}
		a.info, a.policy = p, pol
	}
	a.engine.Review()
	if time.Since(a.checked) < resync {
		return
	}
	if queued, dropped, err := a.pod.Queues(); err != nil {
		slog.Warn("cannot read the state of the queues", "pod", name, "error", err)
	} else {
		if dropped > a.dropped {
			m.dropped += dropped - a.dropped
			slog.Warn("packets were lost because too many new connections came at once", "pod", name, "count", dropped-a.dropped)
		}
		a.queued, a.dropped = queued, dropped
	}
	ok, err := a.pod.Intact()
	if err != nil {
		slog.Warn("cannot check the rules", "pod", name, "error", err)
		return
	}
	a.checked = time.Now()
	if ok {
		return
	}
	m.tampered++
	slog.Error("the rules in the pod were changed; restoring them", "pod", name)
	if err := a.pod.SetMode(a.mode); err != nil {
		a.checked = time.Time{}
		slog.Error("cannot restore the rules", "pod", name, "error", err)
	}
}

// Added attaches a pod during its network setup. It returns once the rules are
// loaded, which must happen before the pod's first process starts. It fails if the
// pod cannot be looked up: rules and modes depend on its labels and workload, so
// guessing could leave it less protected without anybody noticing.
func (m *Manager) Added(ctx context.Context, uid, namespace, name string, fd int) error {
	p := m.waitForPod(ctx, uid)
	if p == nil {
		var err error
		if p, err = m.fetch(ctx, namespace, name); err != nil {
			return fmt.Errorf("look up the pod: %w", err)
		}
		if p.UID != uid {
			return errors.New("the pod was replaced")
		}
	}
	if m.skip(p) {
		return nil
	}
	if err := m.attachNew(ctx, p, fd); err != nil {
		return err
	}
	// The pod is protected now, but the server may not have sent its rules yet. Wait
	// a moment, so that its first connections are not refused for that reason.
	for end := time.Now().Add(ruleWait); m.cover != nil && !m.cover(uid) && time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil
}

func (m *Manager) attachNew(ctx context.Context, p *inventory.Pod, fd int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return errors.New("the agent is shutting down")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.attach(p, fd, "")
}

func (m *Manager) waitForPod(ctx context.Context, uid string) *inventory.Pod {
	t := time.NewTimer(metaWait)
	defer t.Stop()
	for {
		changed := m.inv.Changed()
		if p := m.inv.Pod(uid); p != nil {
			return p
		}
		select {
		case <-changed:
		case <-t.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// Stop ends packet handling. With detach it also removes all rules.
func (m *Manager) Stop(detach bool) (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for uid, a := range m.pods {
		if detach {
			err = errors.Join(err, a.pod.Detach())
		} else {
			err = errors.Join(err, a.pod.Close())
		}
		a.engine.Close(false)
		delete(m.pods, uid)
	}
	return err
}
