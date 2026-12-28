package node

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"kubeknock/internal/agent"
	"kubeknock/internal/datapath"
	"kubeknock/internal/eventlog"
	"kubeknock/internal/inventory"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

type fakePod struct {
	mu       sync.Mutex
	mode     datapath.Mode
	sets     int
	intact   bool
	closed   bool
	detached bool
}

func (f *fakePod) SetMode(m datapath.Mode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode, f.intact = m, true
	f.sets++
	return nil
}
func (f *fakePod) SocketCgroup(uint8, netip.AddrPort, netip.AddrPort) (uint64, bool) { return 0, false }
func (*fakePod) NetNS() uint64                                                       { return 7 }
func (f *fakePod) Addrs() []netip.Addr                                               { return nil }
func (f *fakePod) Queues() (waiting, dropped uint64, err error)                      { return 0, 0, nil }
func (f *fakePod) Intact() (bool, error)                                             { f.mu.Lock(); defer f.mu.Unlock(); return f.intact, nil }
func (f *fakePod) Close() error                                                      { f.closed = true; return nil }
func (f *fakePod) Detach() error                                                     { f.detached = true; return nil }

// fakeNode is an attacher and a finder. A temporary file stands for a namespace.
type fakeNode struct {
	dir   string
	boxes map[string]string
	pods  []*fakePod
	fail  bool
	wiped int // calls of RemoveRules
}

func (n *fakeNode) Attach(_ int, m datapath.Mode, _ datapath.Handler) (datapath.Pod, error) {
	if n.fail {
		return nil, errors.New("no")
	}
	p := &fakePod{mode: m, intact: true}
	n.pods = append(n.pods, p)
	return p, nil
}
func (n *fakeNode) RemoveRules(int) error {
	n.wiped++
	if n.fail {
		return errors.New("no")
	}
	return nil
}
func (n *fakeNode) Sandboxes(context.Context) (map[string]string, error) { return n.boxes, nil }
func (n *fakeNode) OpenNetNS(_ context.Context, box string) (int, error) {
	if box == "ending" {
		n.boxes = map[string]string{}
		return -1, unix.ENOENT
	}
	return unix.Open(filepath.Join(n.dir, box), unix.O_CREAT|unix.O_RDONLY|unix.O_CLOEXEC, 0o600)
}

type nop struct{}

func (nop) Decision(rules.Action, rules.Action, time.Duration) {}
func (nop) Present() bool                                      { return false }
func (nop) Owns(uint64) (bool, bool)                           { return false, true }
func (nop) Lookup(uint64) bool                                 { return false }

type fixture struct {
	*Manager
	n      *fakeNode
	inv    *inventory.Store
	eng    *agent.Engine
	st     Status
	missed map[string]bool
	remote *inventory.Pod
	covers func(string) bool
}

func setup(t *testing.T) *fixture {
	f := &fixture{n: &fakeNode{dir: t.TempDir(), boxes: map[string]string{}}, inv: inventory.New(), missed: map[string]bool{}}
	f.eng = agent.NewEngine(agent.Settings{DefaultMode: rules.Permissive}, f.inv, eventlog.New(eventlog.All, time.Minute, func(*ocsf.Event) {}), nop{}, nop{}, time.Now)
	f.Manager = NewManager(Config{Node: "n1", Inventory: f.inv, Engine: f.eng, Attacher: f.n, Finder: f.n, OnSync: func(s Status) { f.st = s },
		Skip:        func(p *inventory.Pod) bool { return p.Namespace == "skipped" },
		Covered:     func(uid string) bool { return f.covers == nil || f.covers(uid) },
		Unprotected: func(uid string) bool { m := f.missed[uid]; delete(f.missed, uid); return m },
		Fetch: func(context.Context, string, string) (*inventory.Pod, error) {
			if f.remote == nil {
				return nil, errors.New("API is down")
			}
			return f.remote, nil
		}})
	return f
}

func pod(uid, ns, node string) *inventory.Pod {
	return &inventory.Pod{UID: uid, Namespace: ns, Name: uid, Node: node}
}

func TestPass(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	host := pod("host", "a", "n1")
	host.HostNetwork = true
	for _, p := range []*inventory.Pod{pod("one", "a", "n1"), pod("other-node", "a", "n2"), pod("s", "skipped", "n1"), pod("starting", "a", "n1"), host} {
		f.inv.SetPod(p)
		if p.UID != "starting" {
			f.n.boxes[p.UID] = "box-" + p.UID
		}
	}
	f.pass(ctx)
	if f.st != (Status{Attached: 1}) {
		t.Fatalf("status %+v", f.st)
	}
	one := f.n.pods[0]
	f.pass(ctx)
	if len(f.n.pods) != 1 || one.sets != 0 {
		t.Error("nothing changed, but the pod was touched")
	}

	f.eng.SetPolicy(&policy.Policy{Modes: []policy.ModeSetting{{Namespace: "a", Mode: rules.Restrictive}}})
	f.pass(ctx)
	if !one.mode.Enforce {
		t.Error("the new mode was not applied")
	}

	one.intact = false
	f.pods["one"].checked = time.Time{}
	f.pass(ctx)
	if !one.intact || f.st.Tampered != 1 {
		t.Errorf("removed rules were not restored: %+v", f.st)
	}

	f.n.boxes["starting"] = "box-starting" // started without the CNI plugin
	f.pass(ctx)
	if f.st.Late != 1 || f.st.Attached != 2 {
		t.Errorf("status %+v", f.st)
	}

	f.n.boxes["one"] = "box-new" // the sandbox was recreated
	f.pass(ctx)
	if !one.closed || len(f.n.pods) != 3 || !f.n.pods[2].mode.Enforce {
		t.Error("the new sandbox is not protected")
	}

	f.inv.DeletePod("one")
	f.pods["one"].since = time.Time{}
	f.pass(ctx)
	if f.pods["one"] == nil {
		t.Error("a pod that still runs was released")
	}
	delete(f.n.boxes, "one")
	f.pass(ctx)
	if f.pods["one"] != nil || !f.n.pods[2].closed {
		t.Error("a pod that is gone was kept")
	}
	if err := f.Stop(true); err != nil || !f.n.pods[1].detached {
		t.Error("not detached", err)
	}
	f.pass(ctx)
	if len(f.pods) != 0 {
		t.Error("attached after the stop")
	}
}

func TestFailuresAreReportedAndRetried(t *testing.T) {
	f := setup(t)
	f.inv.SetPod(pod("one", "a", "n1"))
	f.n.boxes["one"], f.n.fail = "b", true
	f.pass(t.Context())
	if f.st.Failed != 1 {
		t.Errorf("status %+v", f.st)
	}
	f.n.fail, f.missed["one"] = false, true
	f.pass(t.Context())
	if f.st.Failed != 0 || f.st.Attached != 1 || f.st.Late != 1 {
		t.Errorf("status %+v", f.st)
	}
}

func TestAdded(t *testing.T) {
	f := setup(t)
	fd, err := f.n.OpenNetNS(t.Context(), "box-new")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if f.Added(t.Context(), "new", "a", "new", fd) == nil || len(f.pods) != 0 {
		t.Error("a pod that nobody knows must not count as protected")
	}
	f.remote = pod("replaced", "a", "n1")
	if f.Added(t.Context(), "new", "a", "new", fd) == nil {
		t.Error("attached with the labels of another pod")
	}
	f.remote = nil
	time.AfterFunc(50*time.Millisecond, func() { f.inv.SetPod(pod("new", "a", "n1")) })
	if err := f.Added(t.Context(), "new", "a", "new", fd); err != nil || len(f.n.pods) != 1 {
		t.Fatal(err)
	}
	f.n.boxes["new"] = "box-new"
	f.pass(t.Context())
	if len(f.n.pods) != 1 || f.st.Late != 0 {
		t.Errorf("attached twice, or reported as late: %+v", f.st)
	}
	_ = f.Stop(false)
	if f.Added(t.Context(), "new", "a", "new", fd) == nil {
		t.Error("attached after the stop")
	}
}

func TestMeshCgroup(t *testing.T) {
	root := t.TempDir()
	const zt, app = "1111-22", "3333-44"
	id := func(p string) uint64 {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(full, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	proxy := id("kubepods/burstable/pod" + zt + "/container")
	other := id("kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod3333_44.slice/cri-1.scope")
	inv := inventory.New()
	m := NewMesh(inv, "n1", "istio-system", "ztunnel", root)
	add := func(uid, ns, kind string) {
		p := pod(uid, ns, "n1")
		p.Workload = rules.Workload{Kind: kind, Name: "ztunnel"}
		inv.SetPod(p)
	}
	add(app, "default", "DaemonSet")
	if m.Present() || m.Lookup(other) {
		t.Error("a workload in another namespace passed for the proxy")
	}
	add(zt, "istio-system", "DaemonSet")
	if _, sure := m.Owns(proxy); sure {
		t.Error("sure about an unknown group")
	}
	if !m.Present() || !m.Lookup(proxy) || m.Lookup(other) {
		t.Error("the proxy was not recognised")
	}
	if owns, sure := m.Owns(proxy); !owns || !sure {
		t.Error("not remembered")
	}
	if podCgroup(root, app) == "" {
		t.Error("the systemd layout was not found")
	}
}

func TestRuntimeInfo(t *testing.T) {
	c, b, err := cniDirs(map[string]string{"cniconfig": `{"PluginConfDir":"/c","PluginDirs":["/b","/x"]}`})
	if err != nil || c != "/c" || b != "/b" {
		t.Error(c, b, err)
	}
	if _, _, err := cniDirs(nil); err == nil {
		t.Error("no error without information")
	}
	if pid, err := sandboxPID(map[string]string{"info": `{"pid":42}`}); err != nil || pid != 42 {
		t.Error(pid, err)
	}
	if _, err := sandboxPID(map[string]string{"info": `{"pid":0}`}); err == nil {
		t.Error("no error for a stopped sandbox")
	}
}

func TestAddedWaitsForRules(t *testing.T) {
	f := setup(t)
	fd, err := f.n.OpenNetNS(t.Context(), "box")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	f.inv.SetPod(pod("a", "x", "n1"))
	for _, d := range []time.Duration{200 * time.Millisecond, time.Hour} {
		start := time.Now()
		f.covers = func(string) bool {
			if len(f.n.pods) == 0 {
				t.Error("waiting before the pod is protected")
			}
			return time.Since(start) > d
		}
		if err := f.Added(t.Context(), "a", "x", "a", fd); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < min(d, ruleWait) || took > ruleWait+time.Second {
			t.Errorf("waited %s for rules that come after %s", took, d)
		}
	}
}

func TestAPodThatEndsIsNoFailure(t *testing.T) {
	f := setup(t)
	f.inv.SetPod(pod("job", "a", "n1"))
	f.n.boxes["job"] = "ending"
	f.pass(t.Context())
	if f.st != (Status{}) {
		t.Errorf("status %+v", f.st)
	}
}

// TestUnmanaged follows a pod that nobody asked to protect, until somebody does, and
// back again.
func TestUnmanaged(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	set := func(unmanaged, restrictive bool) {
		p := pod("a", "x", "n1")
		p.Unmanaged, p.Restrictive = unmanaged, restrictive
		f.inv.SetPod(p)
		f.pass(ctx)
	}
	f.n.boxes["a"], f.missed["a"], f.n.fail = "box", true, true
	set(true, false)
	set(true, false)
	f.n.fail = false
	set(true, false)
	set(true, false)
	if len(f.n.pods) != 0 || f.n.wiped != 3 || f.st != (Status{}) {
		t.Fatalf("attached %d, old rules removed %d times (twice in vain), status %+v", len(f.n.pods), f.n.wiped, f.st)
	}
	if err := f.Added(ctx, "a", "x", "a", -1); err != nil || len(f.n.pods) != 0 {
		t.Error("a new pod was touched: ", err)
	}
	set(false, true) // the pod is not late: nobody had asked before
	if f.st != (Status{Attached: 1}) || !f.n.pods[0].mode.Enforce {
		t.Fatalf("status %+v", f.st)
	}
	set(false, false)
	if f.n.pods[0].mode.Enforce {
		t.Error("still strict without the label")
	}
	set(true, false)
	if f.st != (Status{}) || !f.n.pods[0].detached {
		t.Errorf("the rules are still there: %+v", f.st)
	}
	set(false, false)
	if f.st != (Status{Attached: 1}) || len(f.n.pods) != 2 {
		t.Errorf("not attached again: %+v", f.st)
	}
}
