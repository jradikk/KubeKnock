package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"kubeknock/internal/datapath"
	"kubeknock/internal/hold"
	"kubeknock/internal/inventory"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

// holding returns a fixture that holds, and a function that starts a connection.
func holding(t *testing.T, yaml string) (*fixture, func(*datapath.Connection) chan datapath.Verdict) {
	f := setup(t, rules.Restrictive, yaml)
	f.PodEngine.e.set.OnUnmatched = rules.OnUnmatchedHold
	f.PodEngine.e.set.Held = hold.NewTable(hold.Limits{PerPod: 4, PerNode: 4, TCPAge: time.Minute, UDPAge: time.Minute}, time.Now)
	f.PodEngine.e.set.Attempts = hold.NewAttempts(10)
	f.PodEngine = f.PodEngine.e.NewPod(f.inv.Pod("u"))
	f.SetPod(f.pod)
	return f, func(c *datapath.Connection) chan datapath.Verdict {
		ch := make(chan datapath.Verdict, 1)
		c.Decide = func(v datapath.Verdict) error { ch <- v; return nil }
		if v := f.Connection(c); v != datapath.Pending {
			ch <- v
		}
		return ch
	}
}

func (f *fixture) load(t *testing.T, yaml string) {
	t.Helper()
	p, err := policy.Parse(strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	f.e.SetPolicy(p)
	f.Update(f.inv.Pod("u"))
	f.Review()
}

func waiting(t *testing.T, ch chan datapath.Verdict) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("decided too early: %v", v)
	case <-time.After(30 * time.Millisecond):
	}
}

func verdict(t *testing.T, ch chan datapath.Verdict, want datapath.Verdict) {
	t.Helper()
	select {
	case v := <-ch:
		if v != want {
			t.Fatalf("verdict %v, want %v", v, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no verdict")
	}
}

const rule = `apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata: {name: r}
spec: {scope: {namespace: app}, direction: egress, peer: {cidr: 192.0.2.0/24}, action: ACTION}
`

func TestHeldUntilDecided(t *testing.T) {
	for action, want := range map[string]datapath.Verdict{"allow": datapath.Allow, "deny": datapath.Deny} {
		f, start := holding(t, "")
		a, b := start(tcp("10.42.0.5:1000", "192.0.2.1:443")), start(tcp("10.42.0.5:1001", "198.51.100.1:443"))
		waiting(t, a)
		f.Review() // nothing changed
		waiting(t, a)
		f.load(t, strings.Replace(rule, "ACTION", action, 1))
		verdict(t, a, want)
		waiting(t, b)
		if got := f.e.set.Attempts.Take(10); len(got) != 2 || got[0].Count != 1 {
			t.Errorf("%+v", got)
		}
	}
}

func TestPermissiveReleases(t *testing.T) {
	f, start := holding(t, "")
	a := start(tcp("10.42.0.5:1000", "192.0.2.1:443"))
	waiting(t, a)
	f.load(t, "apiVersion: kubeknock.io/v1alpha1\nkind: ModeSetting\nmetadata: {name: m}\nspec: {namespace: app, mode: permissive}\n")
	verdict(t, a, datapath.Allow)
	verdict(t, start(tcp("10.42.0.5:1001", "192.0.2.1:443")), datapath.Allow) // never holds
}

func TestRetransmissionsAreOneAttempt(t *testing.T) {
	f, start := holding(t, "")
	var last chan datapath.Verdict
	for range 5 {
		n := start(tcp("10.42.0.5:1000", "192.0.2.1:443"))
		if last != nil {
			verdict(t, last, datapath.Drop)
		}
		last = n
	}
	waiting(t, last)
	if got := f.e.set.Attempts.Take(10); len(got) != 1 || got[0].Count != 1 {
		t.Errorf("%+v", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.evs) != 1 {
		t.Errorf("%d events for one held connection", len(f.evs))
	}
}

func TestNoRoomLooksLikeWaiting(t *testing.T) {
	f, start := holding(t, "")
	for i := range uint16(4) {
		waiting(t, start(tcp(netip.AddrPortFrom(netip.MustParseAddr("10.42.0.5"), 1000+i).String(), "192.0.2.1:443")))
	}
	verdict(t, start(tcp("10.42.0.5:2000", "192.0.2.1:443")), datapath.Drop)
	if got := f.e.set.Attempts.Take(10); len(got) != 1 || got[0].Count != 5 {
		t.Errorf("a dropped attempt must be counted: %+v", got)
	}
}

func TestReleasedWhenThePeerBecomesKnown(t *testing.T) {
	f, start := holding(t, strings.NewReplacer("ACTION", "allow", "cidr: 192.0.2.0/24", "namespace: db").Replace(rule))
	a := start(tcp("10.42.0.5:1000", "10.42.0.77:5432"))
	time.Sleep(peerWait + 50*time.Millisecond)
	waiting(t, a)
	f.inv.SetPod(&inventory.Pod{UID: "d", Namespace: "db", Name: "db-0", IPs: []netip.Addr{netip.MustParseAddr("10.42.0.77")}, Workload: rules.Workload{Kind: "StatefulSet", Name: "db"}})
	f.Review()
	verdict(t, a, datapath.Allow)
}

func TestAbandoned(t *testing.T) {
	f, start := holding(t, "")
	out, in := start(tcp("10.42.0.5:1000", "192.0.2.1:443")), start(tcp("192.0.2.9:1000", "10.42.0.5:9000", ingress))
	f.e.set.Held.Sweep()
	waiting(t, out)
	f.pod.cgroup = 0 // no such socket any more
	f.e.set.Held.Sweep()
	verdict(t, out, datapath.Drop)
	waiting(t, in)
	f.PodEngine.Close(true)
	if f.e.set.Held.Len() != 0 || len(f.e.set.Attempts.Take(10)) != 0 {
		t.Error("something is left of a deleted pod")
	}
}
