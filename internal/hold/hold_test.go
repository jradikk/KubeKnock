package hold

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"kubeknock/internal/datapath"
	"kubeknock/internal/packet"
	"kubeknock/internal/rules"
)

type decisions struct {
	mu  sync.Mutex
	got map[string][]datapath.Verdict
}

func (d *decisions) conn(name string, proto rules.Protocol, port uint16) *datapath.Connection {
	return &datapath.Connection{Flow: packet.Flow{Protocol: uint8(proto), Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), port), Dst: netip.MustParseAddrPort("192.0.2.1:443")},
		Decide: func(v datapath.Verdict) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.got[name] = append(d.got[name], v)
			return nil
		}}
}

func (d *decisions) is(t *testing.T, name string, want ...datapath.Verdict) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if fmt.Sprint(d.got[name]) != fmt.Sprint(want) {
		t.Errorf("%s: verdicts %v, want %v", name, d.got[name], want)
	}
}

func setup() (*Table, *decisions, *time.Time) {
	now := time.Unix(1000, 0)
	return NewTable(Limits{PerPod: 3, PerNode: 5, TCPAge: 180 * time.Second, UDPAge: 30 * time.Second}, func() time.Time { return now }), &decisions{got: map[string][]datapath.Verdict{}}, &now
}

func allowAll(*datapath.Connection) (datapath.Verdict, func()) { return datapath.Allow, func() {} }

func never(*datapath.Connection) bool { return false }

func TestOnePlacePerConnection(t *testing.T) {
	tab, d, _ := setup()
	p := tab.Pod(never)
	if ok, again := p.Add(d.conn("syn1", rules.TCP, 1)); !ok || again {
		t.Fatal(ok, again)
	}
	if ok, again := p.Add(d.conn("syn2", rules.TCP, 1)); !ok || !again {
		t.Fatal(ok, again)
	}
	d.is(t, "syn1", datapath.Drop)
	d.is(t, "syn2")
	in := d.conn("in", rules.TCP, 1)
	in.Ingress = true // the same addresses on the other hook are another connection
	if ok, again := p.Add(in); !ok || again {
		t.Fatal(ok, again)
	}
	if n := p.Review(allowAll); n != 2 || tab.Len() != 0 {
		t.Error(n, tab.Len())
	}
	d.is(t, "syn2", datapath.Allow)
	d.is(t, "in", datapath.Allow)
}

func TestLimits(t *testing.T) {
	tab, d, _ := setup()
	a, b := tab.Pod(never), tab.Pod(never)
	add := func(p *Pod, port uint16) bool { ok, _ := p.Add(d.conn("x", rules.TCP, port)); return ok }
	if !add(a, 1) || !add(a, 2) || !add(a, 3) || add(a, 4) {
		t.Error("limit per pod")
	}
	if !add(a, 3) {
		t.Error("a repeated packet needs no new place")
	}
	if !add(b, 1) || !add(b, 2) || add(b, 3) {
		t.Error("limit per node")
	}
	a.Close()
	a.Close()
	if tab.Len() != 2 || add(a, 1) || !add(b, 3) {
		t.Error("closing a pod must free its places, once")
	}
}

func TestReviewKeepsTheUndecided(t *testing.T) {
	tab, d, _ := setup()
	p := tab.Pod(never)
	p.Add(d.conn("wait", rules.TCP, 1))
	p.Add(d.conn("deny", rules.TCP, 2))
	p.Review(func(c *datapath.Connection) (datapath.Verdict, func()) {
		if c.Src.Port() == 2 {
			return datapath.Deny, func() {}
		}
		return datapath.Pending, nil
	})
	d.is(t, "wait")
	d.is(t, "deny", datapath.Deny)
}

// TestTimeNeverDenies is the promise of the product: whatever time does, the
// application gets no reset.
func TestTimeNeverDenies(t *testing.T) {
	tab, d, now := setup()
	closed := false
	p := tab.Pod(func(c *datapath.Connection) bool { return closed && c.Src.Port() == 3 })
	p.Add(d.conn("tcp", rules.TCP, 1))
	p.Add(d.conn("udp", rules.UDP, 2))
	p.Add(d.conn("closed", rules.TCP, 3))
	*now = now.Add(29 * time.Second)
	tab.Sweep()
	d.is(t, "udp")
	*now = now.Add(time.Second)
	closed = true
	tab.Sweep()
	d.is(t, "udp", datapath.Drop)
	d.is(t, "closed", datapath.Drop)
	d.is(t, "tcp")
	p.Add(d.conn("retry", rules.TCP, 1)) // a new packet starts its own time
	*now = now.Add(179 * time.Second)
	tab.Sweep()
	d.is(t, "retry")
	*now = now.Add(7 * 24 * time.Hour)
	tab.Sweep()
	d.is(t, "retry", datapath.Drop)
	if tab.Len() != 0 {
		t.Error(tab.Len())
	}
}

// TestDecidedOnce lets everything happen at the same time.
func TestDecidedOnce(t *testing.T) {
	d := &decisions{got: map[string][]datapath.Verdict{}}
	tab := NewTable(Limits{PerPod: 100, PerNode: 100, TCPAge: time.Nanosecond, UDPAge: time.Nanosecond}, time.Now)
	p := tab.Pod(never)
	var wg sync.WaitGroup
	const n = 2000
	accepted := make([]bool, n)
	wg.Go(func() {
		for i := range n {
			accepted[i], _ = p.Add(d.conn(fmt.Sprint(i), rules.TCP, uint16(i%50)))
		}
	})
	wg.Go(func() {
		for range 300 {
			tab.Sweep()
		}
	})
	wg.Go(func() {
		for range 300 {
			p.Review(allowAll)
		}
	})
	wg.Wait()
	p.Review(allowAll)
	for i, ok := range accepted {
		if got := len(d.got[fmt.Sprint(i)]); ok && got != 1 || !ok && got != 0 {
			t.Fatalf("connection %d (held %v) got %d verdicts", i, ok, got)
		}
	}
	if tab.Len() != 0 {
		t.Error(tab.Len())
	}
}

func TestPeerSpec(t *testing.T) {
	ip := netip.MustParseAddr("::ffff:192.0.2.7")
	for want, p := range map[string]rules.Peer{
		"service/shop/db":      {Addr: ip, Namespace: "shop", Workload: rules.Workload{Kind: "StatefulSet", Name: "db"}, Services: []rules.ObjectRef{{Namespace: "shop", Name: "db"}}},
		"workload/shop/Pod/x":  {Addr: ip, Namespace: "shop", Workload: rules.Workload{Kind: "Pod", Name: "x"}},
		"host/a_b.example.com": {Addr: ip, Hostnames: []string{"*.com", "a<b.com", "a_b.example.com"}},
		"cidr/198.51.100.7/32": {Addr: netip.MustParseAddr("198.51.100.7"), Hostnames: []string{"*.com", "<img>.example"}}, // never a pattern
		"host/api.example.com": {Addr: ip, Hostnames: []string{"cdn.example.net", "API.example.com."}},
		"cidr/192.0.2.7/32":    {Addr: ip},
		"cidr/2001:db8::1/128": {Addr: netip.MustParseAddr("2001:db8::1")},
	} {
		s := PeerSpecOf(&p)
		if got := PeerName(&s); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
		// The rule that an approver makes from it must cover the same connection.
		r := rules.Rule{ID: "r", Direction: rules.Egress, Peer: s, Action: rules.Allow}
		set, err := rules.Compile([]rules.Rule{r}, &rules.Subject{})
		if err != nil || set.Match(&rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: 1, Peer: p}, time.Now()) == nil {
			t.Errorf("%s: the rule does not match its own peer (%v)", want, err)
		}
	}
}

func conn(host string, port uint16) *rules.Conn {
	return &rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: port, Peer: rules.Peer{Addr: netip.MustParseAddr("192.0.2.1"), Hostnames: []string{host}}}
}

func TestAttempts(t *testing.T) {
	a := NewAttempts(3)
	t0 := time.Unix(1000, 0)
	for i := range 5 {
		a.Add("p1", conn("a.example", 443), nil, t0.Add(time.Duration(i)*time.Second))
	}
	a.Add("p2", conn("a.example", 443), nil, t0)
	<-a.Fresh()
	got := a.Take(10)
	if len(got) != 2 || got[0].Count+got[1].Count != 6 {
		t.Fatalf("%+v", got)
	}
	if len(a.Take(10)) != 0 {
		t.Error("taken twice")
	}
	// Not delivered, and one more attempt meanwhile.
	a.Add("p1", conn("a.example", 443), nil, t0.Add(time.Minute))
	a.Return(got)
	for _, x := range a.Take(10) {
		if x.PodUID == "p1" && (x.Count != 6 || !x.First.Equal(t0) || !x.Last.Equal(t0.Add(time.Minute))) {
			t.Errorf("%+v", x)
		}
	}
	// A port scan ends up in one item.
	for i := range 1000 {
		a.Add("scan", conn("b.example", uint16(i+1)), nil, t0)
	}
	got = a.Take(10)
	total := uint64(0)
	for _, x := range got {
		total += x.Count
	}
	if len(got) != 4 || total != 1000 {
		t.Errorf("%d items with %d attempts", len(got), total)
	}
	a.Return(got)
	if got = a.Take(2); len(got) != 2 {
		t.Error(len(got))
	}
	select {
	case <-a.Fresh():
	default:
		t.Error("the rest must be announced")
	}
	a.Forget("scan")
	if len(a.Take(10)) != 0 || len(a.pods) != 0 {
		t.Error("left after the pod is gone")
	}
}
