package eventlog

import (
	"net/netip"
	"testing"
	"time"

	"kubeknock/internal/ocsf"
)

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func ev(c ocsf.Case, sport uint16, at time.Duration) *ocsf.Event {
	return &ocsf.Event{Case: c, Time: t0.Add(at), Protocol: 6, Src: ocsf.Endpoint{Addr: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), sport)},
		Dst: ocsf.Endpoint{Addr: netip.MustParseAddrPort("192.0.2.1:443")}}
}

func TestLevels(t *testing.T) {
	for _, tc := range []struct {
		level                    Level
		allowed, denied, observe int // written before any flush, out of 5 each
	}{{All, 5, 1, 1}, {Aggregated, 1, 1, 1}, {OnlyDenied, 0, 1, 1}} {
		got := map[ocsf.Case]int{}
		l := New(tc.level, time.Minute, func(e *ocsf.Event) { got[e.Case]++ })
		for i := range 5 {
			for _, c := range []ocsf.Case{ocsf.Allowed, ocsf.Denied, ocsf.Observed} {
				l.Log(ev(c, uint16(i+1), 0))
			}
		}
		if got[ocsf.Allowed] != tc.allowed || got[ocsf.Denied] != tc.denied || got[ocsf.Observed] != tc.observe {
			t.Errorf("%s: %v", tc.level, got)
		}
	}
}

func TestNothingIsLost(t *testing.T) {
	total := 0
	l := New(Aggregated, time.Minute, func(e *ocsf.Event) { total += max(e.Count, 1) })
	for i := range 10 {
		l.Log(ev(ocsf.Denied, uint16(i+1), time.Duration(i)*time.Second))
	}
	l.Flush(t0.Add(30*time.Second), false)
	if total != 1 {
		t.Fatalf("flushed too early: %d", total)
	}
	l.Flush(t0.Add(time.Minute), false)
	if total != 10 {
		t.Fatalf("summaries add up to %d of 10", total)
	}
	l.Flush(t0.Add(2*time.Minute), false)
	if len(l.flows) != 0 {
		t.Error("a quiet flow was kept")
	}
	l.Log(ev(ocsf.Denied, 1, 3*time.Minute))
	l.Log(ev(ocsf.Denied, 2, 3*time.Minute))
	l.Flush(t0.Add(3*time.Minute), true)
	if total != 12 {
		t.Errorf("shutdown lost events: %d of 12", total)
	}
}
