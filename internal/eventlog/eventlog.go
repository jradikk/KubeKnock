// Package eventlog limits the volume of connection events: it logs the first of a
// kind at once and the rest as one summary per interval.
package eventlog

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"kubeknock/internal/ocsf"
)

// Level says which events are logged.
type Level string

const (
	All        Level = "all"        // every connection
	Aggregated Level = "aggregated" // the first, then summaries
	OnlyDenied Level = "denied"     // only denied, held and would-be-denied
)

// ParseLevel checks a level from the configuration.
func ParseLevel(s string) (Level, error) {
	switch l := Level(s); l {
	case All, Aggregated, OnlyDenied:
		return l, nil
	}
	return "", fmt.Errorf("unknown logging level %q", s)
}

const maxFlows = 20000

type key struct {
	kind     ocsf.Case
	src, dst netip.Addr
	port     uint16
	protocol uint8
	ingress  bool
	rule     string
	wouldBe  string
	process  string
}

type repeat struct {
	last  *ocsf.Event // the latest that was not logged
	since time.Time
	count int
}

// Logger is safe for concurrent use.
type Logger struct {
	level    Level
	interval time.Duration
	write    func(*ocsf.Event)
	mu       sync.Mutex
	flows    map[key]*repeat
}

// New returns a logger. The owner must call Flush regularly.
func New(l Level, interval time.Duration, write func(*ocsf.Event)) *Logger {
	return &Logger{level: l, interval: interval, write: write, flows: map[key]*repeat{}}
}

// Log records one connection. The caller must not change the event afterwards.
func (l *Logger) Log(e *ocsf.Event) {
	if e.Case == ocsf.Allowed && l.level != Aggregated {
		if l.level == All {
			l.write(e)
		}
		return
	}
	k := key{e.Case, e.Src.Addr.Addr(), e.Dst.Addr.Addr(), e.Dst.Addr.Port(), e.Protocol, e.Ingress, e.RuleID, e.WouldBe, ""}
	if e.Process != nil {
		k.process = e.Process.Path
	}
	l.mu.Lock()
	r := l.flows[k]
	if r != nil {
		r.last, r.count = e, r.count+1
		l.mu.Unlock()
		return
	}
	if len(l.flows) < maxFlows { // when full, log every event rather than lose one
		l.flows[k] = &repeat{since: e.Time}
	}
	l.mu.Unlock()
	l.write(e)
}

// Flush writes a summary for every flow whose interval has passed. all ignores
// the interval, for use at shutdown.
func (l *Logger) Flush(now time.Time, all bool) {
	var out []*ocsf.Event
	l.mu.Lock()
	for k, r := range l.flows {
		if !all && now.Sub(r.since) < l.interval {
			continue
		}
		if r.count == 0 {
			delete(l.flows, k) // quiet for a whole interval: the next one is a first again
			continue
		}
		s := *r.last
		s.Count, s.Start = r.count, r.since
		out = append(out, &s)
		r.last, r.count, r.since = nil, 0, now
	}
	l.mu.Unlock()
	for _, e := range out {
		l.write(e)
	}
}
