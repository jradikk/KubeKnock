// Package hold keeps the connections that wait for an approval, and counts the
// attempts that approvers get to see. Nothing in it ever denies a connection.
package hold

import (
	"context"
	"sync"
	"time"

	"kubeknock/internal/datapath"
	"kubeknock/internal/packet"
	"kubeknock/internal/rules"
)

// Limits bound the memory of held connections.
type Limits struct {
	PerPod, PerNode int
	TCPAge, UDPAge  time.Duration // how long one packet is kept
}

// Table holds the waiting connections of a node.
type Table struct {
	lim  Limits
	now  func() time.Time
	mu   sync.Mutex
	n    int
	pods map[*Pod]struct{}
}

// Pod holds the waiting connections of one pod.
type Pod struct {
	t    *Table
	gone func(*datapath.Connection) bool
	// guarded by Table.mu
	conns  map[flowKey]*held
	closed bool
}

type flowKey struct {
	packet.Flow
	ingress bool
}

type held struct {
	c     *datapath.Connection
	since time.Time // when its newest packet came
}

// NewTable returns an empty table.
func NewTable(l Limits, now func() time.Time) *Table {
	return &Table{lim: l, now: now, pods: map[*Pod]struct{}{}}
}

// Holding reports whether anything waits in this pod.
func (p *Pod) Holding() bool { p.t.mu.Lock(); defer p.t.mu.Unlock(); return len(p.conns) > 0 }

// Len returns the number of held connections.
func (t *Table) Len() int { t.mu.Lock(); defer t.mu.Unlock(); return t.n }

// Pod adds a pod. gone reports that the application has closed its socket.
func (t *Table) Pod(gone func(*datapath.Connection) bool) *Pod {
	p := &Pod{t: t, gone: gone, conns: map[flowKey]*held{}}
	t.mu.Lock()
	t.pods[p] = struct{}{}
	t.mu.Unlock()
	return p
}

// Add holds a connection. ok is false if there is no room: the caller drops the
// packet, which looks the same to the application. repeated is true for another
// packet of a held connection. It replaces the one before, so a connection never
// uses more than one place.
func (p *Pod) Add(c *datapath.Connection) (ok, repeated bool) {
	k := flowKey{c.Flow, c.Ingress}
	t := p.t
	t.mu.Lock()
	h := p.conns[k]
	if h != nil {
		old := h.c
		h.c, h.since = c, t.now()
		t.mu.Unlock()
		_ = old.Decide(datapath.Drop) // it fails only if the pod is gone
		return true, true
	}
	defer t.mu.Unlock()
	if p.closed || len(p.conns) >= t.lim.PerPod || t.n >= t.lim.PerNode {
		return false, false
	}
	p.conns[k] = &held{c, t.now()}
	t.n++
	return true, false
}

// take removes one connection if it still holds this packet. Only who takes a
// connection may decide it.
func (p *Pod) take(c *datapath.Connection) bool {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	k := flowKey{c.Flow, c.Ingress}
	if h := p.conns[k]; h == nil || h.c != c {
		return false
	}
	delete(p.conns, k)
	p.t.n--
	return true
}

func (p *Pod) list(old func(*held) bool) (out []*datapath.Connection) {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	for _, h := range p.conns {
		if old == nil || old(h) {
			out = append(out, h.c)
		}
	}
	return out
}

// Review asks again about every held connection, after rules have changed. Those
// that are still Pending stay. decided is called for the others.
func (p *Pod) Review(decide func(*datapath.Connection) (v datapath.Verdict, decided func())) (released int) {
	for _, c := range p.list(nil) {
		// The answer is found first, because taking a connection that must keep
		// waiting would lose its place.
		if v, decided := decide(c); v != datapath.Pending && p.take(c) {
			_ = c.Decide(v)
			decided()
			released++
		}
	}
	return released
}

// Sweep drops, without a word to the application, packets that are too old or that
// nobody waits for any more. The approval request is not affected.
func (t *Table) Sweep() {
	t.mu.Lock()
	pods := make([]*Pod, 0, len(t.pods))
	for p := range t.pods {
		pods = append(pods, p)
	}
	t.mu.Unlock()
	now := t.now()
	for _, p := range pods {
		old := map[*datapath.Connection]bool{}
		for _, c := range p.list(func(h *held) bool {
			age := t.lim.TCPAge
			if h.c.Protocol == uint8(rules.UDP) {
				age = t.lim.UDPAge
			}
			return now.Sub(h.since) >= age
		}) {
			old[c] = true
		}
		for _, c := range p.list(nil) {
			if (old[c] || p.gone(c)) && p.take(c) {
				_ = c.Decide(datapath.Drop)
			}
		}
	}
}

// Close forgets the pod. The kernel drops the packets when the queues close.
func (p *Pod) Close() {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	if !p.closed {
		p.closed = true
		p.t.n -= len(p.conns)
		p.conns = nil
		delete(p.t.pods, p)
	}
}

const sweepEvery = 2 * time.Second

// Run sweeps until the context ends.
func (t *Table) Run(ctx context.Context) {
	k := time.NewTicker(sweepEvery)
	defer k.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-k.C:
			t.Sweep()
		}
	}
}
