package datapath

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"kubeknock/internal/nfq"
	"kubeknock/internal/packet"
	"kubeknock/internal/sockdiag"
)

const (
	queueLen    = 4096
	headerBytes = 128 // enough for the IP, extension and transport headers
	recvBuffer  = 1 << 20
	maxExisting = 65536
	hookInput   = 1
)

// Go cannot end the main thread of a process. If work in a pod's namespace ran on it,
// the main thread would stay there, and "/proc/self" would describe that pod from then
// on. So the main goroutine keeps this thread for itself: calling this from init locks it.
func init() { runtime.LockOSThread() }

// home is the network namespace that this process started in: that of the node for the
// agent, and that of the pod for a sidecar.
var home = func() (st unix.Stat_t) {
	if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
		panic("cannot tell our own network namespace: " + err.Error())
	}
	return st
}()

// NFTables attaches with nftables and NFQUEUE.
type NFTables struct {
	table string
	marks marks
	own   bool // attach only to our own namespace, and otherwise never to it
}

// New returns an attacher for pods that uses this table name and conntrack mark mask.
// It refuses the namespace of this process, which is that of the node.
func New(table string, mask uint32) (*NFTables, error) {
	m, err := newMarks(mask)
	return &NFTables{table, m, false}, err
}

// NewOwn is like New, for a sidecar: it attaches to nothing but its own namespace.
func NewOwn(table string, mask uint32) (*NFTables, error) {
	m, err := newMarks(mask)
	return &NFTables{table, m, true}, err
}

// check keeps an agent away from the network of the node, whatever went wrong before.
func (a *NFTables) check(nsFD int) error {
	switch own, err := isOwn(nsFD); {
	case err != nil:
		return err
	case own && !a.own:
		return errors.New("refused: this is the network namespace of the node, not of a pod")
	case !own && a.own:
		return errors.New("refused: this is not the network namespace of this pod")
	}
	return nil
}

type pod struct {
	a     *NFTables
	h     Handler
	ns    int // our own descriptor of the namespace
	nl    *nftables.Conn
	queue *nfq.Conn
	diag  *sockdiag.Conn
	devs  []net.Interface

	mu       sync.Mutex // guards everything below
	closed   bool
	mode     Mode
	failOpen *bool // of the connection queues; nil if a change failed halfway
	addrs    []netip.Addr
	xdp      []int
	existing map[packet.Flow]struct{}
	done     chan struct{}
}

// InNamespace runs fn on a thread that has entered the network namespace. The
// thread ends with the call, so no other goroutine can run in that namespace.
func InNamespace(nsFD int, fn func() error) error {
	if own, err := isOwn(nsFD); err != nil {
		return err
	} else if own { // a sidecar, which may not change namespaces
		return fn()
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Setns(nsFD, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("enter network namespace: %w", err)
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// isOwn reports whether the descriptor is the network namespace of this process.
func isOwn(nsFD int) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(nsFD, &st); err != nil {
		return false, fmt.Errorf("network namespace: %w", err)
	}
	return st.Ino == home.Ino && st.Dev == home.Dev, nil
}

// Attach implements Attacher.
func (a *NFTables) Attach(nsFD int, m Mode, h Handler) (Pod, error) {
	if err := a.check(nsFD); err != nil {
		return nil, err
	}
	ns, err := unix.FcntlInt(uintptr(nsFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	p := &pod{a: a, h: h, ns: ns, existing: map[packet.Flow]struct{}{}, done: make(chan struct{})}
	if err := InNamespace(ns, p.open); err != nil {
		p.release()
		return nil, err
	}
	go func() {
		defer close(p.done)
		if err := p.queue.Run(p.packet, h.Error); err != nil && !p.isClosed() {
			h.Error(fmt.Errorf("read queue: %w", err))
		}
	}()
	// The rules must not be active before someone reads the queues.
	if err := p.SetMode(m); err != nil {
		p.Close()
		return nil, err
	}
	// List existing connections after loading the rules: whatever started in
	// between has been checked, and listing it as well does no harm.
	if err := p.findExisting(); err != nil {
		h.Error(fmt.Errorf("list existing connections: %w", err))
	}
	return p, nil
}

func (p *pod) open() (err error) {
	opts := []nftables.ConnOption{nftables.AsLasting()}
	if !p.a.own {
		opts = append(opts, nftables.WithNetNSFd(p.ns))
	}
	if p.nl, err = nftables.New(opts...); err != nil {
		return err
	}
	if p.diag, err = sockdiag.Open(); err != nil {
		return err
	}
	if err = p.readInterfaces(); err != nil {
		return err
	}
	var qs []nfq.Config
	for _, first := range []uint16{queueOut, queueIn} {
		for i := range uint16(fanout) {
			qs = append(qs, nfq.Config{Queue: first + i, MaxLen: queueLen, CopyRange: headerBytes, Flags: nfq.FlagConntrack | nfq.FlagGSO})
		}
	}
	// Losing a DNS answer only hides a name, so that queue never blocks a reply.
	qs = append(qs, nfq.Config{Queue: queueDNS, MaxLen: queueLen, CopyRange: 0xffff, Flags: nfq.FlagGSO | nfq.FlagFailOpen})
	p.queue, err = nfq.Open(recvBuffer, qs...)
	return err
}

// readInterfaces must run inside the namespace.
func (p *pod) readInterfaces() error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	var devs []net.Interface
	var addrs []netip.Addr
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			devs = append(devs, i)
		}
		as, err := i.Addrs()
		if err != nil {
			return err
		}
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					addrs = append(addrs, ip.Unmap())
				}
			}
		}
	}
	p.mu.Lock()
	p.devs, p.addrs = devs, addrs
	p.mu.Unlock()
	return nil
}

func (p *pod) isClosed() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.closed }

// NetNS implements Pod.
func (p *pod) NetNS() uint64 {
	var st unix.Stat_t
	if unix.Fstat(p.ns, &st) != nil {
		return 0
	}
	return st.Ino
}

func (p *pod) Addrs() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addrs
}

// SetMode implements Pod.
func (p *pod) SetMode(m Mode) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	var names []string
	for _, d := range p.devs {
		names = append(names, d.Name)
	}
	// The rules let packets pass when nobody reads the queues, and the queues do the
	// same when they are full. The stricter setting always comes first.
	loose := !m.Enforce || m.FailOpen
	if !loose {
		if err := p.setFailOpen(false); err != nil {
			return err
		}
	}
	if err := load(p.nl, p.a.table, p.a.marks, m, names); err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	if loose {
		if err := p.setFailOpen(true); err != nil {
			return err
		}
	}
	p.mode = m
	if !m.Enforce {
		closeAll(p.xdp)
		p.xdp = nil
		return nil
	}
	if p.xdp != nil {
		return nil
	}
	return InNamespace(p.ns, func() error {
		for _, d := range p.devs {
			fds, err := reserveXDP(d.Index)
			if errors.Is(err, errQueueTaken) {
				p.h.Error(fmt.Errorf("%s: %w", d.Name, err)) // enforce the rest anyway
				continue
			}
			if err != nil {
				return fmt.Errorf("reserve AF_XDP queues of %s: %w", d.Name, err)
			}
			p.xdp = append(p.xdp, fds...)
		}
		return nil
	})
}

func (p *pod) setFailOpen(on bool) error {
	if p.failOpen != nil && *p.failOpen == on {
		return nil
	}
	p.failOpen = nil
	for _, first := range []uint16{queueOut, queueIn} {
		for i := range uint16(fanout) {
			if err := p.queue.SetFailOpen(first+i, on); err != nil {
				return fmt.Errorf("set queue %d to fail open %v: %w", first+i, on, err)
			}
		}
	}
	p.failOpen = &on
	return nil
}

func (p *pod) findExisting() error {
	list, err := p.diag.Dump(maxExisting)
	if err != nil {
		return err
	}
	listening := map[uint16]bool{}
	for _, e := range list {
		if e.Listening {
			listening[e.Local.Port()] = true
		}
	}
	for _, e := range list {
		if e.Listening || e.Local.Addr().IsLoopback() {
			continue
		}
		f := packet.Flow{Protocol: e.Protocol, Src: e.Local, Dst: e.Remote}
		ingress := e.Protocol == unix.IPPROTO_TCP && listening[e.Local.Port()]
		p.mu.Lock()
		p.existing[f] = struct{}{}
		p.mu.Unlock()
		if ingress {
			f = f.Reverse()
		}
		p.h.Existing(f, ingress)
	}
	return nil
}

// isExisting reports, once per flow, that a packet belongs to a connection from
// before the agent. A SYN never does: it starts a new one with the same address.
func (p *pod) isExisting(i *packet.Info, ingress bool) bool {
	f := i.Flow
	if ingress {
		f = f.Reverse()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.existing[f]
	if ok {
		delete(p.existing, f)
	}
	return ok && !i.SYN
}

func (p *pod) packet(k *nfq.Packet) {
	i, err := packet.Parse(k.Payload)
	if k.Queue == queueDNS {
		if err == nil {
			p.h.DNSReply(i.Src.Addr(), i.Payload)
		}
		p.answer(k.Queue, k.ID, Skip)
		return
	}
	if err != nil {
		v := Skip
		if p.enforcing() {
			v = Drop // what cannot be read cannot be allowed
		}
		p.h.Error(fmt.Errorf("unreadable packet: %w", err))
		p.answer(k.Queue, k.ID, v)
		return
	}
	in := k.Hook == hookInput
	if p.isExisting(&i, in) {
		p.answer(k.Queue, k.ID, Allow)
		return
	}
	queue, id := k.Queue, k.ID
	dev := k.OutDev
	if in {
		dev = k.InDev
	}
	c := &Connection{Flow: i.Flow, SYN: i.SYN, Ingress: in, Loopback: dev == 1, Decide: func(v Verdict) error { return p.set(queue, id, v) }}
	if v := p.h.Connection(c); v != Pending {
		p.answer(queue, id, v)
	}
}

func (p *pod) enforcing() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.mode.Enforce }

func (p *pod) answer(queue uint16, id uint32, v Verdict) {
	if err := p.set(queue, id, v); err != nil && !errors.Is(err, net.ErrClosed) {
		p.h.Error(fmt.Errorf("send verdict: %w", err))
	}
}

func (p *pod) set(queue uint16, id uint32, v Verdict) error {
	m := p.a.marks
	switch v {
	case Allow:
		return p.queue.SetVerdict(queue, id, nfq.Accept, m.allow, m.mask)
	case Deny:
		// The packet goes through the chain again and meets the reject rule.
		return p.queue.SetVerdict(queue, id, nfq.Repeat, m.deny, m.mask)
	case Skip:
		return p.queue.SetVerdict(queue, id, nfq.Accept, 0, 0)
	case Drop:
		return p.queue.SetVerdict(queue, id, nfq.Drop, 0, 0)
	}
	return fmt.Errorf("not a final verdict: %d", v)
}

func (p *pod) SocketCgroup(proto uint8, local, remote netip.AddrPort) (uint64, bool) {
	s, err := p.diag.Lookup(proto, local, remote)
	if err != nil || s == nil {
		return 0, false
	}
	return s.CgroupID, true
}

// Intact compares the number of rules, which finds removed tables, chains and rules.
func (p *pod) Intact() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false, net.ErrClosed
	}
	ts, err := p.nl.ListTables()
	if err != nil {
		return false, err
	}
	want := map[nftables.TableFamily]int{nftables.TableFamilyINet: len(connRules(p.a.marks, p.mode, false)) + len(connRules(p.a.marks, p.mode, true))}
	if p.mode.Enforce && len(p.devs) > 0 {
		want[nftables.TableFamilyNetdev] = len(guardRules()) * len(p.devs)
	}
	for _, t := range ts {
		if t.Name != p.a.table {
			continue
		}
		chains, err := p.nl.ListChainsOfTableFamily(t.Family)
		if err != nil {
			return false, err
		}
		n := 0
		for _, ch := range chains {
			if ch.Table.Name != t.Name || ch.Hooknum == nil {
				continue
			}
			rs, err := p.nl.GetRules(t, ch)
			if err != nil {
				return false, err
			}
			n += len(rs)
		}
		if n != want[t.Family] {
			return false, nil
		}
		delete(want, t.Family)
	}
	return len(want) == 0, nil
}

// Queues implements Pod.
func (p *pod) Queues() (waiting, dropped uint64, err error) {
	var b []byte
	err = InNamespace(p.ns, func() (err error) {
		b, err = os.ReadFile("/proc/thread-self/net/netfilter/nfnetlink_queue")
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	return parseQueues(b)
}

// parseQueues adds up all lines. The columns are: queue, port, waiting, copy mode, copy
// range, dropped because the queue was full, dropped because we read too slowly, last
// packet, and 1.
func parseQueues(b []byte) (waiting, dropped uint64, err error) {
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 7 {
			return 0, 0, fmt.Errorf("unexpected line about a queue: %q", l)
		}
		var n [3]uint64
		for i, c := range []int{2, 5, 6} {
			if n[i], err = strconv.ParseUint(f[c], 10, 64); err != nil {
				return 0, 0, err
			}
		}
		waiting, dropped = waiting+n[0], dropped+n[1]+n[2]
	}
	return waiting, dropped, nil
}

func (p *pod) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	err := p.queue.Close()
	<-p.done
	p.release()
	return err
}

func (p *pod) Detach() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	remove(p.nl, p.a.table)
	err := p.nl.Flush()
	p.mu.Unlock()
	return errors.Join(err, p.Close())
}

// release frees whatever is open. Every one of these keeps the namespace alive.
func (p *pod) release() {
	closeAll(p.xdp)
	p.xdp = nil
	if p.nl != nil {
		_ = p.nl.CloseLasting()
	}
	if p.diag != nil {
		_ = p.diag.Close()
	}
	unix.Close(p.ns)
}

// RemoveRules deletes our tables from a namespace that nobody is attached to.
func (a *NFTables) RemoveRules(nsFD int) error {
	if err := a.check(nsFD); err != nil {
		return err
	}
	c, err := nftables.New(nftables.WithNetNSFd(nsFD))
	if err != nil {
		return err
	}
	remove(c, a.table)
	return c.Flush()
}
