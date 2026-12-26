package main

import (
	"bufio"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"kubeknock/internal/nfq"
	"kubeknock/internal/sockdiag"
)

//go:embed egress-guard.nft
var egressGuard string

const (
	mask  = 0x30000000
	allow = 0x10000000
	deny  = 0x20000000
)

type flow struct {
	proto    uint8
	src, dst netip.AddrPort
	syn      bool
}

func parseFlow(b []byte) (f flow, ok bool) {
	var l4 []byte
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		ihl := int(b[0]&15) * 4
		if len(b) < ihl {
			return
		}
		f.proto, l4 = b[9], b[ihl:]
		f.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), 0)
		f.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), 0)
	case len(b) >= 40 && b[0]>>4 == 6:
		f.proto, l4 = b[6], b[40:]
		f.src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), 0)
		f.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[24:40])), 0)
	default:
		return
	}
	if len(l4) < 8 {
		return
	}
	f.src = netip.AddrPortFrom(f.src.Addr(), binary.BigEndian.Uint16(l4))
	f.dst = netip.AddrPortFrom(f.dst.Addr(), binary.BigEndian.Uint16(l4[2:]))
	f.syn = f.proto == 6 && len(l4) > 13 && l4[13]&0x12 == 2
	return f, true
}

func (f flow) String() string {
	n := map[uint8]string{6: "tcp", 17: "udp"}[f.proto]
	return fmt.Sprintf("%s %s->%s", n, f.src, f.dst)
}

type heldPkt struct {
	q    *nfq.Conn
	n    uint16
	id   uint32
	f    flow
	at   time.Time
	hook uint8
	last string
}

type pod struct {
	ns    string
	diag  *sockdiag.Conn
	qs    []*nfq.Conn
	mu    sync.Mutex
	held  map[string]*heldPkt
	count atomic.Uint64
}

var (
	holdPorts, denyPorts = map[uint16]bool{}, map[uint16]bool{}
	quiet, noGiveup      bool
	holdInput            = true
	logMu                sync.Mutex
	pods                 sync.Map
	extraNFT             string
	guard                bool
)

func jlog(kv ...any) {
	m := map[string]any{"t": time.Now().Format("15:04:05.000")}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	logMu.Lock()
	fmt.Println(string(b))
	logMu.Unlock()
}

// other drops transport protocols that rules cannot describe. ICMP stays open.
func other(string) string {
	if !guard {
		return ""
	}
	return "meta l4proto != { tcp, udp, icmp, icmpv6 } counter drop"
}

func ruleset(extra string) string {
	return `
table inet kubeknock {}
delete table inet kubeknock
table inet kubeknock {
  counter q_out {}
  counter fast_out {}
  counter q_in {}
  counter fast_in {}
  chain output {
    type filter hook output priority -140; policy accept;
    ` + extra + `
    ct mark and 0x30000000 == 0x10000000 counter name fast_out accept
    ct mark and 0x30000000 == 0x20000000 ct state related accept
    ct mark and 0x30000000 == 0x20000000 meta l4proto tcp reject with tcp reset
    ct mark and 0x30000000 == 0x20000000 reject with icmpx admin-prohibited
    ct state new meta l4proto { tcp, udp } counter name q_out queue num 100-103
    ` + other("output") + `
  }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established udp sport 53 queue num 110 bypass
    ct mark and 0x30000000 == 0x10000000 counter name fast_in accept
    ct mark and 0x30000000 == 0x20000000 ct state related accept
    ct mark and 0x30000000 == 0x20000000 meta l4proto tcp reject with tcp reset
    ct mark and 0x30000000 == 0x20000000 reject with icmpx admin-prohibited
    ct state new meta l4proto { tcp, udp } counter name q_in queue num 104-107
    ` + other("input") + `
  }
}
`
}

// inNetns runs fn on a thread that has entered the namespace.
func inNetns(path string, fn func() error) error {
	if path == "" {
		return fn()
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			err = unix.Setns(fd, unix.CLONE_NEWNET)
			unix.Close(fd)
		}
		if err == nil {
			err = fn()
		}
		errc <- err
	}()
	return <-errc
}

func attach(ns string) (*pod, error) {
	p := &pod{ns: ns, held: map[string]*heldPkt{}}
	err := inNetns(ns, func() (err error) {
		if p.diag, err = sockdiag.Open(); err != nil {
			return err
		}
		for _, n := range []uint16{100, 101, 102, 103, 104, 105, 106, 107, 110} {
			cr := uint32(128)
			if n == 110 {
				cr = 0xffff
			}
			q, err := nfq.Open(4<<20, nfq.Config{Queue: n, MaxLen: 4096, CopyRange: cr,
				Flags: nfq.FlagConntrack | nfq.FlagUIDGID | nfq.FlagGSO})
			if err != nil {
				return err
			}
			p.qs = append(p.qs, q)
			go q.Run(func(pk *nfq.Packet) { p.handle(q, pk) }, func(err error) { jlog("ev", "nfq_error", "err", err.Error()) })
		}
		c := exec.Command("nft", "-f", "-") // a child inherits this thread's namespace
		c.Stdin = strings.NewReader(ruleset(extraNFT))
		if out, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %v: %s", err, out)
		}
		return nil
	})
	if err == nil && guard {
		err = inNetns(ns, func() error {
			c := exec.Command("nft", "-f", "-")
			c.Stdin = strings.NewReader(egressGuard)
			if out, err := c.CombinedOutput(); err != nil {
				return fmt.Errorf("guard: %v: %s", err, out)
			}
			n, err := xdpReserve("eth0")
			jlog("ev", "xdp_queues_reserved", "n", n, "err", fmt.Sprint(err))
			return err
		})
	}
	if err != nil {
		p.close()
		return nil, err
	}
	pods.Store(ns, p)
	go p.watch()
	return p, nil
}

func (p *pod) close() {
	for _, q := range p.qs {
		q.Close()
	}
}

func (p *pod) handle(q *nfq.Conn, pk *nfq.Packet) {
	p.count.Add(1)
	if pk.Queue == 110 {
		q.SetVerdict(pk.Queue, pk.ID, nfq.Accept, 0, 0)
		jlog("ev", "dns_reply", "bytes", len(pk.Payload))
		return
	}
	f, ok := parseFlow(pk.Payload)
	if !ok {
		q.SetVerdict(pk.Queue, pk.ID, nfq.Accept, 0, 0)
		return
	}
	act := "allow"
	if (holdInput || pk.Hook == 3) && holdPorts[f.dst.Port()] {
		act = "hold"
	} else if denyPorts[f.dst.Port()] {
		act = "deny"
	}
	switch act {
	case "allow":
		q.SetVerdict(pk.Queue, pk.ID, nfq.Accept, allow, mask)
	case "deny":
		q.SetVerdict(pk.Queue, pk.ID, nfq.Repeat, deny, mask)
	case "hold":
		p.mu.Lock()
		p.held[fmt.Sprintf("%d/%d", pk.Queue, pk.ID)] = &heldPkt{q: q, n: pk.Queue, id: pk.ID, f: f, at: time.Now(), hook: pk.Hook}
		p.mu.Unlock()
	}
	if quiet && act == "allow" {
		return
	}
	kv := []any{"ev", "packet", "q", pk.Queue, "hook", map[uint8]string{1: "input", 3: "output"}[pk.Hook], "flow", f.String(),
		"act", act, "pktmark", fmt.Sprintf("%#x", pk.Mark), "ctmark", fmt.Sprintf("%#x", pk.CtMark), "ctinfo", pk.CtInfo, "in", pk.InDev, "out", pk.OutDev, "syn", f.syn}
	if pk.HasUID {
		kv = append(kv, "uid", pk.UID)
	}
	if pk.Hook == 3 {
		if s, err := p.diag.Lookup(f.proto, f.src, f.dst); err != nil {
			kv = append(kv, "sock_err", err.Error())
		} else if s != nil {
			kv = append(kv, "sock_state", s.State, "sock_cgroup", s.CgroupID)
		} else {
			kv = append(kv, "sock", "none")
		}
	}
	jlog(kv...)
}

// watch polls the application's socket for every held outbound connection.
func (p *pod) watch() {
	for range time.Tick(500 * time.Millisecond) {
		p.mu.Lock()
		for k, h := range p.held {
			if h.hook != 3 {
				continue
			}
			st := "gone"
			s, err := p.diag.Lookup(h.f.proto, h.f.src, h.f.dst)
			if err != nil {
				st = "error " + err.Error()
			} else if s != nil {
				st = fmt.Sprintf("state=%d retrans=%d", s.State, s.Retrans)
			}
			if st != h.last {
				jlog("ev", "sock_change", "flow", h.f.String(), "held_s", time.Since(h.at).Seconds(), "now", st)
				h.last = st
			}
			if st == "gone" && !noGiveup {
				h.q.SetVerdict(h.n, h.id, nfq.Drop, 0, 0)
				delete(p.held, k)
				jlog("ev", "gave_up_dropped", "flow", h.f.String(), "held_s", time.Since(h.at).Seconds())
			}
		}
		p.mu.Unlock()
	}
}

func (p *pod) decide(port uint16, v nfq.Verdict, mark uint32) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, h := range p.held {
		if h.f.dst.Port() == port {
			err := h.q.SetVerdict(h.n, h.id, v, mark, mask)
			jlog("ev", "decided", "flow", h.f.String(), "held_s", time.Since(h.at).Seconds(), "verdict", v, "err", fmt.Sprint(err))
			delete(p.held, k)
			n++
		}
	}
	return n
}

func ports(s string, m map[uint16]bool) {
	for _, x := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(x); err == nil {
			m[uint16(n)] = true
		}
	}
}

func agentMain(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	ns := fs.String("netns", "", "namespace paths, comma separated; empty with -self means this one")
	self := fs.Bool("self", false, "attach to the agent's own namespace, as a sidecar does")
	ctl := fs.String("ctl", "/run/m0.sock", "control socket")
	cni := fs.String("cni", "", "listen for the CNI plugin on this socket")
	hold := fs.String("hold", "", "ports to hold")
	den := fs.String("deny", "", "ports to deny")
	fs.StringVar(&extraNFT, "extra", "", "extra rule at the top of the output chain")
	fs.BoolVar(&guard, "guard", false, "also block AF_PACKET and AF_XDP sends")
	fs.BoolVar(&quiet, "quiet", false, "do not log allowed packets")
	fs.BoolVar(&noGiveup, "no-giveup", false, "keep held packets after the socket is gone")
	fs.BoolVar(&holdInput, "hold-input", true, "also hold on the input hook")
	fs.Parse(args)
	ports(*hold, holdPorts)
	ports(*den, denyPorts)
	if *self {
		_, err := attach("")
		check(err)
	}
	for _, n := range strings.Split(*ns, ",") {
		if n != "" {
			_, err := attach(n)
			check(err)
		}
	}
	if *cni != "" {
		os.Remove(*cni)
		l, err := net.Listen("unix", *cni)
		check(err)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				line, _ := bufio.NewReader(c).ReadString('\n')
				t := time.Now()
				_, err = attach(strings.TrimSpace(line))
				jlog("ev", "cni_attach", "netns", strings.TrimSpace(line), "ms", time.Since(t).Seconds()*1000, "err", fmt.Sprint(err))
				if err == nil {
					io.WriteString(c, "ok")
				}
				c.Close()
			}
		}()
	}
	os.Remove(*ctl)
	l, err := net.Listen("unix", *ctl)
	check(err)
	jlog("ev", "ready")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sig; l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			break
		}
		line, _ := bufio.NewReader(c).ReadString('\n')
		w := strings.Fields(line)
		if len(w) == 0 {
			c.Close()
			continue
		}
		pods.Range(func(k, v any) bool {
			p := v.(*pod)
			switch w[0] {
			case "allow", "deny":
				n, _ := strconv.Atoi(w[1])
				if w[0] == "allow" {
					fmt.Fprintln(c, "released", p.decide(uint16(n), nfq.Accept, allow))
				} else {
					fmt.Fprintln(c, "rejected", p.decide(uint16(n), nfq.Repeat, deny))
				}
			case "stats":
				p.mu.Lock()
				fmt.Fprintf(c, "ns=%s userspace_packets=%d held=%d\n", p.ns, p.count.Load(), len(p.held))
				p.mu.Unlock()
			}
			return true
		})
		c.Close()
	}
	pods.Range(func(_, v any) bool {
		p := v.(*pod)
		inNetns(p.ns, func() error {
			exec.Command("nft", "delete", "table", "netdev", "kubeknock").Run()
			return exec.Command("nft", "delete", "table", "inet", "kubeknock").Run()
		})
		p.close()
		return true
	})
}

func ctlMain(args []string) {
	c, err := net.Dial("unix", args[0])
	check(err)
	fmt.Fprintln(c, strings.Join(args[1:], " "))
	io.Copy(os.Stdout, c)
}
