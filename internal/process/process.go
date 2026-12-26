// Package process finds out which program opened a connection. It is best effort:
// whoever asks must be ready for "unknown", which is also the answer whenever
// something does not fit together.
package process

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"kubeknock/internal/ocsf"
)

//go:embed flow.bpf.o
var object []byte

type flow struct {
	NetNS    uint32
	Dst      [16]byte
	Sport    uint16
	Dport    [2]byte // network order
	Protocol uint8
	_        [3]uint8
}

type opener struct {
	Start  uint64
	Inode  uint64
	Device uint32
	PID    uint32
}

const maxPaths = 4096

// Tracker remembers who opened recent connections, on the whole node.
type Tracker struct {
	coll  *ebpf.Collection
	flows *ebpf.Map
	links []link.Link
	proc  string // where the proc file system is

	mu    sync.Mutex
	paths map[opener]string
}

// NewTracker loads the eBPF programs. This needs CAP_SYS_ADMIN, or CAP_BPF with
// CAP_PERFMON, and a kernel with BTF.
func NewTracker() (*Tracker, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return nil, err
	}
	if err := spec.Variables["agent_pidns"].Set(uint32(st.Ino)); err != nil {
		return nil, err
	}
	t := &Tracker{proc: "/proc", paths: map[opener]string{}}
	if t.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, err
	}
	t.flows = t.coll.Maps["kk_flows"]
	for name, p := range t.coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			_ = t.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// Close unloads the programs.
func (t *Tracker) Close() error {
	var errs []error
	for _, l := range t.links {
		errs = append(errs, l.Close())
	}
	t.coll.Close()
	return errors.Join(errs...)
}

// Find returns the process that opened a connection in a network namespace, or nil.
func (t *Tracker) Find(netns uint64, protocol uint8, src, dst netip.AddrPort) *ocsf.Process {
	k := flow{NetNS: uint32(netns), Protocol: protocol, Sport: src.Port()}
	if protocol == unix.IPPROTO_TCP {
		k.Dst, k.Dport = dst.Addr().As16(), [2]byte{byte(dst.Port() >> 8), byte(dst.Port())}
	}
	var o opener
	if t.flows.Lookup(&k, &o) != nil {
		return nil
	}
	if p := t.path(o); p != "" {
		return &ocsf.Process{PID: int(o.PID), Path: p}
	}
	return nil
}

// path returns the executable as the container names it. The process may have
// started another program since it connected, perhaps on purpose, so the file must
// still be the one that the kernel saw.
func (t *Tracker) path(o opener) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.paths[o]; ok {
		return p
	}
	dir := t.proc + "/" + strconv.Itoa(int(o.PID))
	p, err := os.Readlink(dir + "/exe") // first, so that a change until the check is noticed
	if err != nil || !strings.HasPrefix(p, "/") || !hasExecutable(dir+"/maps", o) {
		return ""
	}
	p = strings.TrimSuffix(p, " (deleted)")
	if len(t.paths) >= maxPaths {
		t.paths = map[opener]string{}
	}
	t.paths[o] = p
	return p
}

// hasExecutable looks for the file among the mappings of the process. Other ways to
// ask for its inode give the number of a lower layer on overlay file systems.
func hasExecutable(maps string, o opener) bool {
	f, err := os.Open(maps)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4096) // the program itself comes first
	n, _ := f.Read(b)
	for _, l := range strings.Split(string(b[:n]), "\n") {
		w := strings.Fields(l)
		if len(w) < 6 {
			continue
		}
		major, minor, _ := strings.Cut(w[3], ":")
		a, e1 := strconv.ParseUint(major, 16, 32)
		i, e2 := strconv.ParseUint(minor, 16, 32)
		inode, e3 := strconv.ParseUint(w[4], 10, 64)
		return e1 == nil && e2 == nil && e3 == nil && uint32(a<<20|i) == o.Device && inode == o.Inode
	}
	return false
}
