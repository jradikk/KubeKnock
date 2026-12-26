package sidecar

import (
	"errors"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// ztunnelPorts are the ports on which ztunnel listens inside every pod of an
// ambient mesh.
var ztunnelPorts = []uint16{15001, 15006, 15008}

// Mesh recognises ztunnel from inside a pod. The control groups of other pods cannot
// be seen from here, but ztunnel opens its ports during the network setup of the
// pod, before any container runs. Who owns all of them then is the proxy. An
// annotation of the pod would prove nothing, because its author can write it.
//
// If ztunnel restarts, an application could open the ports first and would then be
// taken for the proxy. Outside a sidecar this is not possible; see section 5.4 of
// the specification.
type Mesh struct {
	Enabled bool // the pod is part of an ambient mesh; set by Detect
	// Listener returns the control group of the socket that listens on a TCP port.
	Listener func(port uint16) (id uint64, ok bool)

	mu    sync.Mutex
	proxy uint64
	known map[uint64]bool
}

const maxKnown = 4096

// Present implements agent.Mesh.
func (m *Mesh) Present() bool { return m.Enabled }

// Owns implements agent.Mesh.
func (m *Mesh) Owns(id uint64) (owns, sure bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == m.proxy && id != 0 {
		return true, true
	}
	return false, m.known[id]
}

// Detect finds out whether the pod is part of an ambient mesh. The answer of the
// first start is kept in a file, because at a restart of the agent the application
// is running and could have opened the ports itself.
func (m *Mesh) Detect(file string) error {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		b = []byte("no")
		if _, ok := m.owner(); ok {
			b = []byte("yes")
		}
		err = os.WriteFile(file, b, 0o600)
	}
	m.Enabled = err == nil && string(b) == "yes"
	return err
}

// owner returns the control group that listens on all ports of ztunnel.
func (m *Mesh) owner() (uint64, bool) {
	var owner uint64
	for i, p := range ztunnelPorts {
		o, ok := m.Listener(p)
		if !ok || o == 0 || i > 0 && o != owner {
			return 0, false
		}
		owner = o
	}
	return owner, true
}

// Lookup implements agent.Mesh. It is asked once for every control group, so the
// containers of the pod are not taken for the proxy later.
func (m *Mesh) Lookup(id uint64) bool {
	owner, all := m.owner()
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == 0 || m.known[id] {
		return false
	}
	if m.Enabled && all && owner == id {
		m.proxy = id
		return true
	}
	if m.known == nil || len(m.known) >= maxKnown {
		m.known = map[uint64]bool{}
	}
	m.known[id] = true
	return false
}

// ListenerOf adapts the lookup of an attached pod.
func ListenerOf(lookup func(proto uint8, local, remote netip.AddrPort) (uint64, bool), addrs func() []netip.Addr) func(uint16) (uint64, bool) {
	return func(port uint16) (uint64, bool) {
		for _, a := range addrs() {
			if a.IsLoopback() || a.IsLinkLocalUnicast() {
				continue
			}
			// No connection has this remote address, so only a listening socket matches.
			none := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
			if a.Is6() {
				none = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
			}
			if id, ok := lookup(unix.IPPROTO_TCP, netip.AddrPortFrom(a, port), none); ok {
				return id, true
			}
		}
		return 0, false
	}
}
