package sidecar

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"kubeknock/internal/inventory"
	"kubeknock/internal/link"
)

// node is the made-up name of the node under which the inventory has only our pod.
const node = "self"

// Node is the name that a node.Manager must use to find only this pod.
const Node = node

// Finder implements node.Finder for the pod that this process runs in.
type Finder struct{ UID string }

// Sandboxes implements node.Finder.
func (f Finder) Sandboxes(context.Context) (map[string]string, error) {
	return map[string]string{f.UID: "self"}, nil
}

// OpenNetNS implements node.Finder.
func (Finder) OpenNetNS(context.Context, string) (int, error) {
	return unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

// Inventory keeps what the server says about this pod and its peers.
type Inventory struct {
	*inventory.Store
	mu       sync.Mutex
	self     inventory.Pod // what the pod knows by itself
	pods     map[string]bool
	services map[[2]string]bool
}

// NewInventory returns an inventory that has only the pod itself. Its workload and
// labels are not known until the server sends them.
func NewInventory(self inventory.Pod) *Inventory {
	self.Node, self.Sidecar = node, false
	i := &Inventory{Store: inventory.New(), self: self, pods: map[string]bool{}, services: map[[2]string]bool{}}
	i.SetPod(&self)
	return i
}

// Apply replaces everything with a snapshot. It touches only what changed, because
// a change makes the agent look at all held connections.
func (i *Inventory) Apply(s *link.Snapshot) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if s.Self != nil && s.Self.UID == i.self.UID {
		p := *s.Self
		// A label that was removed counts only for the next pod: this one has its agent.
		p.Node, p.Sidecar, p.Unmanaged, p.ProbePorts = node, false, false, i.self.ProbePorts
		i.SetPod(&p)
	}
	pods, services := map[string]bool{}, map[[2]string]bool{}
	for _, p := range s.Peers {
		if p.UID == i.self.UID {
			continue
		}
		pods[p.UID] = true
		p.Node = ""
		i.SetPod(p)
	}
	for _, v := range s.Services {
		services[[2]string{v.Namespace, v.Name}] = true
		i.SetService(v)
	}
	for uid := range i.pods {
		if !pods[uid] {
			i.DeletePod(uid)
		}
	}
	for k := range i.services {
		if !services[k] {
			i.DeleteService(k[0], k[1])
		}
	}
	i.pods, i.services = pods, services
}

// ParsePorts reads a list of ports separated by commas.
func ParsePorts(s string) (out []uint16) {
	for _, f := range strings.Split(s, ",") {
		if n, err := strconv.ParseUint(f, 10, 16); err == nil && n > 0 {
			out = append(out, uint16(n))
		}
	}
	return out
}

// NodeAddrs returns the addresses from which the kubelet can probe the pod: those
// of the node, and the routers of the pod, which are on the node too.
func NodeAddrs(hostIPs string) (out []netip.Addr) {
	add := func(a netip.Addr) {
		if a = a.Unmap(); a.IsValid() && !a.IsUnspecified() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, f := range strings.Split(hostIPs, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
			add(a)
		}
	}
	for path, parse := range map[string]func(io.Reader) []netip.Addr{"/proc/net/route": gateways4, "/proc/net/ipv6_route": gateways6} {
		if f, err := os.Open(path); err == nil {
			for _, a := range parse(f) {
				add(a)
			}
			f.Close()
		}
	}
	return out
}

// gateways4 reads the default routes of /proc/net/route.
func gateways4(r io.Reader) (out []netip.Addr) {
	for s := bufio.NewScanner(r); s.Scan(); {
		f := strings.Fields(s.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if n, err := strconv.ParseUint(f[2], 16, 32); err == nil {
			var b [4]byte
			binary.NativeEndian.PutUint32(b[:], uint32(n)) // printed as a number of this machine
			out = append(out, netip.AddrFrom4(b))
		}
	}
	return out
}

// gateways6 reads the default routes of /proc/net/ipv6_route.
func gateways6(r io.Reader) (out []netip.Addr) {
	for s := bufio.NewScanner(r); s.Scan(); {
		f := strings.Fields(s.Text())
		if len(f) < 5 || f[1] != "00" {
			continue
		}
		if b, err := hex.DecodeString(f[4]); err == nil && len(b) == 16 {
			out = append(out, netip.AddrFrom16([16]byte(b)))
		}
	}
	return out
}
