package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"kubeknock/internal/inventory"
	"kubeknock/internal/link"
)

func TestOwnConns(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	o := NewOwnConns()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := o.Dial(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort(c.LocalAddr().String())
	if !o.Is(unix.IPPROTO_TCP, local) || o.Is(unix.IPPROTO_UDP, local) {
		t.Fatal("the connection is not recognised")
	}
	other, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if o.Is(unix.IPPROTO_TCP, netip.MustParseAddrPort(other.LocalAddr().String())) {
		t.Fatal("a connection of somebody else is trusted")
	}
	// Nobody else can use the port, also not with SO_REUSEADDR, as Go listens.
	if x, err := net.Listen("tcp", local.String()); err == nil {
		x.Close()
		t.Fatal("the port can be taken")
	}
	c.Close()
	c.Close()
	if o.Is(unix.IPPROTO_TCP, local) {
		t.Fatal("still trusted after it was closed")
	}
	l.Close()
	if _, err := o.Dial(ctx, "tcp", l.Addr().String()); err == nil || len(o.ports) != 0 {
		t.Fatalf("error %v, ports %v", err, o.ports)
	}
	// UDP must stay a PacketConn, or the resolver would speak TCP on it.
	u, err := o.Dial(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.(net.PacketConn); !ok || !o.Is(unix.IPPROTO_UDP, netip.MustParseAddrPort(u.LocalAddr().String())) {
		t.Fatalf("%T", u)
	}
	u.Close()
	if len(o.ports) != 0 {
		t.Fatal(o.ports)
	}
}

func TestMesh(t *testing.T) {
	owners := map[uint16]uint64{15001: 7, 15006: 7, 15008: 7}
	listener := func(p uint16) (uint64, bool) { id, ok := owners[p]; return id, ok }
	file := filepath.Join(t.TempDir(), "ambient")
	m := &Mesh{Listener: listener}
	if err := m.Detect(file); err != nil || !m.Present() {
		t.Fatal(err, m.Enabled)
	}
	if m.Lookup(8) || !m.Lookup(7) || m.Lookup(0) {
		t.Fatal("wrong proxy")
	}
	if owns, sure := m.Owns(7); !owns || !sure {
		t.Fatal("the proxy was forgotten")
	}
	// ztunnel was replaced. A known application must not take its place.
	owners = map[uint16]uint64{15001: 8, 15006: 8, 15008: 8}
	if m.Lookup(8) {
		t.Fatal("the application became the proxy")
	}
	owners = map[uint16]uint64{15001: 9, 15006: 9, 15008: 9}
	if !m.Lookup(9) {
		t.Fatal("the new ztunnel is not recognised")
	}

	// Outside a mesh, an application cannot pretend, also not when the agent restarts.
	owners = nil
	file = filepath.Join(t.TempDir(), "ambient")
	m = &Mesh{Listener: listener}
	if err := m.Detect(file); err != nil || m.Present() {
		t.Fatal(err, m.Enabled)
	}
	owners = map[uint16]uint64{15001: 8, 15006: 8, 15008: 8}
	if m.Lookup(8) {
		t.Fatal("the application is the proxy")
	}
	m = &Mesh{Listener: listener}
	if err := m.Detect(file); err != nil || m.Present() || m.Lookup(8) {
		t.Fatal("the application is the proxy after a restart")
	}
	// Some of the ports are not enough.
	owners = map[uint16]uint64{15001: 8, 15006: 9, 15008: 8}
	m = &Mesh{Listener: listener}
	if err := m.Detect(filepath.Join(t.TempDir(), "x")); err != nil || m.Present() {
		t.Fatal(err, m.Enabled)
	}
}

func TestGateways(t *testing.T) {
	gw := fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{10, 42, 0, 1}))
	v4 := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nlo\t0000FEA9\t00000000\t0001\t0\t0\t0\t0000FFFF\neth0\t00000000\t" + gw + "\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
	if g := gateways4(strings.NewReader(v4)); len(g) != 1 || g[0] != netip.MustParseAddr("10.42.0.1") {
		t.Error(g)
	}
	v6 := "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 1 0 00000001 eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd420000000000000000000000000001 00000400 1 0 00000003 eth0\n"
	if g := gateways6(strings.NewReader(v6)); len(g) != 1 || g[0] != netip.MustParseAddr("fd42::1") {
		t.Error(g)
	}
	a := NodeAddrs("192.0.2.1, 2001:db8::1,192.0.2.1,x")
	if len(a) < 2 || a[0] != netip.MustParseAddr("192.0.2.1") || a[1] != netip.MustParseAddr("2001:db8::1") {
		t.Error(a)
	}
	if p := ParsePorts("80,,x,70000,0,443"); fmt.Sprint(p) != "[80 443]" {
		t.Error(p)
	}
}

func TestInventory(t *testing.T) {
	ip := netip.MustParseAddr
	inv := NewInventory(inventory.Pod{UID: "me", Namespace: "a", Name: "me", IPs: []netip.Addr{ip("10.0.0.1")}, ProbePorts: []uint16{80}})
	peer := func(uid, addr string) *inventory.Pod {
		return &inventory.Pod{UID: uid, Namespace: "b", Name: uid, Node: "n1", IPs: []netip.Addr{ip(addr)}}
	}
	self := &inventory.Pod{UID: "me", Namespace: "a", Name: "me", Node: "n1", Sidecar: true, Unmanaged: true, Restrictive: true, Labels: map[string]string{"app": "x"}, IPs: []netip.Addr{ip("10.0.0.1")}}
	svc := &inventory.Service{Namespace: "b", Name: "s"}
	inv.Apply(&link.Snapshot{Self: self, Peers: []*inventory.Pod{peer("p1", "10.0.0.2"), peer("p2", "10.0.0.3")}, Services: []*inventory.Service{svc}})
	if p := inv.Pod("me"); p == nil || p.Labels["app"] != "x" || p.Sidecar || p.Node != Node || len(p.ProbePorts) != 1 {
		t.Fatalf("%+v", p)
	}
	if inv.Pod("p1") == nil || inv.Pod("p2") == nil {
		t.Fatal("peers are missing")
	}
	inv.Apply(&link.Snapshot{Self: self, Peers: []*inventory.Pod{peer("p2", "10.0.0.3")}})
	if inv.Pod("p1") != nil || inv.Pod("p2") == nil || len(inv.services) != 0 {
		t.Fatal("the old peers are still there")
	}
	// A server that does not know the pod yet does not make it forget itself.
	inv.Apply(&link.Snapshot{})
	if inv.Pod("me") == nil {
		t.Fatal("the pod forgot itself")
	}
}
