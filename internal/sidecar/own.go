// Package sidecar is what differs when the agent runs inside a pod instead of on
// the node: how it gets there, and how it lives next to the application.
package sidecar

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// OwnConns makes connections that the agent recognises as its own. The application
// shares the network with us, so neither a mark, a user nor a destination would
// prove who opened a connection. The local port does: it is bound before the first
// packet leaves, and nobody else can bind or be given it until we close.
type OwnConns struct {
	mu    sync.Mutex
	ports map[ownPort]struct{}
}

type ownPort struct {
	protocol uint8
	port     uint16
}

// NewOwnConns returns an empty set.
func NewOwnConns() *OwnConns { return &OwnConns{ports: map[ownPort]struct{}{}} }

// Is reports whether the connection with this local address is ours.
func (o *OwnConns) Is(protocol uint8, local netip.AddrPort) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.ports[ownPort{protocol, local.Port()}]
	return ok
}

type ownConn struct {
	net.Conn
	forget func()
}

// Close gives up the port only after we stopped trusting it.
func (c *ownConn) Close() error { c.forget(); return c.Conn.Close() }

// ownPacketConn keeps the resolver's knowledge that this is UDP.
type ownPacketConn struct {
	*net.UDPConn
	forget func()
}

func (c *ownPacketConn) Close() error { c.forget(); return c.UDPConn.Close() }

func bind(fd int, network string) (uint16, error) {
	var sa unix.Sockaddr = &unix.SockaddrInet4{}
	if strings.HasSuffix(network, "6") {
		sa = &unix.SockaddrInet6{}
	}
	if err := unix.Bind(fd, sa); err != nil {
		return 0, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return uint16(a.Port), nil
	case *unix.SockaddrInet6:
		return uint16(a.Port), nil
	}
	return 0, unix.EAFNOSUPPORT
}

// Dial connects to an address, whose host can be a name.
func (o *OwnConns) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var mu sync.Mutex
	var mine []ownPort // several, if more than one address was tried
	forget := func() {
		mu.Lock()
		defer mu.Unlock()
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, p := range mine {
			delete(o.ports, p)
		}
		mine = nil
	}
	d := net.Dialer{Resolver: &net.Resolver{PreferGo: true, Dial: o.Dial}, FallbackDelay: -1, // one address after the other
		Control: func(network, _ string, c syscall.RawConn) error {
			var err error
			e := c.Control(func(fd uintptr) {
				var port uint16
				if port, err = bind(int(fd), network); err != nil {
					return
				}
				p := ownPort{unix.IPPROTO_TCP, port}
				if strings.HasPrefix(network, "udp") {
					p.protocol = unix.IPPROTO_UDP
				}
				mu.Lock()
				defer mu.Unlock()
				o.mu.Lock()
				defer o.mu.Unlock()
				for _, old := range mine { // that attempt failed, and its port is free again
					delete(o.ports, old)
				}
				mine = []ownPort{p}
				o.ports[p] = struct{}{}
			})
			if e != nil {
				return e
			}
			return err
		}}
	c, err := d.DialContext(ctx, network, address)
	if err != nil {
		forget()
		return nil, err
	}
	if u, ok := c.(*net.UDPConn); ok {
		return &ownPacketConn{u, sync.OnceFunc(forget)}, nil
	}
	return &ownConn{c, sync.OnceFunc(forget)}, nil
}
