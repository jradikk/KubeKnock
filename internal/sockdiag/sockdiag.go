// Package sockdiag looks up single sockets by address, to learn whether an
// application still waits for a held connection and which cgroup owns a socket.
package sockdiag

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

// TCP states used by callers, from include/net/tcp_states.h.
const (
	StateEstablished = 1
	StateSynSent     = 2
)

const attrCgroupID = 21 // INET_DIAG_CGROUP_ID

// Socket is what the kernel reports for one socket.
type Socket struct {
	State    uint8
	Retrans  uint8
	UID      uint32
	Inode    uint32
	CgroupID uint64
}

// Conn is a sock_diag socket bound to the namespace in which it was opened.
type Conn struct {
	mu  sync.Mutex
	fd  int
	buf []byte
}

// Open opens a sock_diag socket in the namespace of the calling OS thread.
func Open() (*Conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval(1e9)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Conn{fd: fd, buf: make([]byte, 8192)}, nil
}

// Close releases the socket.
func (c *Conn) Close() error { c.mu.Lock(); defer c.mu.Unlock(); return unix.Close(c.fd) }

// Lookup finds the socket with this local and remote address. It returns nil and
// no error if there is none.
func (c *Conn) Lookup(proto uint8, local, remote netip.AddrPort) (*Socket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fam := byte(unix.AF_INET)
	if local.Addr().Is6() {
		fam = unix.AF_INET6
	}
	b := make([]byte, 72)
	ne, be := binary.NativeEndian, binary.BigEndian
	ne.PutUint32(b, 72)
	ne.PutUint16(b[4:], unix.SOCK_DIAG_BY_FAMILY)
	ne.PutUint16(b[6:], unix.NLM_F_REQUEST)
	b[16], b[17] = fam, proto
	ne.PutUint32(b[20:], ^uint32(0))
	src, dst := local, remote
	if proto == unix.IPPROTO_UDP {
		// The kernel's exact UDP lookup takes the addresses from the peer's side.
		src, dst = remote, local
	}
	be.PutUint16(b[24:], src.Port())
	be.PutUint16(b[26:], dst.Port())
	copy(b[28:44], src.Addr().AsSlice())
	copy(b[44:60], dst.Addr().AsSlice())
	ne.PutUint32(b[64:], ^uint32(0))
	ne.PutUint32(b[68:], ^uint32(0))
	if err := unix.Sendto(c.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	n, _, err := unix.Recvfrom(c.fd, c.buf, 0)
	if err != nil {
		return nil, err
	}
	m := c.buf[:n]
	if n < 20 {
		return nil, errors.New("sockdiag: short reply")
	}
	if ne.Uint16(m[4:]) == unix.NLMSG_ERROR {
		e := unix.Errno(-int32(ne.Uint32(m[16:])))
		if e == unix.ENOENT {
			return nil, nil
		}
		return nil, e
	}
	if n < 88 {
		return nil, errors.New("sockdiag: short reply")
	}
	s := &Socket{State: m[17], Retrans: m[19], UID: ne.Uint32(m[80:]), Inode: ne.Uint32(m[84:])}
	for a := m[88:]; len(a) >= 4; {
		l := int(ne.Uint16(a))
		if l < 4 || l > len(a) {
			break
		}
		if ne.Uint16(a[2:]) == attrCgroupID && l >= 12 {
			s.CgroupID = ne.Uint64(a[4:])
		}
		a = a[min(len(a), (l+3)&^3):]
	}
	return s, nil
}
