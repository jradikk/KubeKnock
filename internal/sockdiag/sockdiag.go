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
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fd := c.fd
	c.fd = -1 // a later lookup must not hit a reused descriptor
	return unix.Close(fd)
}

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

// Entry is one socket from a dump.
type Entry struct {
	Protocol      uint8
	Listening     bool
	Local, Remote netip.AddrPort
}

const (
	stateListen = 10
	// Every TCP state in which two sides are connected or closing, and LISTEN.
	tcpStates = 1<<StateEstablished | 1<<3 | 1<<4 | 1<<5 | 1<<8 | 1<<9 | 1<<stateListen | 1<<11
	udpStates = 1 << StateEstablished // connected sockets only
)

// Dump lists the connected and listening TCP sockets and the connected UDP
// sockets of the namespace, at most limit of them.
func (c *Conn) Dump(limit int) ([]Entry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Entry
	buf := make([]byte, 1<<16)
	for _, fam := range []byte{unix.AF_INET, unix.AF_INET6} {
		for _, q := range []struct {
			proto  uint8
			states uint32
		}{{unix.IPPROTO_TCP, tcpStates}, {unix.IPPROTO_UDP, udpStates}} {
			b := make([]byte, 72)
			ne := binary.NativeEndian
			ne.PutUint32(b, 72)
			ne.PutUint16(b[4:], unix.SOCK_DIAG_BY_FAMILY)
			ne.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
			b[16], b[17] = fam, q.proto
			ne.PutUint32(b[20:], q.states)
			if err := unix.Sendto(c.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
				return nil, err
			}
			for done := false; !done; {
				n, _, err := unix.Recvfrom(c.fd, buf, 0)
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if err != nil {
					return nil, err
				}
				for m := buf[:n]; len(m) >= 16 && !done; {
					l := int(ne.Uint32(m))
					if l < 16 || l > len(m) {
						return nil, errors.New("sockdiag: bad message")
					}
					switch ne.Uint16(m[4:]) {
					case unix.NLMSG_DONE:
						done = true
					case unix.NLMSG_ERROR:
						if l < 20 {
							return nil, errors.New("sockdiag: short reply")
						}
						return nil, unix.Errno(-int32(ne.Uint32(m[16:])))
					default:
						if e, ok := parseEntry(m[16:l], q.proto); ok && len(out) < limit {
							out = append(out, e)
						}
					}
					m = m[min(len(m), (l+3)&^3):]
				}
			}
		}
	}
	return out, nil
}

func parseEntry(d []byte, proto uint8) (Entry, bool) {
	if len(d) < 72 {
		return Entry{}, false
	}
	addr := func(b []byte) netip.Addr {
		if d[0] == unix.AF_INET {
			return netip.AddrFrom4([4]byte(b[:4]))
		}
		return netip.AddrFrom16([16]byte(b[:16])).Unmap()
	}
	be := binary.BigEndian
	return Entry{Protocol: proto, Listening: proto == unix.IPPROTO_TCP && d[1] == stateListen,
		Local:  netip.AddrPortFrom(addr(d[8:]), be.Uint16(d[4:])),
		Remote: netip.AddrPortFrom(addr(d[24:]), be.Uint16(d[6:]))}, true
}
