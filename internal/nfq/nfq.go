// Package nfq is a small NFQUEUE client. It exists because the available Go
// libraries cannot set part of a conntrack mark (CTA_MARK_MASK) in a verdict,
// and KubeKnock must never overwrite mark bits that belong to a service mesh.
package nfq

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Values from linux/netfilter/nfnetlink_queue.h and nfnetlink_conntrack.h.
const (
	msgPacket  = unix.NFNL_SUBSYS_QUEUE<<8 | 0
	msgVerdict = unix.NFNL_SUBSYS_QUEUE<<8 | 1
	msgConfig  = unix.NFNL_SUBSYS_QUEUE<<8 | 2

	attrPacketHdr  = 1
	attrVerdictHdr = 2
	attrMark       = 3
	attrIndev      = 5
	attrOutdev     = 6
	attrPayload    = 10
	attrCt         = 11
	attrCtInfo     = 12
	attrUID        = 16

	cfgCmd      = 1
	cfgParams   = 2
	cfgMaxLen   = 3
	cfgMask     = 4
	cfgFlags    = 5
	cmdBind     = 1
	copyPacket  = 2
	ctaMark     = 8
	ctaMarkMask = 21

	FlagFailOpen  = 1 << 0
	FlagConntrack = 1 << 1
	FlagGSO       = 1 << 2
	FlagUIDGID    = 1 << 3
)

// Verdict is a netfilter verdict.
type Verdict uint32

const (
	Drop   Verdict = 0
	Accept Verdict = 1
	Repeat Verdict = 4
)

// Packet is one queued packet. Payload is valid only until the handler returns.
type Packet struct {
	Queue   uint16
	ID      uint32
	Hook    uint8
	Family  uint8
	Mark    uint32 // packet mark; can be forged by a pod with NET_RAW, never trust it
	CtMark  uint32
	CtInfo  uint32
	HasCt   bool
	UID     uint32
	HasUID  bool
	InDev   uint32
	OutDev  uint32
	Payload []byte
}

// Config sets up one queue.
type Config struct {
	Queue     uint16
	MaxLen    uint32
	CopyRange uint32
	Flags     uint32
}

const ackWait = time.Second

// Conn is one netlink socket that serves any number of queues in one network
// namespace. Verdicts may be sent from any goroutine.
type Conn struct {
	file *os.File
	raw  syscall.RawConn
	mu   sync.Mutex
	wbuf []byte
	seq  uint32
	acks sync.Map // sequence number to chan error, for requests while Run is active
}

// Reading into a shared buffer keeps an idle pod cheap: a buffer is taken only
// once there is something to read.
var buffers = sync.Pool{New: func() any { b := make([]byte, 1<<17); return &b }}

// Open binds the queues in the network namespace of the calling OS thread.
func Open(recvBuf int, queues ...Config) (*Conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	c := &Conn{}
	if err := c.setup(fd, recvBuf, queues); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// From here the Go runtime polls the socket, so waiting needs no OS thread.
	c.file = os.NewFile(uintptr(fd), "nfqueue")
	if c.raw, err = c.file.SyscallConn(); err != nil {
		c.file.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) setup(fd, recvBuf int, queues []Config) error {
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if recvBuf > 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, recvBuf); err != nil {
			// RCVBUFFORCE needs NET_ADMIN in the initial user namespace.
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, recvBuf)
		}
	}
	// Losing a message must not fail the read loop; the kernel drops that packet.
	if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_NO_ENOBUFS, 1); err != nil {
		return err
	}
	for _, q := range queues {
		if err := c.request(fd, q.Queue, attr(nil, cfgCmd, []byte{cmdBind, 0, 0, 0})); err != nil {
			return fmt.Errorf("bind queue %d: %w", q.Queue, err)
		}
		p := binary.BigEndian.AppendUint32(nil, q.CopyRange)
		b := attr(nil, cfgParams, append(p, copyPacket))
		if q.MaxLen > 0 {
			b = attr(b, cfgMaxLen, binary.BigEndian.AppendUint32(nil, q.MaxLen))
		}
		b = attr(b, cfgFlags, binary.BigEndian.AppendUint32(nil, q.Flags))
		b = attr(b, cfgMask, binary.BigEndian.AppendUint32(nil, FlagFailOpen|FlagConntrack|FlagGSO|FlagUIDGID))
		if err := c.request(fd, q.Queue, b); err != nil {
			return fmt.Errorf("configure queue %d: %w", q.Queue, err)
		}
	}
	return nil
}

// Close unbinds every queue. The kernel drops the packets that are still held.
func (c *Conn) Close() error { return c.file.Close() }

func (c *Conn) header(b []byte, queue, typ, flags uint16) []byte {
	c.seq++
	b = append(b, 0, 0, 0, 0)
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = binary.NativeEndian.AppendUint16(b, flags)
	b = binary.NativeEndian.AppendUint32(b, c.seq)
	b = append(b, 0, 0, 0, 0, unix.AF_UNSPEC, 0)
	return binary.BigEndian.AppendUint16(b, queue)
}

func attr(b []byte, typ uint16, data []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(data)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// request sends a configuration message and waits for the answer. It is used only
// before the read loop starts. Packets that arrive in between stay undecided in
// the kernel, so they are dropped when the caller has not started reading yet.
func (c *Conn) request(fd int, queue uint16, attrs []byte) error {
	b := append(c.header(nil, queue, msgConfig, unix.NLM_F_REQUEST|unix.NLM_F_ACK), attrs...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n >= 20 && binary.NativeEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
			if e := int32(binary.NativeEndian.Uint32(buf[16:])); e != 0 {
				return unix.Errno(-e)
			}
			return nil
		}
	}
}

func (c *Conn) appendVerdict(b []byte, queue uint16, id uint32, v Verdict, mark, mask uint32) []byte {
	start := len(b)
	b = c.header(b, queue, msgVerdict, unix.NLM_F_REQUEST)
	b = binary.NativeEndian.AppendUint16(b, 12)
	b = binary.NativeEndian.AppendUint16(b, attrVerdictHdr)
	b = binary.BigEndian.AppendUint32(b, uint32(v))
	b = binary.BigEndian.AppendUint32(b, id)
	if mask != 0 {
		b = binary.NativeEndian.AppendUint16(b, 20)
		b = binary.NativeEndian.AppendUint16(b, attrCt|unix.NLA_F_NESTED)
		b = binary.NativeEndian.AppendUint16(b, 8)
		b = binary.NativeEndian.AppendUint16(b, ctaMark)
		b = binary.BigEndian.AppendUint32(b, mark)
		b = binary.NativeEndian.AppendUint16(b, 8)
		b = binary.NativeEndian.AppendUint16(b, ctaMarkMask)
		b = binary.BigEndian.AppendUint32(b, mask)
	}
	binary.NativeEndian.PutUint32(b[start:], uint32(len(b)-start))
	return b
}

// SetVerdict decides one packet. If mask is not zero, the conntrack mark bits in
// mask are replaced with those of mark; all other bits are left as they are.
func (c *Conn) SetVerdict(queue uint16, id uint32, v Verdict, mark, mask uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wbuf = c.appendVerdict(c.wbuf[:0], queue, id, v, mark, mask)
	var err error
	if e := c.raw.Write(func(fd uintptr) bool {
		err = unix.Sendto(int(fd), c.wbuf, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		return !errors.Is(err, unix.EAGAIN)
	}); e != nil {
		return e
	}
	return err
}

func (c *Conn) answered(seq uint32, err error) bool {
	ch, ok := c.acks.LoadAndDelete(seq)
	if ok {
		ch.(chan error) <- err
	}
	return ok
}

// SetFailOpen says what happens to new packets when a queue is full: they pass, or
// they are dropped. It needs a running Run.
func (c *Conn) SetFailOpen(queue uint16, on bool) error {
	var flags uint32
	if on {
		flags = FlagFailOpen
	}
	b := attr(nil, cfgFlags, binary.BigEndian.AppendUint32(nil, flags))
	b = attr(b, cfgMask, binary.BigEndian.AppendUint32(nil, FlagFailOpen))
	ch := make(chan error, 1)
	c.mu.Lock()
	m := append(c.header(nil, queue, msgConfig, unix.NLM_F_REQUEST|unix.NLM_F_ACK), b...)
	binary.NativeEndian.PutUint32(m, uint32(len(m)))
	seq := c.seq
	c.acks.Store(seq, ch)
	var err error
	e := c.raw.Write(func(fd uintptr) bool {
		err = unix.Sendto(int(fd), m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		return !errors.Is(err, unix.EAGAIN)
	})
	c.mu.Unlock()
	defer c.acks.Delete(seq)
	if err := errors.Join(e, err); err != nil {
		return err
	}
	select {
	case err := <-ch:
		return err
	case <-time.After(ackWait):
		// The kernel handles a request before Sendto returns, so the setting is in
		// force. Only its answer was lost, which happens when packets flood the socket.
		return nil
	}
}

// Run reads packets until the connection is closed. The handler must not block:
// a packet that has no decision yet is handed off and decided later by its ID.
func (c *Conn) Run(handle func(*Packet), onError func(error)) error {
	var p Packet
	for {
		var n int
		var err error
		var buf *[]byte
		if e := c.raw.Read(func(fd uintptr) bool {
			buf = buffers.Get().(*[]byte)
			n, _, err = unix.Recvfrom(int(fd), *buf, 0)
			if errors.Is(err, unix.EAGAIN) {
				buffers.Put(buf)
				return false
			}
			return true
		}); e != nil {
			if errors.Is(e, os.ErrClosed) {
				return nil
			}
			return e
		}
		switch {
		case err == nil:
			dispatch((*buf)[:n], &p, handle, c.answered, onError)
		case errors.Is(err, unix.EINTR), errors.Is(err, unix.ENOBUFS):
			onError(err)
		default:
			buffers.Put(buf)
			return err
		}
		buffers.Put(buf)
	}
}

func dispatch(m []byte, p *Packet, handle func(*Packet), answered func(seq uint32, err error) bool, onError func(error)) {
	for len(m) >= 16 {
		l := int(binary.NativeEndian.Uint32(m))
		if l < 16 || l > len(m) {
			return
		}
		switch binary.NativeEndian.Uint16(m[4:]) {
		case msgPacket:
			if err := Parse(m[16:l], p); err != nil {
				onError(err)
			} else {
				handle(p)
			}
		case unix.NLMSG_ERROR:
			if l >= 20 {
				e := int32(binary.NativeEndian.Uint32(m[16:]))
				var err error
				if e != 0 {
					err = unix.Errno(-e)
				}
				if !answered(binary.NativeEndian.Uint32(m[8:]), err) && e != 0 {
					onError(fmt.Errorf("verdict: %w", unix.Errno(-e)))
				}
			}
		}
		m = m[min(len(m), (l+3)&^3):]
	}
}

var errShort = errors.New("nfq: short message")

// Parse decodes one packet message, starting at its nfgenmsg header.
func Parse(b []byte, p *Packet) error {
	if len(b) < 4 {
		return errShort
	}
	*p = Packet{Family: b[0], Queue: binary.BigEndian.Uint16(b[2:])}
	seen := false
	err := eachAttr(b[4:], func(t uint16, d []byte) {
		if t == attrPayload {
			p.Payload = d
			return
		}
		if t == attrCt {
			p.HasCt = true
			_ = eachAttr(d, func(t uint16, d []byte) {
				if t == ctaMark && len(d) >= 4 {
					p.CtMark = binary.BigEndian.Uint32(d)
				}
			})
			return
		}
		if len(d) < 4 {
			return
		}
		v := binary.BigEndian.Uint32(d)
		switch t {
		case attrPacketHdr:
			if len(d) >= 7 {
				p.ID, p.Hook, seen = v, d[6], true
			}
		case attrMark:
			p.Mark = v
		case attrIndev:
			p.InDev = v
		case attrOutdev:
			p.OutDev = v
		case attrCtInfo:
			p.CtInfo = v
		case attrUID:
			p.UID, p.HasUID = v, true
		}
	})
	if err != nil {
		return err
	}
	if !seen {
		return errShort
	}
	return nil
}

func eachAttr(b []byte, f func(uint16, []byte)) error {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return errShort
		}
		f(binary.NativeEndian.Uint16(b[2:])&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER), b[4:l])
		b = b[min(len(b), (l+3)&^3):]
	}
	return nil
}
