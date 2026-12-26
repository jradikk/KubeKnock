package nfq

import (
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func packetMessage() []byte {
	b := []byte{unix.AF_INET, 0, 0, 104}
	b = attr(b, attrPacketHdr, append(be32(77), 8, 0, 1))
	b = attr(b, attrMark, be32(0x539))
	b = attr(b, attrOutdev, be32(2))
	b = attr(b, attrUID, be32(1000))
	b = attr(b, attrCt|unix.NLA_F_NESTED, attr(attr(nil, 3, be32(0)), ctaMark, be32(0x111)))
	return attr(b, attrPayload, []byte("hello"))
}

func TestParse(t *testing.T) {
	var p Packet
	if err := Parse(packetMessage(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Queue != 104 || p.ID != 77 || p.Hook != 1 || p.Mark != 0x539 || p.CtMark != 0x111 || !p.HasCt || p.UID != 1000 || !p.HasUID || p.OutDev != 2 || string(p.Payload) != "hello" {
		t.Errorf("got %+v", p)
	}
	if Parse([]byte{2, 0, 0, 1}, &p) == nil {
		t.Error("a message without a packet ID was accepted")
	}
}

func TestVerdictBytes(t *testing.T) {
	c := &Conn{}
	b := c.appendVerdict([]byte("xxxx"), 110, 77, Accept, 0x10000000, 0x30000000)[4:]
	if int(binary.NativeEndian.Uint32(b)) != len(b) || binary.NativeEndian.Uint16(b[4:]) != msgVerdict || binary.BigEndian.Uint16(b[18:]) != 110 {
		t.Fatalf("bad header % x", b)
	}
	got := map[uint16][]byte{}
	if err := eachAttr(b[20:], func(typ uint16, d []byte) { got[typ] = d }); err != nil {
		t.Fatal(err)
	}
	if h := got[attrVerdictHdr]; binary.BigEndian.Uint32(h) != uint32(Accept) || binary.BigEndian.Uint32(h[4:]) != 77 {
		t.Errorf("verdict % x", h)
	}
	ct := map[uint16]uint32{}
	_ = eachAttr(got[attrCt], func(typ uint16, d []byte) { ct[typ] = binary.BigEndian.Uint32(d) })
	if ct[ctaMark] != 0x10000000 || ct[ctaMarkMask] != 0x30000000 {
		t.Errorf("mark %v", ct)
	}
	if n := len(c.appendVerdict(nil, 1, 1, Drop, 5, 0)); n != 32 {
		t.Errorf("a verdict without a mask must not carry a mark, got %d bytes", n)
	}
}

func FuzzDispatch(f *testing.F) {
	m := append(make([]byte, 16), packetMessage()...)
	binary.NativeEndian.PutUint32(m, uint32(len(m)))
	binary.NativeEndian.PutUint16(m[4:], msgPacket)
	f.Add(m)
	f.Fuzz(func(_ *testing.T, b []byte) {
		var p Packet
		dispatch(b, &p, func(*Packet) {}, func(uint32, error) bool { return false }, func(error) {})
	})
}

func TestAnswers(t *testing.T) {
	answer := func(seq uint32, errno int32) []byte {
		m := make([]byte, 36)
		binary.NativeEndian.PutUint32(m, 36)
		binary.NativeEndian.PutUint16(m[4:], unix.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(m[8:], seq)
		binary.NativeEndian.PutUint32(m[16:], uint32(-errno))
		return m
	}
	c, ch := &Conn{}, make(chan error, 1)
	var other []error
	got := func(b []byte) {
		dispatch(b, &Packet{}, func(*Packet) {}, c.answered, func(err error) { other = append(other, err) })
	}
	c.acks.Store(uint32(7), ch)
	got(append(answer(6, int32(unix.ENOENT)), answer(7, int32(unix.EPERM))...)) // a verdict failed, then a request
	if err := <-ch; !errors.Is(err, unix.EPERM) {
		t.Error("the request got", err)
	}
	if len(other) != 1 || !errors.Is(other[0], unix.ENOENT) {
		t.Error("the verdict got", other)
	}
	c.acks.Store(uint32(8), ch)
	got(answer(8, 0))
	if err := <-ch; err != nil {
		t.Error(err)
	}
	got(answer(8, 0)) // twice, or too late: nobody waits, and it is no error
	if len(other) != 1 {
		t.Error(other)
	}
}
