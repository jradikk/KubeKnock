package packet

import (
	"errors"
	"net/netip"
	"testing"
)

func l4(proto uint8, data string) []byte {
	h := []byte{0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 0}
	if proto == protoTCP {
		h = append(h, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0)
	}
	return append(h, data...)
}

func v4(proto uint8, options int, frag uint16, rest []byte) []byte {
	b := make([]byte, 20+options)
	b[0], b[6], b[7], b[9] = 0x40|byte(5+options/4), byte(frag>>8), byte(frag), proto
	copy(b[12:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	return append(b, rest...)
}

func v6(next uint8, rest []byte) []byte {
	b := make([]byte, 40)
	b[0], b[6] = 0x60, next
	b[8], b[23], b[24], b[39] = 0xfd, 1, 0xfd, 2
	return append(b, rest...)
}

func TestParse(t *testing.T) {
	src4, dst4 := netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.0.2:443")
	src6, dst6 := netip.MustParseAddrPort("[fd00::1]:40000"), netip.MustParseAddrPort("[fd00::2]:443")
	ext := func(next uint8, rest []byte) []byte { return append([]byte{next, 0, 0, 0, 0, 0, 0, 0}, rest...) }
	for _, tc := range []struct {
		name string
		in   []byte
		want Flow
		data string
		err  error
	}{
		{"tcp4", v4(6, 0, 0, l4(6, "x")), Flow{6, src4, dst4}, "x", nil},
		{"udp4 with options", v4(17, 8, 0, l4(17, "hi")), Flow{17, src4, dst4}, "hi", nil},
		{"first fragment", v4(17, 0, 0x2000, l4(17, "")), Flow{17, src4, dst4}, "", nil},
		{"later fragment", v4(17, 0, 0x2001, l4(17, "")), Flow{}, "", ErrUnsupported},
		{"tcp6", v6(6, l4(6, "x")), Flow{6, src6, dst6}, "x", nil},
		{"udp6 behind two headers", v6(0, ext(60, ext(17, l4(17, "x")))), Flow{17, src6, dst6}, "x", nil},
		{"tcp6 behind an authentication header", v6(51, append([]byte{6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, l4(6, "x")...)), Flow{6, src6, dst6}, "x", nil},
		{"first fragment, ipv6", v6(44, append([]byte{17, 0, 0, 1, 0, 0, 0, 9}, l4(17, "x")...)), Flow{17, src6, dst6}, "x", nil},
		{"later fragment, ipv6", v6(44, append([]byte{17, 0, 0, 8, 0, 0, 0, 9}, l4(17, "x")...)), Flow{}, "", ErrUnsupported},
		{"cut extension header", v6(0, []byte{17, 0, 0}), Flow{}, "", ErrShort},
		{"extension header longer than the packet", v6(60, []byte{17, 9, 0, 0, 0, 0, 0, 0}), Flow{}, "", ErrShort},
		{"cut udp header", v4(17, 0, 0, l4(17, "")[:6]), Flow{}, "", ErrShort},
		{"cut ipv6 header", v6(6, nil)[:30], Flow{}, "", ErrShort},
		{"tcp data offset too small", v4(6, 0, 0, make([]byte, 20)), Flow{}, "", ErrUnsupported},
		{"unknown ip version", []byte{0x50}, Flow{}, "", ErrUnsupported},
		{"endless headers", v6(0, make([]byte, 400)), Flow{}, "", ErrUnsupported},
		{"icmp", v4(1, 0, 0, l4(17, "")), Flow{}, "", ErrUnsupported},
		{"cut tcp header", v4(6, 0, 0, l4(6, "")[:12]), Flow{}, "", ErrShort},
		{"bad header length", append([]byte{0x41}, make([]byte, 40)...), Flow{}, "", ErrShort},
		{"empty", nil, Flow{}, "", ErrShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(tc.in)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}
			if err == nil && (f.Flow != tc.want || string(f.Payload) != tc.data || f.SYN != (f.Protocol == protoTCP)) {
				t.Errorf("got %+v", f)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(v4(6, 0, 0, l4(6, "x")))
	f.Add(v6(0, append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, l4(17, "x")...)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if fl, err := Parse(b); err == nil && (!fl.Src.IsValid() || !fl.Dst.IsValid()) {
			t.Fatal("no error, but an address is missing")
		}
	})
}
