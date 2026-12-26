// Package packet reads addresses and ports from the start of an IP packet.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	protoHopByHop = 0
	protoTCP      = 6
	protoUDP      = 17
	protoRouting  = 43
	protoFragment = 44
	protoAH       = 51
	protoDestOpts = 60

	maxExtHeaders = 8
)

var (
	ErrShort       = errors.New("packet: too short")
	ErrUnsupported = errors.New("packet: not a TCP or UDP packet with its header")
)

// Flow is the addressing of one packet. It is comparable and serves as a map key.
type Flow struct {
	Protocol uint8
	Src, Dst netip.AddrPort
}

// Parse returns the flow and the transport payload. The payload is a part of b,
// and is shorter than the original if the packet was copied only in part.
func Parse(b []byte) (Flow, []byte, error) {
	var f Flow
	if len(b) == 0 {
		return f, nil, ErrShort
	}
	var src, dst netip.Addr
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return f, nil, ErrShort
		}
		ihl := int(b[0]&15) * 4
		if ihl < 20 || len(b) < ihl {
			return f, nil, ErrShort
		}
		if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return f, nil, ErrUnsupported // a later fragment has no ports
		}
		f.Protocol, l4 = b[9], b[ihl:]
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 {
			return f, nil, ErrShort
		}
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		var err error
		if f.Protocol, l4, err = skipExtHeaders(b[6], b[40:]); err != nil {
			return f, nil, err
		}
	default:
		return f, nil, ErrUnsupported
	}
	head := 0
	switch f.Protocol {
	case protoTCP:
		if len(l4) < 20 {
			return f, nil, ErrShort
		}
		if head = int(l4[12]>>4) * 4; head < 20 {
			return f, nil, ErrUnsupported
		}
	case protoUDP:
		if head = 8; len(l4) < head {
			return f, nil, ErrShort
		}
	default:
		return f, nil, ErrUnsupported
	}
	f.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4))
	f.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:]))
	return f, l4[min(head, len(l4)):], nil
}

func skipExtHeaders(next uint8, b []byte) (uint8, []byte, error) {
	for range maxExtHeaders {
		size := 0
		switch next {
		case protoHopByHop, protoRouting, protoDestOpts:
			if len(b) < 8 {
				return 0, nil, ErrShort
			}
			size = (int(b[1]) + 1) * 8
		case protoAH:
			if len(b) < 8 {
				return 0, nil, ErrShort
			}
			size = (int(b[1]) + 2) * 4
		case protoFragment:
			if len(b) < 8 {
				return 0, nil, ErrShort
			}
			if binary.BigEndian.Uint16(b[2:])&0xfff8 != 0 {
				return 0, nil, ErrUnsupported
			}
			size = 8
		default:
			return next, b, nil
		}
		if len(b) < size {
			return 0, nil, ErrShort
		}
		next, b = b[0], b[size:]
	}
	return 0, nil, ErrUnsupported
}
