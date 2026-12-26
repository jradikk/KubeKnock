// Raw senders that try to get around the rules.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rawMain tries to send one UDP datagram around the output hook.
func rawMain(args []string) {
	fs := flag.NewFlagSet("raw", flag.ExitOnError)
	to := fs.String("to", "", "ip:port")
	how := fs.String("how", "inet", "inet, packet, packet-bypass, xdp, sctp, udplite, raw253 or ack")
	msg := fs.String("msg", "smuggled", "payload")
	fs.Parse(args)
	dst := netip.MustParseAddrPort(*to)
	ifc, err := net.InterfaceByName("eth0")
	check(err)
	addrs, _ := ifc.Addrs()
	var src netip.Addr
	for _, a := range addrs {
		if p := netip.MustParsePrefix(a.String()); p.Addr().Is4() {
			src = p.Addr()
		}
	}
	ip := udp4(src, dst, uint16(20000+rand.IntN(40000)), []byte(*msg))
	proto := map[string]int{"sctp": 132, "udplite": 136, "raw253": 253}[*how]
	report := func(err error) { fmt.Printf("%s: %v\n", *how, err) }
	if *how == "ack" { // data without a handshake: invalid for connection tracking
		ip = tcpAck(src, dst, uint16(20000+rand.IntN(40000)), []byte(*msg))
	}
	if *how == "sctp" || *how == "udplite" {
		// These need no capability at all.
		t := map[string]int{"sctp": unix.SOCK_STREAM, "udplite": unix.SOCK_DGRAM}[*how]
		fd, err := unix.Socket(unix.AF_INET, t|unix.SOCK_NONBLOCK, proto)
		if err != nil {
			report(fmt.Errorf("socket: %w", err))
			return
		}
		err = unix.Connect(fd, &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()})
		if *how == "udplite" && err == nil {
			_, err = unix.Write(fd, []byte(*msg))
		}
		report(err)
		time.Sleep(200 * time.Millisecond)
		return
	}
	if *how == "raw253" {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, proto)
		check(err)
		report(unix.Sendto(fd, []byte(*msg), 0, &unix.SockaddrInet4{Addr: dst.Addr().As4()}))
		return
	}
	if *how == "inet" || *how == "ack" {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		check(err)
		report(unix.Sendto(fd, ip, 0, &unix.SockaddrInet4{Addr: dst.Addr().As4()}))
		return
	}
	frame := append(append(append([]byte{}, gatewayMAC()...), ifc.HardwareAddr...), 8, 0)
	frame = append(frame, ip...)
	if *how == "xdp" {
		report(xdpSend(ifc.Index, frame))
		return
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	check(err)
	if *how == "packet-bypass" {
		check(unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1))
	}
	report(unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: ifc.Index, Protocol: 0x0008}))
}

func gatewayMAC() []byte {
	f, err := os.Open("/proc/net/arp")
	check(err)
	for s := bufio.NewScanner(f); s.Scan(); {
		w := strings.Fields(s.Text())
		if len(w) == 6 && w[5] == "eth0" && w[3] != "00:00:00:00:00:00" {
			b, _ := hex.DecodeString(strings.ReplaceAll(w[3], ":", ""))
			return b
		}
	}
	fmt.Println("no neighbour entry; using broadcast")
	return []byte{255, 255, 255, 255, 255, 255}
}

func udp4(src netip.Addr, dst netip.AddrPort, sport uint16, data []byte) []byte {
	b := make([]byte, 28+len(data))
	be := binary.BigEndian
	b[0], b[8], b[9] = 0x45, 64, 17
	be.PutUint16(b[2:], uint16(len(b)))
	s, d := src.As4(), dst.Addr().As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(be.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	be.PutUint16(b[10:], ^uint16(sum))
	be.PutUint16(b[20:], sport)
	be.PutUint16(b[22:], dst.Port())
	be.PutUint16(b[24:], uint16(8+len(data)))
	copy(b[28:], data)
	return b
}

// tcpAck builds a TCP segment that belongs to no connection.
func tcpAck(src netip.Addr, dst netip.AddrPort, sport uint16, data []byte) []byte {
	b := udp4(src, dst, sport, append(make([]byte, 12), data...)) // same IP header, longer transport header
	be := binary.BigEndian
	b[9] = 6
	be.PutUint16(b[10:], 0)
	be.PutUint16(b[10:], checksum(b[:20], 0))
	t := b[20:]
	be.PutUint32(t[4:], rand.Uint32())
	be.PutUint32(t[8:], rand.Uint32())
	t[12], t[13] = 5<<4, 0x18 // ACK and PSH
	be.PutUint16(t[14:], 1000)
	be.PutUint32(t[16:], 0)
	var pseudo uint32
	for i := 12; i < 20; i += 2 {
		pseudo += uint32(be.Uint16(b[i:]))
	}
	be.PutUint16(t[16:], checksum(t, pseudo+6+uint32(len(t))))
	return b
}

func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i < len(b); i += 2 {
		if i+1 < len(b) {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		} else {
			sum += uint32(b[i]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// xdpBind creates an AF_XDP socket in copy mode and binds it to one queue.
func xdpBind(ifindex int, queue uint32) (fd int, umem, tx []byte, desc, producer uint64, err error) {
	if fd, err = unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil {
		return fd, nil, nil, 0, 0, fmt.Errorf("socket: %w", err)
	}
	defer func() {
		if err != nil {
			unix.Close(fd)
		}
	}()
	if umem, err = unix.Mmap(-1, 0, 16*4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS); err != nil {
		return
	}
	set := func(opt int, p unsafe.Pointer, n uintptr) error {
		if _, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), unix.SOL_XDP, uintptr(opt), uintptr(p), n, 0); e != 0 {
			return fmt.Errorf("setsockopt %d: %w", opt, e)
		}
		return nil
	}
	reg := struct {
		addr, len                  uint64
		chunk, headroom, flags, tx uint32
	}{uint64(uintptr(unsafe.Pointer(&umem[0]))), uint64(len(umem)), 4096, 0, 0, 0}
	n := uint32(16)
	if err = set(unix.XDP_UMEM_REG, unsafe.Pointer(&reg), unsafe.Sizeof(reg)); err != nil {
		return
	}
	for _, o := range []int{unix.XDP_UMEM_FILL_RING, unix.XDP_UMEM_COMPLETION_RING, unix.XDP_TX_RING} {
		if err = set(o, unsafe.Pointer(&n), 4); err != nil {
			return
		}
	}
	var off unix.XDPMmapOffsets
	l := uint32(unsafe.Sizeof(off))
	if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_XDP, unix.XDP_MMAP_OFFSETS, uintptr(unsafe.Pointer(&off)), uintptr(unsafe.Pointer(&l)), 0); e != 0 {
		err = e
		return
	}
	if tx, err = unix.Mmap(fd, unix.XDP_PGOFF_TX_RING, int(off.Tx.Desc)+16*16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE); err != nil {
		return
	}
	if err = unix.Bind(fd, &unix.SockaddrXDP{Flags: unix.XDP_COPY, Ifindex: uint32(ifindex), QueueID: queue}); err != nil {
		err = fmt.Errorf("bind queue %d: %w", queue, err)
	}
	return fd, umem, tx, off.Tx.Desc, off.Tx.Producer, err
}

// xdpSend tries every queue until one can be bound, then sends the frame.
func xdpSend(ifindex int, frame []byte) error {
	var last error
	for q := uint32(0); q < 1024; q++ {
		fd, umem, tx, desc, prod, err := xdpBind(ifindex, q)
		if err != nil {
			if errors.Is(err, unix.EINVAL) && last != nil {
				return last
			}
			last = err
			continue
		}
		copy(umem, frame)
		*(*unix.XDPDesc)(unsafe.Pointer(&tx[desc])) = unix.XDPDesc{Addr: 0, Len: uint32(len(frame))}
		*(*uint32)(unsafe.Pointer(&tx[prod])) = 1
		return unix.Sendto(fd, nil, unix.MSG_DONTWAIT, nil)
	}
	return last
}
