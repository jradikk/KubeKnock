package datapath

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

const maxQueues = 1024

// errQueueTaken means that another AF_XDP socket is bound to the interface, which
// can send packets that no rule sees.
var errQueueTaken = errors.New("another AF_XDP socket is bound to the pod's interface")

// reserveXDP binds an AF_XDP socket to every queue of an interface. No netfilter
// hook sees what AF_XDP sends, but the kernel allows one owner per queue. The
// sockets are never used; without an XDP program they receive nothing either.
func reserveXDP(ifindex int) (fds []int, err error) {
	defer func() {
		if err != nil {
			closeAll(fds)
			fds = nil
		}
	}()
	for q := uint32(0); q < maxQueues; q++ {
		fd, err := bindXDP(ifindex, q)
		switch {
		case err == nil:
			fds = append(fds, fd)
		case errors.Is(err, unix.EINVAL) && q > 0: // past the last queue
			return fds, nil
		case errors.Is(err, unix.EBUSY):
			return fds, errQueueTaken
		default:
			return fds, err
		}
	}
	return fds, nil
}

func closeAll(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

func bindXDP(ifindex int, queue uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("AF_XDP socket: %w", err)
	}
	if err := setupXDP(fd, ifindex, queue); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func setupXDP(fd, ifindex int, queue uint32) error {
	page := unix.Getpagesize()
	umem, err := unix.Mmap(-1, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer unix.Munmap(umem) //nolint:errcheck // the kernel keeps its own reference to the page
	reg := struct {
		addr, size                 uint64
		chunk, headroom, flags, tx uint32
	}{uint64(uintptr(unsafe.Pointer(&umem[0]))), uint64(page), 2048, 0, 0, 0}
	entries := uint32(1)
	for _, o := range []struct {
		opt  int
		p    unsafe.Pointer
		size uintptr
	}{
		{unix.XDP_UMEM_REG, unsafe.Pointer(&reg), unsafe.Sizeof(reg)},
		{unix.XDP_UMEM_FILL_RING, unsafe.Pointer(&entries), 4},
		{unix.XDP_UMEM_COMPLETION_RING, unsafe.Pointer(&entries), 4},
		{unix.XDP_TX_RING, unsafe.Pointer(&entries), 4},
	} {
		if _, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), unix.SOL_XDP, uintptr(o.opt), uintptr(o.p), o.size, 0); e != 0 {
			return fmt.Errorf("AF_XDP option %d: %w", o.opt, e)
		}
	}
	return unix.Bind(fd, &unix.SockaddrXDP{Flags: unix.XDP_COPY, Ifindex: uint32(ifindex), QueueID: queue})
}
