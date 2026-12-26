package main

import (
	"flag"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// floodMain sends one datagram from each of many source ports, so that every one
// is a new connection. It never waits for an answer.
func floodMain(args []string) {
	fs := flag.NewFlagSet("flood", flag.ExitOnError)
	to := fs.String("to", "", "host:port")
	n := fs.Int("n", 30000, "connections")
	check(fs.Parse(args))
	a, err := net.ResolveUDPAddr("udp4", *to)
	check(err)
	dst := &unix.SockaddrInet4{Port: a.Port, Addr: [4]byte(a.IP.To4())}
	sent := 0
	for i := range *n {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		check(err)
		if unix.Bind(fd, &unix.SockaddrInet4{Port: 20000 + i%40000}) == nil && unix.Sendto(fd, []byte("flood"), 0, dst) == nil {
			sent++
		}
		unix.Close(fd)
	}
	fmt.Println("sent", sent)
}
