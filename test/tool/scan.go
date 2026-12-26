package main

import (
	"flag"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// scanMain starts a connection to each of many ports and waits for none of them.
func scanMain(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	host := fs.String("host", "", "IPv4 address")
	from := fs.Int("from", 1, "first port")
	n := fs.Int("n", 700, "ports")
	check(fs.Parse(args))
	ip := [4]byte(net.ParseIP(*host).To4())
	for i := range *n {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		check(err)
		_ = unix.Connect(fd, &unix.SockaddrInet4{Port: *from + i, Addr: ip})
		unix.Close(fd)
		time.Sleep(time.Millisecond)
	}
	fmt.Println("scanned", *n)
}
