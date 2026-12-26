package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func stamp() string { return time.Now().Format("15:04:05.000") }

func dialer(timeout time.Duration, mark int) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) (err error) {
			c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) })
			return
		}
	}
	return d
}

// connect opens one connection, sends one message and reports what the server saw.
func connectMain(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	network := fs.String("net", "tcp", "tcp or udp")
	timeout := fs.Duration("timeout", 0, "0 means the kernel's own timeout")
	mark := fs.Int("mark", 0, "SO_MARK to set")
	fs.Parse(args)
	t := time.Now()
	fmt.Println(stamp(), "connecting to", *addr)
	c, err := dialer(*timeout, *mark).Dial(*network, *addr)
	if err != nil {
		fmt.Printf("%s FAILED after %.3fs: %v\n", stamp(), time.Since(t).Seconds(), err)
		return
	}
	fmt.Printf("%s CONNECTED after %.3fs local=%s\n", stamp(), time.Since(t).Seconds(), c.LocalAddr())
	fmt.Fprint(c, "hello")
	b := make([]byte, 256)
	if *timeout > 0 {
		c.SetReadDeadline(time.Now().Add(*timeout))
	}
	n, err := c.Read(b)
	fmt.Printf("%s REPLY after %.3fs: %q err=%v\n", stamp(), time.Since(t).Seconds(), b[:n], err)
	c.Close()
}

// stream opens a new connection every interval and also keeps one long connection busy.
func streamMain(args []string) {
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	dur := fs.Duration("for", 10*time.Second, "")
	every := fs.Duration("every", 50*time.Millisecond, "")
	fs.Parse(args)
	long, err := net.Dial("tcp", *addr)
	check(err)
	var lat, rtt []time.Duration
	fails := 0
	b := make([]byte, 256)
	for end := time.Now().Add(*dur); time.Now().Before(end); time.Sleep(*every) {
		t := time.Now()
		c, err := net.DialTimeout("tcp", *addr, 2*time.Second)
		if err != nil {
			fails++
		} else {
			lat = append(lat, time.Since(t))
			c.Close()
		}
		t = time.Now()
		fmt.Fprint(long, "x")
		long.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := long.Read(b); err != nil {
			fails++
		} else {
			rtt = append(rtt, time.Since(t))
		}
	}
	fmt.Printf("%s new_connections=%d established_roundtrips=%d failures=%d connect_%s established_%s\n", stamp(), len(lat), len(rtt), fails, pct(lat), pct(rtt))
}

func pct(d []time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	at := func(p float64) time.Duration { return d[int(p*float64(len(d)-1))].Round(time.Microsecond) }
	return fmt.Sprintf("p50=%v p90=%v p99=%v max=%v", at(.5), at(.9), at(.99), at(1))
}

func serveMain(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "comma separated list is not supported; use -also")
	also := fs.String("also", "", "second address")
	quiet := fs.Bool("quiet", false, "")
	fs.Parse(args)
	run := func(a string) {
		l, err := net.Listen("tcp", a)
		check(err)
		go func() {
			u, err := net.ListenPacket("udp", a)
			check(err)
			b := make([]byte, 2048)
			for {
				n, from, err := u.ReadFrom(b)
				if err != nil {
					return
				}
				if !*quiet {
					fmt.Println(stamp(), "udp from", from, n)
				}
				u.WriteTo([]byte("you are "+from.String()), from)
			}
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if !*quiet {
				fmt.Println(stamp(), "tcp accept from", c.RemoteAddr())
			}
			go func() {
				defer c.Close()
				b := make([]byte, 65536)
				for {
					if _, err := c.Read(b); err != nil {
						if err != io.EOF && !*quiet {
							fmt.Println(stamp(), "tcp", c.RemoteAddr(), err)
						}
						return
					}
					fmt.Fprint(c, "you are ", c.RemoteAddr())
				}
			}()
		}
	}
	if *also != "" {
		go run(*also)
	}
	run(*addr)
}

// bench opens connections as fast as it can with a fixed number of workers.
func benchMain(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	dur := fs.Duration("for", 5*time.Second, "")
	workers := fs.Int("workers", 1, "")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	var mu sync.Mutex
	var all []time.Duration
	var fails atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	for range *workers {
		wg.Go(func() {
			var l []time.Duration
			for ctx.Err() == nil {
				t := time.Now()
				c, err := net.DialTimeout("tcp", *addr, 3*time.Second)
				if err != nil {
					fails.Add(1)
					continue
				}
				l = append(l, time.Since(t))
				c.(*net.TCPConn).SetLinger(0) // reset on close, so that ports are reused at once
				c.Close()
			}
			mu.Lock()
			all = append(all, l...)
			mu.Unlock()
		})
	}
	wg.Wait()
	fmt.Printf("workers=%d connections=%d per_second=%.0f failures=%d %s\n", *workers, len(all), float64(len(all))/time.Since(t0).Seconds(), fails.Load(), pct(all))
}
