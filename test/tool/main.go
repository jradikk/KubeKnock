// Command tool is the client and server of the end-to-end tests. It is controlled
// with kubectl exec, so that no test depends on the network it examines.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: tool serve|dial|stream|bench|raw|enroll|scan|flood|flush|hook|bcrypt [flags]")
	}
	switch a := os.Args[2:]; os.Args[1] {
	case "serve":
		serveMain(a)
	case "dial":
		dialMain(a)
	case "stream-stop":
		streamStop(os.Args[2])
	case "stream":
		streamMain(a)
	case "bench":
		benchMain(a)
	case "raw":
		rawMain(a)
	case "enroll":
		enrollMain(a)
	case "scan":
		scanMain(a)
	case "flood":
		floodMain(a)
	case "flush":
		flushMain()
	case "hook":
		hookMain()
	case "bcrypt":
		bcryptMain()
	default:
		log.Fatal("unknown command ", os.Args[1])
	}
}

// serveMain answers every connection and datagram with the peer's address, then
// echoes. It prints what arrives, so a test can prove that something did not.
func serveMain(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	tcp := fs.String("tcp", "8080", "ports")
	udp := fs.String("udp", "", "ports")
	web := fs.String("http", "", "port for health checks")
	quiet := fs.Bool("quiet", false, "do not print connections")
	first := fs.String("first", "", "host:port to connect to before anything else")
	check(fs.Parse(args))
	if *first != "" {
		r := dial("tcp", *first, 2*time.Second, 0)
		b, _ := json.Marshal(r)
		fmt.Printf("first %s\n", b)
	}
	if *web != "" {
		go func() {
			check(http.ListenAndServe(":"+*web, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })))
		}()
	}
	for _, p := range split(*udp) {
		c, err := net.ListenPacket("udp", ":"+p)
		check(err)
		go func() {
			b := make([]byte, 2048)
			for {
				n, from, err := c.ReadFrom(b)
				check(err)
				fmt.Printf("udp %s %s %q\n", p, from, b[:n])
				_, _ = c.WriteTo([]byte(from.String()+"\n"), from)
			}
		}()
	}
	for _, p := range split(*tcp) {
		l, err := net.Listen("tcp", ":"+p)
		check(err)
		go func() {
			for {
				c, err := l.Accept()
				check(err)
				go func() {
					defer c.Close()
					if !*quiet {
						fmt.Printf("tcp %s %s\n", p, c.RemoteAddr())
					}
					fmt.Fprintln(c, c.RemoteAddr())
					_, _ = io.Copy(c, c)
				}()
			}
		}()
	}
	select {}
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// result of one attempt. Kind is ok, refused, unreachable, timeout, dns, reset or
// other.
type result struct {
	Kind string  `json:"kind"`
	MS   float64 `json:"ms"`
	Peer string  `json:"peer,omitempty"` // our address as the server sees it
	To   string  `json:"to,omitempty"`   // the address we connected to
	Err  string  `json:"err,omitempty"`
}

func dial(network, to string, timeout time.Duration, mark int) (r result) {
	start := time.Now()
	defer func() { r.MS = float64(time.Since(start).Microseconds()) / 1000 }()
	d := net.Dialer{Timeout: timeout}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var e error
			err := c.Control(func(fd uintptr) { e = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark) })
			return errors.Join(err, e)
		}
	}
	c, err := d.Dial(network, to)
	if err != nil {
		return failed(err)
	}
	defer c.Close()
	r.To = c.RemoteAddr().String()
	check(c.SetDeadline(start.Add(timeout)))
	if strings.HasPrefix(network, "udp") {
		if _, err := c.Write([]byte("hello")); err != nil {
			return failed(err)
		}
	}
	b := make([]byte, 256)
	n, err := c.Read(b)
	if err != nil {
		return failed(err)
	}
	r.Kind, r.Peer = "ok", strings.TrimSpace(string(b[:n]))
	return r
}

func failed(err error) result {
	r := result{Kind: "other", Err: err.Error()}
	var dns *net.DNSError
	var nerr net.Error
	switch {
	case errors.As(err, &dns):
		r.Kind = "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		r.Kind = "refused"
	case errors.Is(err, syscall.ECONNRESET):
		r.Kind = "reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		r.Kind = "unreachable"
	case errors.As(err, &nerr) && nerr.Timeout():
		r.Kind = "timeout"
	}
	return r
}

func dialMain(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	network := fs.String("network", "tcp", "tcp, tcp4, tcp6, udp, udp4 or udp6")
	to := fs.String("to", "", "host:port, several separated by commas")
	timeout := fs.Duration("timeout", 3*time.Second, "")
	mark := fs.Int("mark", 0, "SO_MARK")
	count := fs.Int("count", 1, "attempts")
	every := fs.Duration("every", 0, "pause between attempts")
	check(fs.Parse(args))
	e := json.NewEncoder(os.Stdout)
	for i := range *count {
		if i > 0 {
			time.Sleep(*every)
		}
		for _, t := range split(*to) {
			check(e.Encode(dial(*network, t, *timeout, *mark)))
		}
	}
}

// streamMain keeps one connection busy and fails as soon as it breaks.
func streamMain(args []string) {
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	to := fs.String("to", "", "host:port")
	d := fs.Duration("for", 10*time.Second, "")
	name := fs.String("name", "", "begins every line of the output")
	detach := fs.Bool("detach", false, "run in the background and write to the log of the container, to survive a restart of Kubernetes")
	check(fs.Parse(args))
	if *detach {
		out, err := os.OpenFile("/proc/1/fd/1", os.O_WRONLY, 0)
		check(err)
		c := exec.Command("/proc/self/exe", "stream", "--to", *to, "--for", d.String(), "--name", *name)
		c.Stdout, c.Stderr, c.SysProcAttr = out, out, &syscall.SysProcAttr{Setsid: true}
		check(c.Start())
		return
	}
	log.SetPrefix(*name + " broke: ")
	c, err := net.DialTimeout("tcp", *to, 5*time.Second)
	check(err)
	b := make([]byte, 256)
	_, err = c.Read(b) // the greeting
	check(err)
	fmt.Println(*name, "connected")
	n, last := 0, false
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	for end := time.Now().Add(*d); time.Now().Before(end) && !last; time.Sleep(50 * time.Millisecond) {
		select {
		case <-stop:
			last = true // but the connection must still work once more
		default:
		}
		check(c.SetDeadline(time.Now().Add(5 * time.Second)))
		_, err := c.Write([]byte("ping"))
		check(err)
		_, err = io.ReadFull(c, b[:4])
		check(err)
		n++
	}
	fmt.Printf("%s roundtrips %d\n", *name, n)
}

// streamStop tells the stream with this name in the same pod to end.
func streamStop(name string) {
	dirs, err := filepath.Glob("/proc/[0-9]*")
	check(err)
	for _, d := range dirs {
		b, _ := os.ReadFile(d + "/cmdline")
		if a := strings.Split(string(b), "\x00"); len(a) > 2 && a[1] == "stream" && slices.Contains(a, name) {
			pid, err := strconv.Atoi(filepath.Base(d))
			check(err)
			check(syscall.Kill(pid, syscall.SIGTERM))
			return
		}
	}
	log.Fatal("no stream ", name)
}

// flushMain removes every nftables rule of the pod, as an attacker with NET_ADMIN
// would.
func flushMain() {
	c, err := nftables.New()
	check(err)
	c.FlushRuleset()
	check(c.Flush())
}
