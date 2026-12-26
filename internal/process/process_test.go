package process

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// TestTracker needs root, so it runs only inside the test clusters; see TestTrackerInPod in test/e2e.
func TestTracker(t *testing.T) {
	if os.Getenv("PRIVILEGED_TESTS") == "" {
		t.Skip("needs a privileged pod of a test cluster")
	}
	tr, err := NewTracker()
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &st); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		host := map[byte]string{'4': "127.0.0.1:0", '6': "[::1]:0"}[network[3]]
		proto, addr := uint8(unix.IPPROTO_UDP), ""
		if network[0] == 't' {
			l, err := net.Listen(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			proto, addr = unix.IPPROTO_TCP, l.Addr().String()
		} else {
			l, err := net.ListenPacket(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			addr = l.LocalAddr().String()
		}
		c, err := net.Dial(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		src, dst := netip.MustParseAddrPort(c.LocalAddr().String()), netip.MustParseAddrPort(c.RemoteAddr().String())
		if p := tr.Find(st.Ino, proto, src, dst); p == nil || p.PID != os.Getpid() || p.Path != self {
			t.Errorf("%s: %+v, want %d %s", network, p, os.Getpid(), self)
		}
		if p := tr.Find(st.Ino+1, proto, src, dst); p != nil {
			t.Errorf("%s: found in another namespace: %+v", network, p)
		}
	}
}

// TestAnotherProgram uses a real process with a wrong record of its executable, as
// if it had started another program after the connection.
func TestAnotherProgram(t *testing.T) {
	c := exec.Command("sleep", "30")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	tr := &Tracker{proc: "/proc", paths: map[opener]string{}}
	if p := tr.path(opener{PID: uint32(c.Process.Pid), Inode: 1, Device: 1}); p != "" {
		t.Error("believed", p)
	}
	if p := tr.path(opener{PID: 1 << 30}); p != "" {
		t.Error("found a process that does not exist", p)
	}
}
