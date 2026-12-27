package datapath

import (
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"kubeknock/internal/packet"
)

type quiet struct{ t *testing.T }

func (quiet) Connection(*Connection) Verdict { return Allow }
func (quiet) DNSReply(netip.Addr, []byte)    {}
func (quiet) Existing(packet.Flow, bool)     {}
func (q quiet) Error(err error)              { q.t.Error(err) }

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// newNamespace makes an empty network namespace, as a pod has one.
func newNamespace(t *testing.T) int {
	t.Helper()
	c := make(chan int)
	go func() {
		runtime.LockOSThread() // the thread ends with this function
		fd := -1
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Error(err)
		} else if fd, err = unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0); err != nil {
			t.Error(err)
		}
		c <- fd
	}()
	fd := <-c
	if fd < 0 {
		t.FailNow()
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

func hasTable(t *testing.T, opts ...nftables.ConnOption) bool {
	t.Helper()
	c, err := nftables.New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range l {
		if x.Name == "nodetest" {
			return true
		}
	}
	return false
}

// TestNodeUntouched attaches to namespaces again and again and looks at the one that
// the process itself is in, which for the agent is that of the node. It needs root, so
// it runs only inside the test clusters; see TestNodeUntouchedInPod in test/e2e.
func TestNodeUntouched(t *testing.T) {
	if os.Getenv("PRIVILEGED_TESTS") == "" {
		t.Skip("needs a privileged pod of a test cluster")
	}
	own := inode(t, "/proc/thread-self/ns/net")
	att, err := New("nodetest", 0x30000000)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		fd := newNamespace(t)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			p, err := att.Attach(fd, Mode{Enforce: true}, quiet{t})
			if err != nil {
				t.Fatal(err)
			}
			for range 10 {
				if err := InNamespace(fd, func() error {
					if got := inode(t, "/proc/thread-self/ns/net"); got != st.Ino {
						t.Errorf("namespace %d: the work ran in %d, wanted %d", i, got, st.Ino)
					}
					return nil
				}); err != nil {
					t.Error(err)
				}
			}
			if !hasTable(t, nftables.WithNetNSFd(fd)) {
				t.Errorf("namespace %d: no rules", i)
			}
			if hasTable(t) {
				t.Fatalf("namespace %d: its rules are on the node", i)
			}
			if err := p.Close(); err != nil {
				t.Error(err)
			}
		}
		if got := inode(t, "/proc/self/ns/net"); got != own {
			t.Fatalf("namespace %d: the process moved from %d to %d", i, own, got)
		}
	}
	home, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(home)
	if p, err := att.Attach(home, Mode{Enforce: true}, quiet{t}); err == nil {
		_ = p.Detach()
		t.Error("attached to the node itself")
	}
	if hasTable(t) {
		t.Error("rules on the node")
	}
}
