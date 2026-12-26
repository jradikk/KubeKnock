package cniapi

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"kubeknock/internal/cniapi/cnipb"
)

func TestAdd(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d", "s")
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var want unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &want); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		done <- Serve(ctx, l, func(ctx context.Context, r *cnipb.AddRequest, fd int) error {
			var got unix.Stat_t
			if err := unix.Fstat(fd, &got); err != nil || got.Ino != want.Ino {
				return errors.New("wrong descriptor")
			}
			switch r.PodName {
			case "bad":
				return errors.New("no such pod")
			case "slow":
				<-ctx.Done()
			}
			return nil
		})
	}()
	add := func(name string, d time.Duration) error {
		ctx, cancel := context.WithTimeout(t.Context(), d)
		defer cancel()
		return Add(ctx, sock, &cnipb.AddRequest{PodUid: "u", PodName: name}, int(f.Fd()))
	}
	if err := add("good", time.Second); err != nil {
		t.Error(err)
	}
	if err := add("bad", time.Second); err == nil || err.Error() != "no such pod" {
		t.Errorf("error %v", err)
	}
	if err := add("slow", 100*time.Millisecond); err == nil {
		t.Error("the plugin must give up")
	}
	// Garbage must not stop the server.
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0xff, 0xff, 0xff, 0xff, 1, 2, 3})
	c.Close()
	if err := add("good", time.Second); err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if err := add("good", time.Second); err == nil {
		t.Error("an agent that has stopped must not count as an answer")
	}
	if l, err = Listen(sock); err != nil { // after a crash the file is still there
		t.Fatal(err)
	}
	l.Close()
}

func TestMarker(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "run", "s")
	if TakeUnprotected(sock, "u1") {
		t.Error("no pod was marked")
	}
	if err := MarkUnprotected(sock, "u1"); err != nil {
		t.Fatal(err)
	}
	if !TakeUnprotected(sock, "u1") || TakeUnprotected(sock, "u1") {
		t.Error("a mark must count exactly once")
	}
}
