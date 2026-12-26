// Package cniapi is the local protocol between the CNI plugin and the agent: one
// length-prefixed protobuf message in each direction, with the pod's network
// namespace passed as a file descriptor.
package cniapi

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"kubeknock/internal/cniapi/cnipb"
)

const (
	// Timeout is how long the plugin waits for the agent.
	Timeout    = 5 * time.Second
	maxMessage = 4096
	maxClients = 64
)

func write(c *net.UnixConn, m proto.Message, oob []byte) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return errors.New("message too long")
	}
	_, _, err = c.WriteMsgUnix(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...), oob, nil)
	return err
}

func readBody(c io.Reader, head []byte, m proto.Message) error {
	n := binary.BigEndian.Uint32(head)
	if n > maxMessage {
		return errors.New("message too long")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	return proto.Unmarshal(b, m)
}

// Add asks the agent to protect the pod. nil means that its rules are loaded.
func Add(ctx context.Context, socket string, r *cnipb.AddRequest, nsFD int) error {
	var d net.Dialer
	s, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer s.Close()
	c := s.(*net.UnixConn)
	if t, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(t); err != nil {
			return err
		}
	}
	if err := write(c, r, unix.UnixRights(nsFD)); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	var a cnipb.AddResponse
	if err := readBody(c, head, &a); err != nil {
		return err
	}
	if a.Error != "" {
		return errors.New(a.Error)
	}
	return nil
}

// AddFunc handles a request. The descriptor is closed when it returns.
type AddFunc func(ctx context.Context, r *cnipb.AddRequest, nsFD int) error

// Listen creates the socket. Only root can reach it.
func Listen(socket string) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) { // left by a crash
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Serve answers requests until the context ends.
func Serve(ctx context.Context, l *net.UnixListener, add AddFunc) error {
	defer context.AfterFunc(ctx, func() { l.Close() })()
	slots := make(chan struct{}, maxClients)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		slots <- struct{}{}
		go func() {
			defer func() { c.Close(); <-slots }()
			if err := serve(ctx, c, add); err != nil {
				slog.Warn("request from the CNI plugin", "error", err)
			}
		}()
	}
}

func serve(ctx context.Context, c *net.UnixConn, add AddFunc) error {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	if err := c.SetDeadline(time.Now().Add(Timeout)); err != nil {
		return err
	}
	head, oob := make([]byte, 4), make([]byte, unix.CmsgSpace(4*4))
	n, on, _, _, err := c.ReadMsgUnix(head, oob)
	if err != nil {
		return err
	}
	fds := descriptors(oob[:on])
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	if _, err := io.ReadFull(c, head[n:]); err != nil {
		return err
	}
	var r cnipb.AddRequest
	if err := readBody(c, head, &r); err != nil {
		return err
	}
	a := &cnipb.AddResponse{}
	if len(fds) != 1 || r.PodUid == "" {
		a.Error = "the request needs a pod UID and one network namespace"
	} else if err := add(ctx, &r, fds[0]); err != nil {
		a.Error = err.Error()
	}
	if err := write(c, a, nil); err != nil {
		return fmt.Errorf("pod %s/%s: the plugin gave up: %w", r.PodNamespace, r.PodName, err)
	}
	return nil
}

func descriptors(oob []byte) (fds []int) {
	ms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for i := range ms {
		if l, err := unix.ParseUnixRights(&ms[i]); err == nil {
			fds = append(fds, l...)
		}
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
	}
	return fds
}

func marker(socket, uid string) string {
	return filepath.Join(filepath.Dir(socket), "unprotected", filepath.Base(uid))
}

// MarkUnprotected leaves a note for the agent that a pod started without it.
func MarkUnprotected(socket, uid string) error {
	m := marker(socket, uid)
	if err := os.MkdirAll(filepath.Dir(m), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m, nil, 0o600)
}

// TakeUnprotected reports whether there is such a note, and removes it.
func TakeUnprotected(socket, uid string) bool { return os.Remove(marker(socket, uid)) == nil }
