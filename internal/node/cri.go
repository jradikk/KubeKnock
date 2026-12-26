// Package node finds the pods of this node and keeps the datapath attached to them.
package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	criTimeout = 5 * time.Second
	uidLabel   = "io.kubernetes.pod.uid"
)

// SocketCandidates are the containerd sockets of the supported distributions.
var SocketCandidates = []string{"/run/k3s/containerd/containerd.sock", "/run/containerd/containerd.sock"}

// Runtime talks to the container runtime of the node.
type Runtime struct {
	conn   *grpc.ClientConn
	client cri.RuntimeServiceClient
	proc   string
}

// OpenRuntime connects to socket, or to the first candidate that exists below root.
// proc is the path of the node's /proc.
func OpenRuntime(root, socket, proc string) (*Runtime, error) {
	if socket == "" {
		for _, c := range SocketCandidates {
			if st, err := os.Stat(filepath.Join(root, c)); err == nil && st.Mode()&os.ModeSocket != 0 {
				socket = c
				break
			}
		}
		if socket == "" {
			return nil, fmt.Errorf("no container runtime socket found, looked for %s", strings.Join(SocketCandidates, ", "))
		}
	}
	conn, err := grpc.NewClient("unix://"+filepath.Join(root, socket), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	if err != nil {
		return nil, err
	}
	return &Runtime{conn, cri.NewRuntimeServiceClient(conn), proc}, nil
}

// Close closes the connection.
func (r *Runtime) Close() error { return r.conn.Close() }

// CNIDirs returns the configuration and plugin directories that the runtime uses.
func (r *Runtime) CNIDirs(ctx context.Context) (conf, bin string, err error) {
	ctx, cancel := context.WithTimeout(ctx, criTimeout)
	defer cancel()
	st, err := r.client.Status(ctx, &cri.StatusRequest{Verbose: true})
	if err != nil {
		return "", "", fmt.Errorf("runtime status: %w", err)
	}
	return cniDirs(st.GetInfo())
}

func cniDirs(info map[string]string) (conf, bin string, err error) {
	var c struct {
		PluginConfDir string   `json:"PluginConfDir"`
		PluginDirs    []string `json:"PluginDirs"`
	}
	if err := json.Unmarshal([]byte(info["cniconfig"]), &c); err != nil {
		return "", "", fmt.Errorf("CNI settings of the runtime: %w", err)
	}
	if c.PluginConfDir == "" || len(c.PluginDirs) == 0 {
		return "", "", errors.New("the runtime does not report its CNI directories")
	}
	return c.PluginConfDir, c.PluginDirs[0], nil
}

// Sandboxes maps the UID of every pod with a running sandbox to the sandbox ID.
func (r *Runtime) Sandboxes(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, criTimeout)
	defer cancel()
	l, err := r.client.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{State: &cri.PodSandboxStateValue{State: cri.PodSandboxState_SANDBOX_READY}}})
	if err != nil {
		return nil, fmt.Errorf("list sandboxes: %w", err)
	}
	out := map[string]string{}
	newest := map[string]int64{}
	for _, s := range l.GetItems() {
		if uid := s.GetLabels()[uidLabel]; uid != "" && s.GetCreatedAt() >= newest[uid] {
			out[uid], newest[uid] = s.GetId(), s.GetCreatedAt()
		}
	}
	return out, nil
}

// OpenNetNS opens the network namespace of a sandbox. It uses the sandbox process,
// which the workload cannot move, and not just any process of the pod.
func (r *Runtime) OpenNetNS(ctx context.Context, sandbox string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, criTimeout)
	defer cancel()
	st, err := r.client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: sandbox, Verbose: true})
	if err != nil {
		return -1, fmt.Errorf("sandbox status: %w", err)
	}
	pid, err := sandboxPID(st.GetInfo())
	if err != nil {
		return -1, err
	}
	dir := filepath.Join(r.proc, fmt.Sprint(pid))
	fd, err := unix.Open(filepath.Join(dir, "ns/net"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("network namespace of process %d: %w", pid, err)
	}
	// If the process ended meanwhile, its number may belong to another one now.
	cg, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil || !strings.Contains(string(cg), sandbox) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("process %d does not belong to sandbox %.12s any more", pid, sandbox)
	}
	return fd, nil
}

func sandboxPID(info map[string]string) (int, error) {
	var i struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal([]byte(info["info"]), &i); err != nil {
		return 0, fmt.Errorf("sandbox details: %w", err)
	}
	if i.PID <= 0 {
		return 0, errors.New("the sandbox has no process")
	}
	return i.PID, nil
}

// nsID identifies a network namespace.
func nsID(fd int) (uint64, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return st.Ino, err
}
