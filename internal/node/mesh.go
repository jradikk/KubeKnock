package node

import (
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"kubeknock/internal/inventory"
)

const maxCgroups = 16384

// Mesh recognises ztunnel's sockets by the control group that owns them. Only pods
// of the given DaemonSet count, so a workload cannot claim to be the proxy with a
// label or a name.
type Mesh struct {
	inv             *inventory.Store
	node            string
	namespace, name string
	cgroupRoot      string

	mu    sync.RWMutex
	known map[uint64]bool // cgroup IDs are never reused while the node is up
}

// NewMesh returns a Mesh for the proxy DaemonSet namespace/name.
func NewMesh(inv *inventory.Store, node, namespace, name, cgroupRoot string) *Mesh {
	return &Mesh{inv: inv, node: node, namespace: namespace, name: name, cgroupRoot: cgroupRoot, known: map[uint64]bool{}}
}

func (m *Mesh) proxies() (uids []string) {
	for _, p := range m.inv.PodsOnNode(m.node) {
		if p.Namespace == m.namespace && p.Workload.Kind == "DaemonSet" && p.Workload.Name == m.name {
			uids = append(uids, p.UID)
		}
	}
	return uids
}

// Present implements agent.Mesh.
func (m *Mesh) Present() bool { return len(m.proxies()) > 0 }

// Owns implements agent.Mesh.
func (m *Mesh) Owns(id uint64) (owns, sure bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	owns, sure = m.known[id]
	return owns, sure
}

// Lookup implements agent.Mesh.
func (m *Mesh) Lookup(id uint64) bool {
	owns := false
	for _, uid := range m.proxies() {
		if dir := podCgroup(m.cgroupRoot, uid); dir != "" && contains(dir, id) {
			owns = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.known) >= maxCgroups {
		clear(m.known)
	}
	m.known[id] = owns
	return owns
}

// podCgroup finds the control group of a pod. The systemd driver writes the UID
// with underscores and adds a suffix.
func podCgroup(root, uid string) string {
	plain, systemd := "pod"+uid, "pod"+strings.ReplaceAll(uid, "-", "_")+".slice"
	found := ""
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // groups come and go while we look
		}
		if n := d.Name(); n == plain || strings.HasSuffix(n, systemd) {
			found = path
			return filepath.SkipAll
		}
		if rel, _ := filepath.Rel(root, path); rel != "." && (!strings.Contains(rel, "kubepods") || strings.Count(rel, "/") > 3) {
			return filepath.SkipDir
		}
		return nil
	})
	return found
}

func contains(dir string, id uint64) (yes bool) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if i, err := d.Info(); err == nil {
			if st, ok := i.Sys().(*syscall.Stat_t); ok && st.Ino == id {
				yes = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return yes
}
