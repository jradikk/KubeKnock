package cniinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

const flannel = `{"cniVersion":"1.0.0","name":"cbr0","big":12345678901234567890,"plugins":[{"type":"flannel","delegate":{"mtu":1450}},{"type":"portmap"}]}`

func setup(t *testing.T) *Installer {
	t.Helper()
	d := t.TempDir()
	i := &Installer{ConfDir: filepath.Join(d, "conf"), BinDir: filepath.Join(d, "bin"), Name: "knock", Binary: filepath.Join(d, "plugin"),
		Entry: map[string]any{"socket": "/run/s", "exempt": []string{"kube-system"}}, OnState: func(error) {}}
	for _, p := range []string{i.ConfDir, i.BinDir} {
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(t, i.Binary, "v1")
	return i
}

func put(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func types(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ Plugins []struct{ Type string } }
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range c.Plugins {
		out = append(out, p.Type)
	}
	return strings.Join(out, " ")
}

func TestInstallAndUninstall(t *testing.T) {
	i := setup(t)
	if _, err := i.Install(); err == nil {
		t.Error("nothing to install into, but no error")
	}
	first, second := filepath.Join(i.ConfDir, "10-a.conflist"), filepath.Join(i.ConfDir, "20-b.conflist")
	put(t, first, flannel)
	put(t, second, flannel)
	if ch, err := i.Install(); !ch || err != nil {
		t.Fatal(ch, err)
	}
	if ch, err := i.Install(); ch || err != nil {
		t.Error("a second run must change nothing", ch, err)
	}
	if got := types(t, first); got != "flannel portmap knock" {
		t.Error(got)
	}
	if got := types(t, second); got != "flannel portmap" {
		t.Error("only the active file may change:", got)
	}
	b, _ := os.ReadFile(first)
	if !strings.Contains(string(b), "12345678901234567890") {
		t.Error("a number was changed")
	}
	if st, _ := os.Stat(first); st.Mode().Perm() != 0o600 {
		t.Error("the file mode was changed")
	}
	i.Entry["socket"] = "/run/other" // an upgrade with other settings
	put(t, i.Binary, "v2")
	if ch, err := i.Install(); !ch || err != nil || types(t, first) != "flannel portmap knock" {
		t.Error("upgrade", ch, err)
	}
	if b, _ := os.ReadFile(filepath.Join(i.BinDir, "knock")); string(b) != "v2" {
		t.Error("the binary was not updated")
	}
	if err := i.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if got := types(t, first); got != "flannel portmap" {
		t.Error(got)
	}
	for _, d := range []string{i.ConfDir, i.BinDir} {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if strings.Contains(e.Name(), "knock") {
				t.Error("left behind:", e.Name())
			}
		}
	}
}

func TestSingleConfIsAnError(t *testing.T) {
	i := setup(t)
	put(t, filepath.Join(i.ConfDir, "05-x.conf"), `{"type":"x"}`)
	put(t, filepath.Join(i.ConfDir, "10-a.conflist"), flannel)
	if ch, err := i.Install(); ch || err == nil {
		t.Error("editing the inactive file would look like protection", ch, err)
	}
}

func TestRunRestoresTheEntry(t *testing.T) {
	t.Run("watched", restores)
	t.Run("no inotify left", func(t *testing.T) {
		w, u := newWatcher, unwatched
		defer func() { newWatcher, unwatched = w, u }()
		newWatcher = func() (*fsnotify.Watcher, error) { return nil, errors.New("too many open files") }
		unwatched = 50 * time.Millisecond
		restores(t)
	})
}

func restores(t *testing.T) {
	i := setup(t)
	path := filepath.Join(i.ConfDir, "10-a.conflist")
	put(t, path, flannel)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- i.Run(ctx) }()
	wait := func(what string) {
		for end := time.Now().Add(3 * time.Second); types(t, path) != "flannel portmap knock"; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	wait("not installed")
	for range 5 {
		tmp := filepath.Join(i.ConfDir, "x.tmp") // the CNI replaces its file
		put(t, tmp, flannel)
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
		wait("not restored")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
