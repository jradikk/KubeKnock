// Package cniinstall adds our plugin to the node's CNI configuration and keeps it
// there when the main CNI rewrites its file.
package cniinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

const (
	recheck = time.Minute
	settle  = 20 * time.Millisecond
)

// Installer edits one node.
type Installer struct {
	ConfDir, BinDir string         // as seen by this process
	Name            string         // plugin type and file name
	Binary          string         // the plugin to copy
	Entry           map[string]any // the settings of our entry in the plugin list
	OnState         func(error)    // called after every check; nil means installed
}

// unwatched is the time between checks without a watch.
var unwatched = 5 * time.Second

// newWatcher fails when the node has used up its inotify instances, which many pods
// can do together.
var newWatcher = fsnotify.NewWatcher

// Run installs the plugin and watches the directory until the context ends.
func (i *Installer) Run(ctx context.Context) error {
	every := recheck
	var events <-chan fsnotify.Event // nil without a watch, and then never ready
	var errs <-chan error
	w, err := newWatcher()
	if err == nil {
		defer w.Close()
		err = w.Add(i.ConfDir)
	}
	if err != nil {
		slog.Warn("cannot watch the CNI directory; checking it regularly instead", "directory", i.ConfDir, "every", unwatched, "error", err)
		every = unwatched
	} else {
		events, errs = w.Events, w.Errors
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		changed, err := i.Install()
		if changed {
			slog.Info("CNI configuration updated", "directory", i.ConfDir)
		}
		if err != nil {
			slog.Error("the CNI plugin is not installed; new pods start unprotected", "error", err)
		}
		i.OnState(err)
		select {
		case <-ctx.Done():
			return nil
		case <-events:
		case err := <-errs:
			slog.Warn("CNI directory watch", "error", err)
		case <-t.C:
		}
		time.Sleep(settle) // a file is often written in several steps
		for len(events) > 0 {
			<-events
		}
	}
}

// Install copies the binary and adds our entry. It changes nothing that is already
// right, because every write makes the runtime reload its configuration.
func (i *Installer) Install() (changed bool, err error) {
	if err := i.copyBinary(); err != nil {
		return false, err
	}
	name, err := i.active()
	if err != nil {
		return false, err
	}
	return i.edit(name, func(l []any) []any {
		l = slices.DeleteFunc(l, i.ours)
		e := map[string]any{"type": i.Name}
		for k, v := range i.Entry {
			e[k] = v
		}
		return append(l, e)
	})
}

// Uninstall removes our entry from every file, then the binary. In this order a
// pod that starts meanwhile does not fail on a missing plugin.
func (i *Installer) Uninstall() error {
	files, err := i.files()
	for _, f := range files {
		if strings.HasSuffix(f, ".conflist") {
			_, e := i.edit(f, func(l []any) []any { return slices.DeleteFunc(l, i.ours) })
			err = errors.Join(err, e)
		}
	}
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(i.BinDir, i.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (i *Installer) ours(p any) bool {
	m, ok := p.(map[string]any)
	return ok && m["type"] == i.Name
}

// files lists the configuration files in the order that the runtime reads them.
func (i *Installer) files() (out []string, err error) {
	es, err := os.ReadDir(i.ConfDir) // sorted by name
	for _, e := range es {
		if x := filepath.Ext(e.Name()); !e.IsDir() && (x == ".conflist" || x == ".conf" || x == ".json") {
			out = append(out, filepath.Join(i.ConfDir, e.Name()))
		}
	}
	return out, err
}

// active returns the file that the runtime uses, which is the first one.
func (i *Installer) active() (string, error) {
	files, err := i.files()
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", fmt.Errorf("no CNI configuration in %s yet", i.ConfDir)
	}
	if !strings.HasSuffix(files[0], ".conflist") {
		return "", fmt.Errorf("%s is not a plugin list, so no plugin can be added to it", files[0])
	}
	return files[0], nil
}

func (i *Installer) edit(path string, change func([]any) []any) (bool, error) {
	old, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	d := json.NewDecoder(bytes.NewReader(old))
	d.UseNumber() // keep every value exactly as it is
	var doc map[string]any
	if err := d.Decode(&doc); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	list, ok := doc["plugins"].([]any)
	if !ok {
		return false, fmt.Errorf("%s has no plugin list", path)
	}
	before, err := json.Marshal(list)
	if err != nil {
		return false, err
	}
	list = change(list)
	after, err := json.Marshal(list)
	if err != nil {
		return false, err
	}
	if bytes.Equal(before, after) {
		return false, nil
	}
	doc["plugins"] = list
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return true, i.replace(path, bytes.NewReader(append(b, '\n')), st.Mode().Perm())
}

// replace writes a file so that readers see the old or the new content, never a
// part of it. The temporary name has no extension that a runtime would read.
func (i *Installer) replace(path string, r io.Reader, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+i.Name+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as it should
	_, err = io.Copy(f, r)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (i *Installer) copyBinary() error {
	src, err := os.ReadFile(i.Binary)
	if err != nil {
		return err
	}
	dst := filepath.Join(i.BinDir, i.Name)
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, src) {
		return nil
	}
	return i.replace(dst, bytes.NewReader(src), 0o755)
}
