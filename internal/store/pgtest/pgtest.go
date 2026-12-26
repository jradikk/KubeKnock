// Package pgtest starts a throwaway PostgreSQL for unit tests. It listens only on a
// socket in a temporary directory.
package pgtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Start returns the URL of an empty database that is removed after the test.
func Start(t testing.TB) string {
	t.Helper()
	bins, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	if len(bins) == 0 {
		t.Fatal("PostgreSQL is not installed; run make setup-host")
	}
	bin := bins[len(bins)-1]
	dir, err := os.MkdirTemp("", "pg") // short, because a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	data := filepath.Join(dir, "d")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(filepath.Join(bin, name), args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	run("initdb", "-D", data, "-U", "test", "-A", "trust", "--no-sync", "-E", "UTF8", "--locale=C")
	opts := []string{"-k " + dir, "-h ''", "-F", "-c max_connections=50", "-c shared_buffers=16MB"}
	run("pg_ctl", "-D", data, "-w", "-l", filepath.Join(dir, "log"), "-o", strings.Join(opts, " "), "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-w", "-m", "immediate", "stop") })
	return "postgres://test@/postgres?host=" + dir
}
