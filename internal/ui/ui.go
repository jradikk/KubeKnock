// Package ui serves the web interface. It uses only the public API.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
)

// "make ui" fills this directory. Without it, the server still builds and runs.
//
//go:embed all:dist
var files embed.FS

// policy allows only what the server itself delivers. Even if somebody managed to put
// a script into a host name, the browser would not run it.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Routes adds the pages. Every path that is not a file shows the application, which
// then finds its screen by the path.
func Routes(m *http.ServeMux) {
	dist, err := fs.Sub(files, "dist")
	if err != nil {
		panic(err) // the directory is part of the program
	}
	m.Handle("/", handler(dist)) // "GET /" would conflict with "/api/"
}

func handler(dist fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// These belong to programs, which must not take a page for an answer. Only the
		// question whether an application may connect is a page.
		if p := r.URL.Path; p != "/oauth/authorize" && slices.ContainsFunc([]string{"/api/", "/auth/", "/oauth/", "/.well-known/", "/mcp/"}, func(s string) bool { return strings.HasPrefix(p+"/", s) }) {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if s, err := fs.Stat(dist, name); name == "" || err != nil || s.IsDir() || strings.HasPrefix(name, ".") {
			if strings.HasPrefix(name, "assets/") {
				http.NotFound(w, r) // of an older version
				return
			}
			name = "index.html"
		}
		if _, err := fs.Stat(dist, name); err != nil {
			http.Error(w, "This server was built without the web interface.", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Security-Policy", policy)
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable") // their names change with their content
		}
		if name == "index.html" {
			b, err := fs.ReadFile(dist, name) // ServeFileFS would redirect this name to "/"
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b)
			return
		}
		http.ServeFileFS(w, r, dist, name)
	})
}
