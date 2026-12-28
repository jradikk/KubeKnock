package ui

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHandler(t *testing.T) {
	h := handler(fstest.MapFS{"index.html": {Data: []byte("app")}, "assets/a-1.js": {Data: []byte("js")}, "icon.png": {Data: []byte("png")}, ".gitkeep": {}})
	for path, want := range map[string]struct {
		code        int
		body, cache string
	}{
		"/": {200, "app", ""}, "/index.html": {200, "app", ""}, "/approvals": {200, "app", ""}, "/.gitkeep": {200, "app", ""}, "/assets/a-1.js": {200, "js", "immutable"}, "/assets": {200, "app", ""},
		"/assets/old.js": {404, "", ""}, "/api/v2/x": {404, "", ""}, "/auth/x": {404, "", ""}, "/icon.png": {200, "png", ""}, "/oauth/authorize": {200, "app", ""}, "/oauth/token": {404, "", ""}, "/.well-known/x": {404, "", ""}, "/mcp": {404, "", ""}, "/../../etc/passwd": {200, "app", ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want.code || want.body != "" && w.Body.String() != want.body || !strings.Contains(w.Header().Get("Cache-Control"), want.cache) {
			t.Errorf("%s: %d %q %q", path, w.Code, w.Body, w.Header().Get("Cache-Control"))
		}
		if w.Code == 200 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s has no content policy", path)
		}
	}
	w := httptest.NewRecorder()
	handler(fstest.MapFS{}).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 404 || !strings.Contains(w.Body.String(), "without the web interface") {
		t.Error(w.Code, w.Body)
	}
}
