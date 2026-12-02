package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// A tab opened before an upgrade asks for the old build's files: those must be a 404, not the
// app page, or the browser fails them as broken modules instead of reloading.
func TestStaticMissingAssetIs404(t *testing.T) {
	s := &Server{UI: fstest.MapFS{
		"index.html":             {Data: []byte("<!doctype html><div id=root></div>")},
		"assets/Topology-new.js": {Data: []byte("export const Topology = 1")},
	}}
	h := s.static()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}

	if w := get("/assets/Topology-new.js"); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("current asset: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	if w := get("/assets/Topology-old.js"); w.Code != 404 || strings.Contains(w.Body.String(), "<!doctype html>") {
		t.Fatalf("old asset should be a plain 404, got %d %q", w.Code, w.Body.String())
	}
	if w := get("/topology"); w.Code != 200 || !strings.Contains(w.Body.String(), "id=root") || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("app routes should get index.html: %d", w.Code)
	}
}
