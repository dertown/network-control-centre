package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/storage"
)

func TestWriteJSONAndErr(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, 418, "teapot")
	if rec.Code != 418 || rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"error":"teapot"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestReadJSON(t *testing.T) {
	var v struct{ A int }
	rec := httptest.NewRecorder()
	if !readJSON(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"A":3}`)), &v) || v.A != 3 {
		t.Fatal("valid body rejected")
	}
	rec = httptest.NewRecorder()
	if readJSON(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"B":3}`)), &v) || rec.Code != 400 {
		t.Fatalf("unknown field should be 400, got %d", rec.Code)
	}
}

func TestActorWithoutSession(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if sessionFrom(r) != nil || actor(r) != "anonymous" {
		t.Fatal("no session expected")
	}
}

func TestLoginLimiter(t *testing.T) {
	l := &loginLimiter{hits: map[string][]time.Time{}}
	for i := 0; i < 10; i++ {
		if !l.allow("1.2.3.4") {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if l.allow("1.2.3.4") {
		t.Fatal("11th attempt should be refused")
	}
	if !l.allow("5.6.7.8") {
		t.Fatal("other addresses are independent")
	}
	l.hits["1.2.3.4"] = []time.Time{time.Now().Add(-10 * time.Minute)}
	if !l.allow("1.2.3.4") {
		t.Fatal("old attempts should expire")
	}
}

func TestSecHeaders(t *testing.T) {
	s := &Server{}
	h := s.secHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("%v", rec.Header())
	}
}

func TestStaticHandler(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.static().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(rec.Body.String(), "not built") {
		t.Fatal("placeholder page expected")
	}
	s.UI = fstest.MapFS{
		"index.html":  {Data: []byte("<html>app")},
		"assets/a.js": {Data: []byte("js")},
		"favicon.svg": {Data: []byte("svg")},
	}
	get := func(p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.static().ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		return rec
	}
	if r := get("/assets/a.js"); r.Code != 200 || !strings.Contains(r.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", r.Code, r.Header())
	}
	if r := get("/assets/gone.js"); r.Code != 404 {
		t.Fatalf("missing asset: %d", r.Code)
	}
	if r := get("/some/route"); r.Code != 200 || r.Body.String() != "<html>app" {
		t.Fatalf("spa fallback: %d %q", r.Code, r.Body.String())
	}
}

func TestStorageHelpers(t *testing.T) {
	if wifiSecretPath(&core.Target{Name: "rtr"}, "7") != "wifi/rtr/7" {
		t.Fatal("wifiSecretPath")
	}
	inv := &storage.Inventory{Shares: []storage.Share{{Name: "media"}}}
	if !hasShare(inv, "media") || hasShare(inv, "other") {
		t.Fatal("hasShare")
	}
}
