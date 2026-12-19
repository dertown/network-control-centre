package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/config"
	"github.com/dertown/network-control-centre/internal/store"
)

func TestNewLogger(t *testing.T) {
	for _, c := range []config.LogConfig{{}, {Format: "JSON", Level: "debug"}, {Level: "warning"}, {Level: "error"}} {
		if newLogger(c) == nil {
			t.Fatalf("%+v", c)
		}
	}
	if newLogger(config.LogConfig{Level: "debug"}).Enabled(nil, -4) == false {
		t.Fatal("debug level should enable debug logs")
	}
}

func TestBuildVault(t *testing.T) {
	st, err := store.OpenPath(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var cfg config.Config
	cfg.Vault.Backend = "local"
	if v, err := buildVault(cfg, st); err != nil || v == nil {
		t.Fatalf("local: %v", err)
	}
	cfg.Vault.Backend = "other"
	if _, err := buildVault(cfg, st); err == nil || !strings.Contains(err.Error(), "unknown vault backend") {
		t.Fatalf("unknown backend: %v", err)
	}
}

func writeConfig(t *testing.T, listen string, plain bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ncc.yaml")
	body := "listen: \"" + listen + "\"\n"
	if plain {
		body += "plain_http: true\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHealthcheck(t *testing.T) {
	ready := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ready" || !ready {
			http.Error(w, "no", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	cfg := writeConfig(t, "127.0.0.1:"+port, true)
	if healthcheck(cfg) != 0 {
		t.Fatal("a ready server should pass")
	}
	ready = false
	if healthcheck(cfg) != 1 {
		t.Fatal("a server that is not ready should fail")
	}
	if healthcheck(filepath.Join(t.TempDir(), "missing.yaml")) != 1 {
		t.Fatal("an unreadable config should fail")
	}
	srv.Close()
	if healthcheck(cfg) != 1 {
		t.Fatal("nothing listening should fail")
	}
}

func TestSelfSignedTLS(t *testing.T) {
	dir := t.TempDir()
	crt, key, err := selfSignedTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Fatalf("should cover localhost: %v", err)
	}
	if fi, _ := os.Stat(key); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode())
	}
	crt2, _, err := selfSignedTLS(dir)
	if err != nil || crt2 != crt {
		t.Fatal("an existing pair must be reused")
	}
	before, _ := os.ReadFile(crt)
	selfSignedTLS(dir)
	after, _ := os.ReadFile(crt)
	if string(before) != string(after) {
		t.Fatal("certificate must not be regenerated")
	}
}
