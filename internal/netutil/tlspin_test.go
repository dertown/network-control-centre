package netutil_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/netutil"
)

func TestFingerprintHelpers(t *testing.T) {
	fp := netutil.Fingerprint([]byte("abc"))
	if len(fp) != 64 || fp != strings.ToLower(fp) || strings.Contains(fp, ":") {
		t.Errorf("fingerprint %q should be 64 lower-case hex chars", fp)
	}
	if got := netutil.NormFingerprint(" AA:bb cc "); got != "aabbcc" {
		t.Errorf("NormFingerprint = %q", got)
	}
}

func TestTLSConfigVerifyKeepsChecks(t *testing.T) {
	cfg, p := netutil.TLSConfig("verify", "")
	if cfg.InsecureSkipVerify || cfg.VerifyConnection != nil {
		t.Error("verify mode must keep normal CA checks")
	}
	if p.Seen() != "" {
		t.Error("nothing seen yet")
	}
}

// TestPinning drives real handshakes against a self-signed TLS server.
func TestPinning(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	defer srv.Close()
	good := netutil.Fingerprint(srv.Certificate().Raw)

	// verify mode rejects the self-signed certificate
	hc, _ := netutil.NewClient("verify", "", 5*time.Second)
	if _, err := hc.Get(srv.URL); err == nil {
		t.Error("verify mode should reject a self-signed certificate")
	}

	// trust on first use: accepted, and the fingerprint is reported
	hc, p := netutil.NewClient("pin", "", 5*time.Second)
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if p.Seen() != good {
		t.Errorf("Seen = %q, want %q", p.Seen(), good)
	}

	// the right pin (in a different notation) is accepted; the transport is shared by pin
	pin := strings.ToUpper(good)
	hc, p = netutil.NewClient("pin", pin, 5*time.Second)
	resp, err = hc.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	hc2, _ := netutil.NewClient("pin", good, 5*time.Second)
	if hc.Transport != hc2.Transport {
		t.Error("clients with the same pin should share a transport")
	}
	if p.Seen() != good {
		t.Errorf("pinned Seen = %q", p.Seen())
	}

	// a wrong pin is refused and the error says the fingerprint changed
	hc, _ = netutil.NewClient("pin", strings.Repeat("00", 32), 5*time.Second)
	if _, err := hc.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "fingerprint changed") {
		t.Errorf("wrong pin error = %v", err)
	}

	// unknown modes behave like verify and share one transport
	a, _ := netutil.NewClient("", "", time.Second)
	b, _ := netutil.NewClient("verify", "ignored", time.Second)
	if a.Transport != b.Transport {
		t.Error("verify-like modes should share a transport")
	}
}
