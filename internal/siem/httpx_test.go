package siem

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
)

type stubProvider struct{ kind string }

func (s stubProvider) Kind() string { return s.kind }
func (stubProvider) Test(context.Context, Target, map[string]string) (*Result, error) {
	return &Result{}, nil
}
func (stubProvider) Send(context.Context, Target, map[string]string, []Event) (*Result, error) {
	return &Result{}, nil
}

func TestRegistry(t *testing.T) {
	Register(stubProvider{"zz-siem"}, catalog.Vendor{Label: "Stub"})
	Register(stubProvider{"aa-siem"})
	if p, err := Get("zz-siem"); err != nil || p.Kind() != "zz-siem" {
		t.Fatalf("Get = %v %v", p, err)
	}
	if _, err := Get("nope"); err == nil {
		t.Error("unknown kind must fail")
	}
	if k := Kinds(); !slices.IsSorted(k) || !slices.Contains(k, "aa-siem") {
		t.Errorf("Kinds = %v", k)
	}
}

func TestCommonFieldsKeys(t *testing.T) {
	var keys []string
	for _, f := range CommonFields() {
		keys = append(keys, f.Key)
	}
	for _, want := range []string{OptAudit, OptNetwork, OptBackfill, OptMinSeverity} {
		if !slices.Contains(keys, want) {
			t.Errorf("CommonFields lacks %s", want)
		}
	}
}

func TestTestEvent(t *testing.T) {
	e := TestEvent("derek")
	if e.Source != SourceTest || e.Type != "ncc.test" || e.Actor != "derek" || e.Message == "" {
		t.Errorf("event = %+v", e)
	}
}

func TestSnippet(t *testing.T) {
	if got := Snippet([]byte("  short  ")); got != "short" {
		t.Errorf("short = %q", got)
	}
	long := Snippet([]byte(strings.Repeat("x", 400)))
	if !strings.HasSuffix(long, "…") || len([]rune(long)) != 301 {
		t.Errorf("long snippet has %d runes", len([]rune(long)))
	}
}

func TestPartialError(t *testing.T) {
	inner := errors.New("down")
	var err error = &PartialError{Sent: 2, Err: inner}
	var pe *PartialError
	if err.Error() != "down" || !errors.Is(err, inner) || !errors.As(err, &pe) || pe.Sent != 2 {
		t.Errorf("PartialError misbehaves: %v", err)
	}
}

func TestStatusErr(t *testing.T) {
	for code, want := range map[int]string{401: "refused the credentials", 403: "may not do that", 404: "not found", 500: "answered 500"} {
		err := StatusErr("Splunk", code, []byte("body"))
		if !strings.Contains(err.Error(), "Splunk") || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "body") {
			t.Errorf("StatusErr(%d) = %v", code, err)
		}
	}
}

func TestBaseURL(t *testing.T) {
	if u, err := BaseURL("X", " https://h:8088/ "); err != nil || u != "https://h:8088" {
		t.Errorf("BaseURL = %q %v", u, err)
	}
	if _, err := BaseURL("X", "h:8088"); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("missing scheme: %v", err)
	}
	if _, err := BaseURL("X", "http://bad host"); err == nil {
		t.Error("unparseable URL must fail")
	}
}

func TestHostOf(t *testing.T) {
	if hostOf("https://splunk.lan:8089/services") != "splunk.lan:8089" {
		t.Error("host with port")
	}
	if hostOf("://") != "://" {
		t.Error("unparseable input comes back unchanged")
	}
}

func TestHTTPDo(t *testing.T) {
	var gotUA, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA, gotAuth = r.Header.Get("User-Agent"), r.Header.Get("Authorization")
		b := make([]byte, 16)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	h := NewHTTP(Target{Options: map[string]string{}}, srv.URL, OptFingerprint, 5*time.Second)
	h.Headers["Authorization"] = "Bearer t"
	code, body, err := h.Do(context.Background(), http.MethodPost, srv.URL, []byte("payload"), map[string]string{"X-A": "1"})
	if err != nil || code != 202 || string(body) != "ok" {
		t.Fatalf("Do = %d %q %v", code, body, err)
	}
	if gotBody != "payload" || gotAuth != "Bearer t" || !strings.HasPrefix(gotUA, "ncc/") {
		t.Errorf("request: body=%q auth=%q ua=%q", gotBody, gotAuth, gotUA)
	}
	if _, _, err := h.Do(context.Background(), "BAD METHOD", srv.URL, nil, nil); err == nil {
		t.Error("invalid method must fail")
	}
}

// TestPinFlow shows trust on first use for a self-signed HTTPS endpoint: Pin records the
// fingerprint it saw (once), and a scoped pin is stored with its host.
func TestPinFlow(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	h := NewHTTP(Target{Options: map[string]string{}}, srv.URL, OptFingerprint, 5*time.Second)
	res := &Result{}
	h.Pin(res) // nothing seen yet
	if res.OptionUpdates != nil {
		t.Error("nothing to pin before a connection")
	}
	if _, _, err := h.Do(context.Background(), http.MethodGet, srv.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
	h.Pin(res)
	fp := res.OptionUpdates[OptFingerprint]
	if len(fp) != 64 {
		t.Fatalf("pin = %q", fp)
	}

	// with the pin stored, the client is pinned and Pin adds nothing
	pinned := NewHTTP(Target{Options: map[string]string{OptFingerprint: fp}}, srv.URL, OptFingerprint, 5*time.Second)
	if _, _, err := pinned.Do(context.Background(), http.MethodGet, srv.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
	res2 := &Result{}
	pinned.Pin(res2)
	if res2.OptionUpdates != nil {
		t.Error("already pinned")
	}

	// a second endpoint's pin is stored as "host fingerprint"
	scoped := NewHTTP(Target{Options: map[string]string{}}, srv.URL, "api_fp", 5*time.Second)
	scoped.Do(context.Background(), http.MethodGet, srv.URL, nil, nil)
	res3 := &Result{}
	scoped.Pin(res3)
	if v := res3.OptionUpdates["api_fp"]; !strings.HasPrefix(v, hostOf(srv.URL)+" ") {
		t.Errorf("scoped pin = %q", v)
	}
	// a pin stored for another host is ignored (starts over)
	other := NewHTTP(Target{Options: map[string]string{"api_fp": "other.host " + fp}}, srv.URL, "api_fp", 5*time.Second)
	if _, _, err := other.Do(context.Background(), http.MethodGet, srv.URL, nil, nil); err != nil {
		t.Errorf("pin for another host must not apply: %v", err)
	}

	// plain HTTP endpoints have nothing to pin
	plain := NewHTTP(Target{Options: map[string]string{}}, "http://x.lan", OptFingerprint, time.Second)
	res4 := &Result{}
	plain.Pin(res4)
	if res4.OptionUpdates != nil {
		t.Error("plain http is never pinned")
	}
}
