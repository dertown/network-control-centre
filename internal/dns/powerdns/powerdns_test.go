package powerdns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/dns"
	"github.com/dertown/network-control-centre/internal/mocklab"
)

func pdnsServer(t *testing.T, daemon string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}
		if r.URL.Path != "/api/v1/servers/localhost" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"id":"localhost","daemon_type":"` + daemon + `","version":"4.9"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	auth := pdnsServer(t, "authoritative")
	rec := pdnsServer(t, "recursor")
	cases := []struct {
		name, addr, sid, key, want string
	}{
		{"ok", auth.URL, "", "k", ""},
		{"address with api path", auth.URL + "/api/v1/", "", "k", ""},
		{"wrong key", auth.URL, "", "x", "API key was rejected"},
		{"wrong server id", auth.URL, "ns1", "k", `HTTP 404`},
		{"wrong path", auth.URL + "/pdns", "", "k", `HTTP 404`},
		{"recursor", rec.URL, "", "k", "Recursor"},
		{"missing key", auth.URL, "", "", "api_key is missing"},
		{"unreachable", "http://127.0.0.1:1", "", "k", "connect"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := dns.Server{Address: c.addr, Options: map[string]string{}}
			if c.sid != "" {
				s.Options["server_id"] = c.sid
			}
			err := dns.Check(ctx, Provider{}, s, map[string]string{"api_key": c.key})
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestForwarders(t *testing.T) {
	ctx := context.Background()
	rec := mocklab.NewRecursor("rk")
	srv := httptest.NewServer(rec)
	defer srv.Close()
	s := dns.Server{Name: "pdns", Address: "http://auth:8081", Options: map[string]string{"recursor_url": srv.URL}}

	// the Recursor's own key, and the Authoritative key as a fallback
	for _, creds := range []map[string]string{{"api_key": "x", "recursor_api_key": "rk"}, {"api_key": "rk"}} {
		f, err := Provider{}.Forwarders(ctx, s, creds)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(f.Servers, ",") != "203.0.113.53,203.0.113.54" || !f.RecursionDesired || !strings.Contains(f.Source, srv.URL) {
			t.Fatalf("forwarding: %+v", f)
		}
	}

	rec.NoRecurse = true
	if f, _ := (Provider{}).Forwarders(ctx, s, map[string]string{"api_key": "rk"}); f.RecursionDesired {
		t.Fatal("forward-zones should report no recursion")
	}
	rec.Forwarders = nil
	if f, _ := (Provider{}).Forwarders(ctx, s, map[string]string{"api_key": "rk"}); f == nil || len(f.Servers) != 0 {
		t.Fatalf("full recursion: %+v", f)
	}

	if _, err := (Provider{}).Forwarders(ctx, s, map[string]string{"api_key": "wrong"}); err == nil || !strings.Contains(err.Error(), "API key was rejected") {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := (Provider{}).Forwarders(ctx, dns.Server{Address: "http://auth:8081"}, map[string]string{"api_key": "k"}); !errors.Is(err, dns.ErrNoResolver) {
		t.Fatalf("no recursor_url: %v", err)
	}
}

func TestStripPort(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4:53": "1.2.3.4", "1.2.3.4": "1.2.3.4", "[2001:db8::1]:53": "2001:db8::1", "2001:db8::1": "2001:db8::1"} {
		if got := StripPort(in); got != want {
			t.Errorf("StripPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeAuth is a small PowerDNS authoritative API: one zone with a record set that can be
// patched, plus zone creation and deletion.
type fakeAuth struct {
	patched map[string]any
	created map[string]any
	deleted string
}

func (f *fakeAuth) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/servers/localhost")
		switch {
		case path == "/zones" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"name":"z.lan.","kind":"Native","serial":7},{"name":"a.lan.","kind":"Master","serial":1}]`))
		case path == "/zones" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&f.created)
			if f.created["name"] == "dup.lan." {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"Conflict"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
		case path == "/zones/z.lan." && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"name":"z.lan.","rrsets":[
				{"name":"www.z.lan.","type":"A","ttl":60,"records":[{"content":"1.2.3.4","disabled":false},{"content":"9.9.9.9","disabled":true}]},
				{"name":"a.z.lan.","type":"CNAME","ttl":300,"records":[{"content":"www.z.lan.","disabled":false}]},
				{"name":"a.z.lan.","type":"A","ttl":300,"records":[{"content":"5.6.7.8"}]}]}`))
		case path == "/zones/z.lan." && r.Method == http.MethodPatch:
			_ = json.NewDecoder(r.Body).Decode(&f.patched)
			w.WriteHeader(http.StatusNoContent)
		case path == "/zones/z.lan." && r.Method == http.MethodDelete:
			f.deleted = path
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"Could not find domain"}`))
		}
	})
}

func TestZonesRecordsAndApply(t *testing.T) {
	f := &fakeAuth{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	s := dns.Server{Address: srv.URL}
	creds := map[string]string{"api_key": "k"}
	ctx := context.Background()
	var p Provider

	zones, err := p.ListZones(ctx, s, creds)
	if err != nil || len(zones) != 2 || zones[0].Name != "a.lan." || zones[1].Serial != 7 {
		t.Fatalf("zones sorted by name: %+v %v", zones, err)
	}
	rrs, err := p.ListRecords(ctx, s, creds, "z.lan")
	if err != nil || len(rrs) != 3 {
		t.Fatalf("records: %+v %v", rrs, err)
	}
	// sorted by name then type; disabled records are left out
	if rrs[0].Type != "A" || rrs[1].Type != "CNAME" || rrs[2].Name != "www.z.lan." || len(rrs[2].Records) != 1 {
		t.Errorf("records = %+v", rrs)
	}
	if _, err := p.ListRecords(ctx, s, creds, "missing.lan."); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("missing zone: %v", err)
	}

	err = p.Apply(ctx, s, creds, "z.lan.", []dns.Change{
		{Op: dns.Replace, RRSet: dns.RRSet{Name: "new.z.lan", Type: "cname", Records: []string{"target.example.com"}}},
		{Op: dns.Delete, RRSet: dns.RRSet{Name: "old.z.lan.", Type: "A"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sets := f.patched["rrsets"].([]any)
	rep := sets[0].(map[string]any)
	if rep["name"] != "new.z.lan." || rep["type"] != "CNAME" || rep["changetype"] != "REPLACE" || rep["ttl"].(float64) != 3600 {
		t.Errorf("replace = %v", rep)
	}
	if rep["records"].([]any)[0].(map[string]any)["content"] != "target.example.com." {
		t.Errorf("host content should get a trailing dot: %v", rep["records"])
	}
	del := sets[1].(map[string]any)
	if del["changetype"] != "DELETE" || len(del["records"].([]any)) != 0 {
		t.Errorf("delete = %v", del)
	}

	if err := p.CreateZone(ctx, s, creds, dns.ZoneSpec{Name: "n.lan", Nameservers: []string{"ns1.n.lan"}}); err != nil {
		t.Fatal(err)
	}
	if f.created["name"] != "n.lan." || f.created["kind"] != "Native" || f.created["nameservers"].([]any)[0] != "ns1.n.lan." {
		t.Errorf("created = %v", f.created)
	}
	if err := p.CreateZone(ctx, s, creds, dns.ZoneSpec{Name: "dup.lan.", Kind: "Master"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate zone: %v", err)
	}
	if err := p.DeleteZone(ctx, s, creds, "z.lan"); err != nil || f.deleted == "" {
		t.Errorf("delete: %v", err)
	}
	// without an API key nothing is sent
	if _, err := p.ListZones(ctx, s, nil); err == nil {
		t.Error("missing key must fail")
	}
	if err := p.Apply(ctx, dns.Server{Address: "://bad"}, creds, "z.lan.", nil); err == nil {
		t.Error("bad address must fail")
	}
}

func TestCanonicalAndHTTPError(t *testing.T) {
	for _, tc := range []struct{ typ, in, want string }{
		{"CNAME", "a.example.com", "a.example.com."},
		{"CNAME", "a.example.com.", "a.example.com."},
		{"A", " 1.2.3.4 ", "1.2.3.4"},
		{"MX", "10 mail.example.com", "10 mail.example.com."},
		{"TXT", "\"hello\"", "\"hello\""},
	} {
		if got := canonical(tc.typ, tc.in); got != tc.want {
			t.Errorf("canonical(%s,%q) = %q, want %q", tc.typ, tc.in, got, tc.want)
		}
	}
	e := &httpError{Method: "GET", Path: "", Status: 500, Msg: "boom"}
	if !strings.Contains(e.Error(), "GET /:") || !strings.Contains(e.Error(), "500") || !strings.Contains(e.Error(), "boom") {
		t.Errorf("Error() = %s", e.Error())
	}
	if zonePath("a b.lan") != "/zones/a%20b.lan." {
		t.Errorf("zonePath = %s", zonePath("a b.lan"))
	}
}
