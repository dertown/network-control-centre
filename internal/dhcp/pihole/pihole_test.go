package pihole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dertown/network-control-centre/internal/dhcp"
)

func TestParseHost(t *testing.T) {
	for _, tc := range []struct{ in, mac, ip, name string }{
		{"aa:bb:cc:dd:ee:ff,192.168.1.20,printer", "aa:bb:cc:dd:ee:ff", "192.168.1.20", "printer"},
		{"printer,192.168.1.20,AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "192.168.1.20", "printer"},
		{"aa:bb:cc:dd:ee:ff,192.168.1.21", "aa:bb:cc:dd:ee:ff", "192.168.1.21", ""},
		{"id:01:02,set:lan,[fe80::1],192.168.1.5", "", "192.168.1.5", ""},
		{" , ", "", "", ""},
	} {
		mac, ip, name := parseHost(tc.in)
		if mac != tc.mac || ip != tc.ip || name != tc.name {
			t.Errorf("parseHost(%q) = %q %q %q", tc.in, mac, ip, name)
		}
	}
}

func TestSubnetOf(t *testing.T) {
	for _, tc := range []struct{ start, mask, want string }{
		{"192.168.1.50", "255.255.255.0", "192.168.1.0/24"},
		{"10.1.2.3", "255.255.0.0", "10.1.0.0/16"},
		{"192.168.7.9", "", "192.168.7.0/24"},        // Pi-hole's default: the interface's
		{"192.168.7.9", "0.0.0.0", "192.168.7.0/24"}, // unset netmask
		{"not-an-ip", "255.255.255.0", ""},
		{"fe80::1", "255.255.255.0", ""},
	} {
		if got := subnetOf(tc.start, tc.mask); got != tc.want {
			t.Errorf("subnetOf(%q,%q) = %q, want %q", tc.start, tc.mask, got, tc.want)
		}
	}
}

func TestLeaseDuration(t *testing.T) {
	for in, want := range map[string]string{
		"": "1h", " 24h ": "24h", "1d": "24h", "2w": "336h", "45m": "45m", "3600": "3600s", "xd": "xd",
	} {
		if got := leaseDuration(in); got != want {
			t.Errorf("leaseDuration(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakePihole is a Pi-hole v6 API with one DHCP configuration.
type fakePihole struct {
	mu        sync.Mutex
	password  string
	deleted   []string
	reserved  []string
	loggedIn  bool
	loggedOut bool
}

func (f *fakePihole) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/api")
		switch {
		case path == "/auth" && r.Method == http.MethodPost:
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["password"] != f.password {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"session":{"valid":false,"message":"password incorrect"}}`))
				return
			}
			f.loggedIn = true
			w.Write([]byte(`{"session":{"valid":true,"sid":"S1"}}`))
		case path == "/auth" && r.Method == http.MethodDelete:
			f.loggedOut = true
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("X-FTL-SID") != "S1":
			w.WriteHeader(http.StatusUnauthorized)
		case path == "/config/dhcp":
			w.Write([]byte(`{"config":{"dhcp":{"active":false,"start":"192.168.1.50","end":"192.168.1.150","router":"192.168.1.1",
				"netmask":"255.255.255.0","leaseTime":"1d","hosts":["aa:bb:cc:dd:ee:01,192.168.1.20,nas","garbage"]}}}`))
		case path == "/dhcp/leases":
			w.Write([]byte(`{"leases":[
				{"expires":2000000000,"name":"*","hwaddr":"AA-BB-CC-DD-EE-02","ip":"192.168.1.60"},
				{"expires":0,"name":"nas","hwaddr":"aa:bb:cc:dd:ee:01","ip":"192.168.1.20"},
				{"expires":0,"name":"v6","hwaddr":"aa:bb:cc:dd:ee:03","ip":"fe80::1"}]}`))
		case strings.HasPrefix(path, "/dhcp/leases/") && r.Method == http.MethodDelete:
			ip := strings.TrimPrefix(path, "/dhcp/leases/")
			if ip == "192.168.1.99" {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":{"message":"no such lease","hint":"check the address"}}`))
				return
			}
			f.deleted = append(f.deleted, ip)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(path, "/config/dhcp/hosts/") && r.Method == http.MethodPut:
			f.reserved = append(f.reserved, strings.TrimPrefix(r.URL.Path, "/api/config/dhcp/hosts/"))
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
}

func srvFor(f *fakePihole) (*httptest.Server, dhcp.Server) {
	ts := httptest.NewServer(f.handler())
	return ts, dhcp.Server{Name: "p", Kind: "pihole", Address: ts.URL + "/admin/"}
}

func TestKind(t *testing.T) {
	if (Provider{}).Kind() != "pihole" {
		t.Error("kind")
	}
}

func TestRead(t *testing.T) {
	f := &fakePihole{password: "pw"}
	ts, s := srvFor(f)
	defer ts.Close()
	inv, err := Provider{}.Read(context.Background(), s, map[string]string{"password": "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !f.loggedOut {
		t.Error("session should be closed after reading")
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "switched off") {
		t.Errorf("warnings = %v", inv.Warnings)
	}
	sc := inv.Scopes[0]
	if sc.Subnet != "192.168.1.0/24" || sc.LeaseSecs != 86400 || sc.Gateway != "192.168.1.1" || sc.Active {
		t.Errorf("scope = %+v", sc)
	}
	// reservation first (garbage entry skipped), then one dynamic lease (v6 and duplicate skipped)
	if len(inv.Leases) != 2 || !inv.Leases[0].Reservation || inv.Leases[0].Hostname != "nas" {
		t.Fatalf("leases = %+v", inv.Leases)
	}
	if l := inv.Leases[1]; l.MAC != "aa:bb:cc:dd:ee:02" || l.Hostname != "" || l.Expires == nil || l.State != "Active" {
		t.Errorf("dynamic lease = %+v", l)
	}
	if !inv.CanRelease || !inv.CanReserve {
		t.Error("pihole supports release and reserve")
	}
}

func TestLoginFailures(t *testing.T) {
	f := &fakePihole{password: "pw"}
	ts, s := srvFor(f)
	defer ts.Close()
	ctx := context.Background()
	if _, err := (Provider{}).Read(ctx, s, map[string]string{"password": "wrong"}); err == nil || !strings.Contains(err.Error(), "password incorrect") {
		t.Errorf("wrong password: %v", err)
	}
	bad := s
	bad.Address = "192.168.1.10"
	if _, err := (Provider{}).Read(ctx, bad, nil); err == nil || !strings.Contains(err.Error(), "URL") {
		t.Errorf("non-URL: %v", err)
	}
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	s.Address = old.URL
	if _, err := (Provider{}).Read(ctx, s, nil); err == nil || !strings.Contains(err.Error(), "v6") {
		t.Errorf("v5 server: %v", err)
	}
}

func TestReleaseAndReserve(t *testing.T) {
	f := &fakePihole{password: "pw"}
	ts, s := srvFor(f)
	defer ts.Close()
	creds := map[string]string{"password": "pw"}
	ctx := context.Background()
	res := Provider{}.Release(ctx, s, creds, []dhcp.Lease{{IP: "192.168.1.60"}, {IP: "192.168.1.99"}})
	if !res[0].OK || res[1].OK || !strings.Contains(res[1].Error, "no such lease (check the address)") {
		t.Errorf("release = %+v", res)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "192.168.1.60" {
		t.Errorf("deleted = %v", f.deleted)
	}
	res = Provider{}.Reserve(ctx, s, creds, []dhcp.Reservation{
		{MAC: "aa:bb:cc:dd:ee:09", IP: "192.168.1.30", Hostname: "cam"},
		{MAC: "aa:bb:cc:dd:ee:0a", IP: "192.168.1.31"},
	})
	if !res[0].OK || !res[1].OK || len(f.reserved) != 2 || f.reserved[0] != "aa:bb:cc:dd:ee:09,192.168.1.30,cam" || f.reserved[1] != "aa:bb:cc:dd:ee:0a,192.168.1.31" {
		t.Errorf("reserve = %+v / %v", res, f.reserved)
	}
	// a failed sign-in becomes an error on every item
	res = Provider{}.Release(ctx, s, map[string]string{"password": "x"}, []dhcp.Lease{{IP: "1.1.1.1"}, {IP: "2.2.2.2"}})
	res2 := Provider{}.Reserve(ctx, s, map[string]string{"password": "x"}, []dhcp.Reservation{{IP: "3.3.3.3"}})
	if len(res) != 2 || res[0].OK || res[0].Error == "" || res2[0].OK || res2[0].Error == "" {
		t.Errorf("failed login = %+v %+v", res, res2)
	}
}
