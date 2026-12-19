package kea_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/dhcp/kea"
)

// fakeKea answers Kea control commands from a table of canned replies and records the
// commands it received.
func fakeKea(t *testing.T, replies map[string]string, seen *[]map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		json.Unmarshal(b, &req)
		cmd, _ := req["command"].(string)
		if seen != nil {
			*seen = append(*seen, req)
		}
		if u, _, _ := r.BasicAuth(); u == "bad" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rep, ok := replies[cmd]
		if !ok {
			rep = `[{"result":2,"text":"unknown command"}]`
		}
		io.WriteString(w, rep)
	}))
}

const config = `[{"result":0,"arguments":{"Dhcp4":{"valid-lifetime":3600,"subnet4":[
 {"id":1,"subnet":"10.0.0.5/24","pools":[{"pool":"10.0.0.10 - 10.0.0.50"}],
  "option-data":[{"name":"routers","data":"10.0.0.1, 10.0.0.2"}],"user-context":{"name":"LAN"},
  "reservations":[{"hw-address":"AA-BB-CC-DD-EE-01","ip-address":"10.0.0.7","hostname":"printer"}]},
 {"id":9,"subnet":"not-a-subnet"}],
 "shared-networks":[{"name":"Guests","subnet4":[{"id":2,"subnet":"10.1.0.0/24","valid-lifetime":600,"pools":[{"pool":"junk"}]}]}]}}}]`

const leases = `[{"result":0,"arguments":{"leases":[
 {"ip-address":"10.0.0.7","hw-address":"aa:bb:cc:dd:ee:01","subnet-id":1,"valid-lft":3600,"cltt":1000,"state":0},
 {"ip-address":"10.0.0.20","hw-address":"AA:BB:CC:DD:EE:02","hostname":"laptop.","subnet-id":1,"valid-lft":3600,"cltt":1000,"state":0},
 {"ip-address":"10.0.0.21","hw-address":"aa:bb:cc:dd:ee:03","subnet-id":1,"valid-lft":4294967295,"cltt":1000,"state":2}]}}]`

func server(url string) dhcp.Server {
	return dhcp.Server{Name: "k", Kind: "kea", Address: url}
}

func TestKind(t *testing.T) {
	if (kea.Provider{}).Kind() != "kea" {
		t.Error("kind")
	}
}

func TestReadBuildsScopesAndLeases(t *testing.T) {
	srv := fakeKea(t, map[string]string{"config-get": config, "lease4-get-all": leases}, nil)
	defer srv.Close()
	inv, err := kea.Provider{}.Read(context.Background(), server(srv.URL+"/"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Scopes) != 2 || !inv.CanRelease || !inv.CanRenew {
		t.Fatalf("scopes %d release %v renew %v", len(inv.Scopes), inv.CanRelease, inv.CanRenew)
	}
	lan, guests := inv.Scopes[0], inv.Scopes[1]
	if lan.Subnet != "10.0.0.0/24" || lan.Name != "LAN" || lan.Gateway != "10.0.0.1" || lan.LeaseSecs != 3600 || len(lan.Pools) != 1 {
		t.Errorf("lan scope = %+v", lan)
	}
	if guests.Name != "Guests" || guests.LeaseSecs != 600 {
		t.Errorf("guest scope = %+v", guests)
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "10.1.0.0/24") {
		t.Errorf("warnings = %v", inv.Warnings)
	}
	// the reservation appears once (not again as a dynamic lease), then two dynamic leases
	if len(inv.Leases) != 3 {
		t.Fatalf("leases = %+v", inv.Leases)
	}
	if r := inv.Leases[0]; !r.Reservation || r.MAC != "aa:bb:cc:dd:ee:01" || r.Hostname != "printer" {
		t.Errorf("reservation = %+v", r)
	}
	if l := inv.Leases[1]; l.Hostname != "laptop" || l.State != "Active" || l.Expires == nil || l.Expires.Unix() != 4600 {
		t.Errorf("lease = %+v", l)
	}
	if l := inv.Leases[2]; l.State != "Expired" || l.Expires != nil {
		t.Errorf("infinite lease = %+v", l)
	}
}

func TestReadWithoutLeaseHook(t *testing.T) {
	srv := fakeKea(t, map[string]string{"config-get": config,
		"lease4-get-all": `[{"result":2,"text":"command not supported"}]`}, nil)
	defer srv.Close()
	inv, err := kea.Provider{}.Read(context.Background(), server(srv.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	if inv.CanRelease || inv.CanRenew || len(inv.Warnings) == 0 || !strings.Contains(inv.Warnings[len(inv.Warnings)-1], "lease_cmds") {
		t.Errorf("inv = %+v", inv)
	}
}

func TestReadErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (kea.Provider{}).Read(ctx, server("192.168.1.2:8000"), nil); err == nil || !strings.Contains(err.Error(), "URL") {
		t.Errorf("non-URL address: %v", err)
	}
	srv := fakeKea(t, map[string]string{"config-get": config}, nil)
	defer srv.Close()
	if _, err := (kea.Provider{}).Read(ctx, server(srv.URL), map[string]string{"username": "bad"}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("401: %v", err)
	}
	bad := fakeKea(t, map[string]string{"config-get": `not json`}, nil)
	defer bad.Close()
	if _, err := (kea.Provider{}).Read(ctx, server(bad.URL), nil); err == nil {
		t.Error("garbage answer must fail")
	}
	empty := fakeKea(t, map[string]string{"config-get": `[]`}, nil)
	defer empty.Close()
	if _, err := (kea.Provider{}).Read(ctx, server(empty.URL), nil); err == nil || !strings.Contains(err.Error(), "empty answer") {
		t.Errorf("empty list: %v", err)
	}
	// a single-object reply (DHCPv4 socket) with an error result
	one := fakeKea(t, map[string]string{"config-get": `{"result":1,"text":"boom"}`}, nil)
	defer one.Close()
	if _, err := (kea.Provider{}).Read(ctx, server(one.URL), nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("error result: %v", err)
	}
}

func TestReleaseAndRenew(t *testing.T) {
	var seen []map[string]any
	srv := fakeKea(t, map[string]string{
		"lease4-del":    `[{"result":0}]`,
		"lease4-update": `[{"result":0}]`,
		"lease4-get":    `[{"result":0,"arguments":{"ip-address":"10.0.0.20","state":0,"cltt":5}}]`,
	}, &seen)
	defer srv.Close()
	ctx := context.Background()
	res := kea.Provider{}.Release(ctx, server(srv.URL), nil, []dhcp.Lease{{IP: "10.0.0.20"}, {IP: "10.0.0.21"}})
	if len(res) != 2 || !res[0].OK || !res[1].OK {
		t.Errorf("release = %+v", res)
	}
	seen = nil
	res = kea.Provider{}.Renew(ctx, server(srv.URL), nil, []dhcp.Lease{{IP: "10.0.0.20"}})
	if len(res) != 1 || !res[0].OK {
		t.Fatalf("renew = %+v", res)
	}
	if len(seen) != 2 || seen[1]["command"] != "lease4-update" {
		t.Fatalf("commands = %v", seen)
	}
	args := seen[1]["arguments"].(map[string]any)
	if args["cltt"].(float64) <= 5 {
		t.Errorf("cltt not refreshed: %v", args["cltt"])
	}

	// an inactive lease is not renewed; a failing server reports per-lease errors
	inactive := fakeKea(t, map[string]string{"lease4-get": `[{"result":0,"arguments":{"ip-address":"10.0.0.9","state":2}}]`}, nil)
	defer inactive.Close()
	res = kea.Provider{}.Renew(ctx, server(inactive.URL), nil, []dhcp.Lease{{IP: "10.0.0.9"}})
	if res[0].OK || !strings.Contains(res[0].Error, "not an active lease") {
		t.Errorf("inactive renew = %+v", res)
	}
	res = kea.Provider{}.Release(ctx, server(inactive.URL), nil, []dhcp.Lease{{IP: "10.0.0.9"}})
	if res[0].OK || res[0].Error == "" {
		t.Errorf("release on failing server = %+v", res)
	}
}
