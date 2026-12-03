package api_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/api"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dnslog"
	"github.com/dertown/network-control-centre/internal/mocklab"
)

// TestFlows checks the data-flow view of the map against the mock lab: the DNS servers each
// network is handed, VMs linked to their host, and lookups of home-network names turned into
// links between devices.
func TestFlows(t *testing.T) {
	_, srv := newNCCServer(t)
	srv.DNSLog = &dnslog.Collector{DB: srv.Store.DB}
	ncc := httptestServer(t, srv)
	unifi := httptest.NewTLSServer(mocklab.UniFiHomelab())
	defer unifi.Close()
	pve := httptest.NewTLSServer(mocklab.Proxmox("tok", "pw"))
	defer pve.Close()
	pdns := httptest.NewServer(mocklab.NewPowerDNS("k"))
	defer pdns.Close()

	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: ncc, hc: &http.Client{Jar: jar}}
	c.do("POST", "/api/setup", map[string]string{"username": "derek", "password": "a-long-password", "vault_passphrase": "vault passphrase 1"}, nil)
	var login struct {
		CSRF string `json:"csrf"`
	}
	c.do("POST", "/api/login", map[string]string{"username": "derek", "password": "a-long-password"}, &login)
	c.csrf = login.CSRF
	add := func(body map[string]any) int64 {
		var tgt core.Target
		if code := c.do("POST", "/api/targets", body, &tgt); code != 201 {
			t.Fatalf("create %v: %d", body["name"], code)
		}
		return tgt.ID
	}
	ids := []int64{
		add(map[string]any{"kind": "unifi", "category": "device", "name": "dream-router", "address": unifi.URL,
			"credentials": map[string]string{"username": "ncc", "password": "demo-password"}}),
		add(map[string]any{"kind": "proxmox", "category": "hypervisor", "name": "homelab", "address": pve.URL,
			"credentials": map[string]string{"token_id": "ncc@pve!monitor", "token_secret": "tok"}}),
		add(map[string]any{"kind": "powerdns", "category": "dns", "name": "ns1", "address": pdns.URL,
			"credentials": map[string]string{"api_key": "k"}}),
	}
	desk := netip.MustParseAddr("192.168.1.80")
	for i := 0; i < 3; i++ {
		srv.DNSLog.Add(dnslog.Query{From: desk, Name: "pve1.home.lan", Time: time.Now()})
	}
	srv.DNSLog.Add(dnslog.Query{From: desk, Name: "old.home.lan", Time: time.Now()})
	srv.DNSLog.Add(dnslog.Query{From: desk, Name: "www.youtube.com", Time: time.Now()})

	pve1 := "inferred:aa:bb:cc:00:00:04:9"
	var v api.FlowView
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, id := range ids {
			c.do("POST", "/api/targets/"+itoa(id)+"/poll", nil, nil)
		}
		v = api.FlowView{}
		if code := c.do("GET", "/api/flows?window=session", nil, &v); code != 200 {
			t.Fatalf("flows: %d", code)
		}
		runsOn := 0
		for _, l := range v.Links {
			if l.Kind == "runs-on" && l.To == pve1 {
				runsOn++
			}
		}
		if runsOn > 0 && len(v.Clients) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var lookup *api.FlowLink
	runsOn := 0
	for i, l := range v.Links {
		if l.Kind == "lookup" && l.From == "de:ad:00:00:00:05" && l.To == pve1 {
			lookup = &v.Links[i]
		}
		if l.Kind == "runs-on" && l.To == pve1 {
			runsOn++
		}
	}
	if lookup == nil || lookup.Count != 3 || len(lookup.Names) != 1 || lookup.Names[0] != "pve1.home.lan" {
		t.Errorf("desk-pc -> pve1 lookup: %+v (links %+v)", lookup, v.Links)
	}
	if runsOn == 0 {
		t.Errorf("no VMs linked to pve1: %+v", v.Links)
	}
	if len(v.Unresolved) != 1 || v.Unresolved[0].Name != "old.home.lan" || v.Unresolved[0].From[0] != "de:ad:00:00:00:05" {
		t.Errorf("unresolved: %+v", v.Unresolved)
	}
	var deskPC *api.FlowClient
	for i, cl := range v.Clients {
		if cl.ID == "de:ad:00:00:00:05" {
			deskPC = &v.Clients[i]
		}
	}
	if deskPC == nil || deskPC.Lookups != 1 || deskPC.Down+deskPC.Up == 0 || deskPC.Parent == "" {
		t.Errorf("desk-pc: %+v", deskPC)
	}
	if len(v.DNS) == 0 {
		t.Fatalf("no DNS servers")
	}
	dns := map[string]api.FlowDNS{}
	for _, d := range v.DNS {
		dns[d.IP] = d
	}
	if ns1 := dns["192.168.1.10"]; ns1.Name != "ns1.home.lan" || ns1.Role != "server" || len(ns1.Networks) == 0 || ns1.Networks[0] != "net_default" {
		t.Errorf("ns1: %+v", ns1)
	}
	if gw := dns["192.168.20.1"]; gw.Role != "router" || gw.Node != "aa:bb:cc:00:00:01" || !gw.Known || len(gw.Forwarders) != 2 {
		t.Errorf("guest network's DNS is the router: %+v", gw)
	}
	if pub := dns["8.8.8.8"]; pub.Role != "public" {
		t.Errorf("8.8.8.8: %+v", pub)
	}
	if len(v.Inbound) != 3 || v.Inbound[2].To != "de:ad:00:00:00:06" || v.Inbound[2].ExternalPort != "443" {
		t.Errorf("port forwards: %+v", v.Inbound)
	}
	if len(v.Limits) == 0 {
		t.Error("limits must say what cannot be shown")
	}
	if code := c.do("GET", "/api/flows?window=2y", nil, nil); code != 400 {
		t.Errorf("bad window: %d", code)
	}
}
