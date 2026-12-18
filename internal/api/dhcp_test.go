package api_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/mocklab"

	_ "github.com/dertown/network-control-centre/internal/dhcp/kea"
	_ "github.com/dertown/network-control-centre/internal/dhcp/pihole"
)

type dhcpView struct {
	Sources []struct {
		ID         int64  `json:"id"`
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		Router     bool   `json:"router"`
		RouterID   int64  `json:"router_id"`
		CanReserve bool   `json:"can_reserve"`
		CanRelease bool   `json:"can_release"`
		CanRenew   bool   `json:"can_renew"`
		LastError  string `json:"last_error"`
		Scopes     []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Subnet string `json:"subnet"`
			Usage  struct {
				Size, Leased, Reserved, Seen, Free int
			} `json:"usage"`
			Free     []string `json:"free"`
			Unleased []struct {
				IP, MAC, Name string
			} `json:"unleased"`
		} `json:"scopes"`
		Leases []struct {
			Scope       string `json:"scope"`
			IP          string `json:"ip"`
			MAC         string `json:"mac"`
			Reservation bool   `json:"reservation"`
			Online      bool   `json:"online"`
		} `json:"leases"`
	} `json:"sources"`
}

func loggedIn(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: base, hc: &http.Client{Jar: jar}}
	c.do("POST", "/api/setup", map[string]string{"username": "derek", "password": "a-long-password", "vault_passphrase": "vault passphrase 1"}, nil)
	var login struct {
		CSRF string `json:"csrf"`
	}
	c.do("POST", "/api/login", map[string]string{"username": "derek", "password": "a-long-password"}, &login)
	c.csrf = login.CSRF
	return c
}

func addAndPoll(t *testing.T, c *client, body map[string]any) core.Target {
	t.Helper()
	var tg core.Target
	if code := c.do("POST", "/api/targets", body, &tg); code != 201 {
		t.Fatalf("create %v: %d", body["name"], code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		code := c.do("POST", "/api/targets/"+itoa(tg.ID)+"/poll", nil, nil)
		if code == 200 || time.Now().After(deadline) {
			if code != 200 {
				t.Fatalf("poll %v: %d", body["name"], code)
			}
			return tg
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDHCP(t *testing.T) {
	ncc, _ := newNCC(t)
	defer ncc.Close()
	unifi := fakeUniFi(t)
	defer unifi.Close()
	ph := httptest.NewServer(mocklab.PiHole("pw"))
	defer ph.Close()
	kea := httptest.NewServer(mocklab.Kea("ncc", "pw"))
	defer kea.Close()
	c := loggedIn(t, ncc.URL)

	addAndPoll(t, c, map[string]any{"kind": "unifi", "category": "device", "name": "dream-router", "address": unifi.URL,
		"credentials": map[string]string{"username": "ncc", "password": "demo-password"}})
	pi := addAndPoll(t, c, map[string]any{"vendor": "pihole", "name": "pihole", "address": ph.URL, "credentials": map[string]string{"password": "pw"}})
	addAndPoll(t, c, map[string]any{"vendor": "kea", "name": "kea", "address": kea.URL, "credentials": map[string]string{"username": "ncc", "password": "pw"}})

	var v dhcpView
	if code := c.do("GET", "/api/dhcp", nil, &v); code != 200 {
		t.Fatalf("list: %d", code)
	}
	by := map[string]int{}
	for i, s := range v.Sources {
		by[s.Name] = i
	}
	if len(v.Sources) != 3 {
		t.Fatalf("want kea, pihole and the router, got %+v", v.Sources)
	}
	p := v.Sources[by["pihole"]]
	if !p.CanRelease || len(p.Scopes) != 1 || p.Scopes[0].Subnet != "192.168.1.0/24" {
		t.Fatalf("pihole: %+v", p)
	}
	sc := p.Scopes[0]
	// 100 in the pool: 7 leases, 1 reservation, the garage camera (.105) on a static address
	if sc.Usage.Size != 100 || sc.Usage.Leased != 7 || sc.Usage.Reserved != 1 || sc.Usage.Seen != 1 || sc.Usage.Free != 91 {
		t.Fatalf("usage: %+v", sc.Usage)
	}
	if len(sc.Unleased) != 1 || sc.Unleased[0].IP != "192.168.1.105" || sc.Free[0] != "192.168.1.100" || sc.Free[1] != "192.168.1.106" {
		t.Fatalf("unleased %+v, free %v", sc.Unleased, sc.Free[:3])
	}
	// the router's Default LAN is served by the Pi-hole, so only its other networks show
	r := v.Sources[by["dream-router"]]
	if !r.Router || r.CanRelease {
		t.Fatalf("router: %+v", r)
	}
	for _, s := range r.Scopes {
		if s.Subnet == "192.168.1.0/24" {
			t.Fatal("router lists a subnet the Pi-hole serves")
		}
	}
	k := v.Sources[by["kea"]]
	if !k.CanRenew || p.CanRenew {
		t.Fatalf("can_renew: kea %v pihole %v", k.CanRenew, p.CanRenew)
	}
	if len(k.Scopes) != 2 || k.Scopes[0].Usage.Size != 100 || k.Scopes[0].Usage.Leased != 4 {
		t.Fatalf("kea: %+v", k.Scopes)
	}

	// release: preview, refuse without confirm, refuse reservations, then release
	var plan struct {
		Leases   []struct{ IP string } `json:"leases"`
		Warnings []string              `json:"warnings"`
	}
	if code := c.do("POST", "/api/dhcp/release/plan", map[string]any{"id": pi.ID, "ips": []string{"192.168.1.101", "192.168.1.120"}}, &plan); code != 200 || len(plan.Leases) != 2 {
		t.Fatalf("plan: %d %+v", code, plan)
	}
	if len(plan.Warnings) != 1 || !strings.Contains(plan.Warnings[0], "kitchen-plug (192.168.1.101) is still online") {
		t.Fatalf("warnings: %v", plan.Warnings)
	}
	if code := c.do("POST", "/api/dhcp/release/plan", map[string]any{"id": pi.ID, "ips": []string{"192.168.1.110"}}, nil); code != 400 {
		t.Fatalf("reservation: %d", code)
	}
	if code := c.do("POST", "/api/dhcp/release", map[string]any{"id": pi.ID, "ips": []string{"192.168.1.120"}}, nil); code != 409 {
		t.Fatalf("no confirm: %d", code)
	}
	var res struct {
		OK bool `json:"ok"`
	}
	if code := c.do("POST", "/api/dhcp/release", map[string]any{"id": pi.ID, "ips": []string{"192.168.1.120"}, "confirm": true}, &res); code != 200 || !res.OK {
		t.Fatalf("release: %d %+v", code, res)
	}
	c.do("GET", "/api/dhcp", nil, &v)
	for _, l := range v.Sources[by["pihole"]].Leases {
		if l.IP == "192.168.1.120" {
			t.Fatal("lease still there after release")
		}
	}
	// renew: Kea restarts the term from now; Pi-hole can't renew
	kp := v.Sources[by["kea"]]
	if code := c.do("POST", "/api/dhcp/renew", map[string]any{"id": pi.ID, "ips": []string{"192.168.1.101"}}, nil); code != 501 {
		t.Fatalf("pihole renew: %d", code)
	}
	var rn struct {
		OK bool `json:"ok"`
	}
	if code := c.do("POST", "/api/dhcp/renew", map[string]any{"id": kp.ID, "ips": []string{"10.20.0.50"}}, &rn); code != 200 || !rn.OK {
		t.Fatalf("kea renew: %d %+v", code, rn)
	}
	if code := c.do("POST", "/api/dhcp/renew", map[string]any{"id": kp.ID, "ips": []string{"10.20.0.10"}}, nil); code != 400 {
		t.Fatalf("renew reservation: %d", code)
	}
	// reserve: preview, refuse conflicts, refuse without confirm, then reserve
	var rp struct {
		Reservation struct{ IP, MAC string } `json:"reservation"`
		Warnings    []string                 `json:"warnings"`
	}
	rsv := map[string]any{"id": pi.ID, "scope": "dhcp", "ip": "192.168.1.101", "mac": "DE-AD-00-00-00-09", "hostname": "kitchen-plug"}
	if code := c.do("POST", "/api/dhcp/reserve/plan", rsv, &rp); code != 200 || rp.Reservation.MAC != "de:ad:00:00:00:09" {
		t.Fatalf("reserve plan: %d %+v", code, rp)
	}
	if code := c.do("POST", "/api/dhcp/reserve/plan", map[string]any{"id": pi.ID, "scope": "dhcp", "ip": "192.168.1.102", "mac": "de:ad:00:00:00:09"}, nil); code != 400 {
		t.Fatalf("address leased to another device: %d", code)
	}
	if code := c.do("POST", "/api/dhcp/reserve/plan", map[string]any{"id": pi.ID, "scope": "dhcp", "ip": "192.168.1.110", "mac": "de:ad:00:00:00:30"}, nil); code != 400 {
		t.Fatalf("address already reserved: %d", code)
	}
	if code := c.do("POST", "/api/dhcp/reserve/plan", map[string]any{"id": pi.ID, "scope": "dhcp", "ip": "10.9.9.9", "mac": "de:ad:00:00:00:30"}, nil); code != 400 {
		t.Fatalf("outside subnet: %d", code)
	}
	if code := c.do("POST", "/api/dhcp/reserve", rsv, nil); code != 409 {
		t.Fatalf("reserve without confirm: %d", code)
	}
	rsv["confirm"] = true
	var rres struct {
		OK bool `json:"ok"`
	}
	if code := c.do("POST", "/api/dhcp/reserve", rsv, &rres); code != 200 || !rres.OK {
		t.Fatalf("reserve: %d %+v", code, rres)
	}
	c.do("GET", "/api/dhcp", nil, &v)
	reserved := false
	for _, l := range v.Sources[by["pihole"]].Leases {
		reserved = reserved || (l.IP == "192.168.1.101" && l.Reservation)
	}
	if !reserved {
		t.Fatal("reservation not shown")
	}

	// a router's own DHCP: reserve a client's address as a fixed IP
	rt := v.Sources[by["dream-router"]]
	if !rt.CanReserve || rt.RouterID == 0 || len(rt.Scopes) == 0 || len(rt.Leases) == 0 {
		t.Fatalf("router can't reserve: %+v", rt)
	}
	lease := rt.Leases[0]
	rr := map[string]any{"id": rt.RouterID, "router": true, "scope": lease.Scope, "ip": lease.IP, "mac": lease.MAC, "hostname": "fixed-host"}
	if code := c.do("POST", "/api/dhcp/reserve/plan", rr, nil); code != 200 {
		t.Fatalf("router reserve plan: %d", code)
	}
	rr["confirm"] = true
	if code := c.do("POST", "/api/dhcp/reserve", rr, &rres); code != 200 || !rres.OK {
		t.Fatalf("router reserve: %d %+v", code, rres)
	}

	// the router's own (adopted) devices can't take a client reservation
	if code := c.do("POST", "/api/dhcp/reserve/plan", map[string]any{"id": rt.RouterID, "router": true, "scope": "net_default", "ip": "192.168.1.20", "mac": "aa:bb:cc:00:00:02"}, nil); code != 400 {
		t.Fatalf("reserve for a UniFi device: %d", code)
	}
	// the router's read now shows the fixed IP as a reservation
	c.do("POST", "/api/targets/"+itoa(rt.RouterID)+"/poll", nil, nil)
	c.do("GET", "/api/dhcp", nil, &v)
	rt = v.Sources[by["dream-router"]]
	got := false
	for _, l := range rt.Leases {
		got = got || (l.IP == lease.IP && l.Reservation)
	}
	if !got {
		t.Fatalf("router reservation for %s not shown: %+v", lease.IP, rt.Leases)
	}

	var audit []struct{ Action, Target string }
	c.do("GET", "/api/audit", nil, &audit)
	found := false
	for _, a := range audit {
		found = found || (a.Action == "dhcp.lease.release" && a.Target == "dhcp/pihole/192.168.1.120")
	}
	if !found {
		t.Fatalf("release not audited: %+v", audit)
	}
	found = false
	for _, a := range audit {
		found = found || (a.Action == "dhcp.reservation.add" && a.Target == "dhcp/pihole/192.168.1.101")
	}
	if !found {
		t.Fatalf("reservation not audited: %+v", audit)
	}

	// the IP scanner lists every device, with the DHCP-only ones, and flags the new ones
	var hv struct {
		Hosts []struct {
			MAC      string   `json:"mac"`
			IP       string   `json:"ip"`
			Online   bool     `json:"online"`
			Approved bool     `json:"approved"`
			Flags    []string `json:"flags"`
		} `json:"hosts"`
		Findings []struct {
			Code string   `json:"code"`
			MACs []string `json:"macs"`
		} `json:"findings"`
		Stats struct {
			Total, Online, Unknown int
		} `json:"stats"`
	}
	if code := c.do("GET", "/api/hosts", nil, &hv); code != 200 {
		t.Fatalf("hosts: %d", code)
	}
	var phone, labPi bool
	for _, h := range hv.Hosts {
		phone = phone || (h.MAC == "6a:4f:12:9c:3e:b1" && h.Online)
		labPi = labPi || (h.MAC == "b8:27:eb:44:55:66" && h.IP == "10.20.1.103")
	}
	if !phone || !labPi || hv.Stats.Unknown == 0 || hv.Stats.Unknown != hv.Stats.Online {
		t.Fatalf("hosts: phone %v lab pi %v stats %+v", phone, labPi, hv.Stats)
	}
	codes := map[string]bool{}
	for _, f := range hv.Findings {
		codes[f.Code] = true
	}
	if !codes["unknown"] || !codes["new"] || !codes["random_mac"] {
		t.Fatalf("findings: %+v", hv.Findings)
	}
	var ch struct{ Changed int }
	if code := c.do("POST", "/api/hosts/approve", map[string]any{"macs": []string{"6A-4F-12-9C-3E-B1"}, "approved": true, "note": "Derek's phone"}, &ch); code != 200 || ch.Changed != 1 {
		t.Fatalf("approve: %d %+v", code, ch)
	}
	c.do("GET", "/api/hosts", nil, &hv)
	for _, h := range hv.Hosts {
		if h.MAC == "6a:4f:12:9c:3e:b1" && !h.Approved {
			t.Fatal("phone not approved")
		}
	}
	if code := c.do("DELETE", "/api/hosts/6a:4f:12:9c:3e:b1", nil, nil); code != 200 {
		t.Fatalf("forget: %d", code)
	}
	if code := c.do("POST", "/api/hosts/scan", map[string]any{"subnet": "8.8.8.0/24"}, nil); code != 400 {
		t.Fatalf("public sweep: %d", code)
	}
	if code := c.do("POST", "/api/hosts/scan", map[string]any{"subnet": "10.0.0.0/16"}, nil); code != 400 {
		t.Fatalf("huge sweep: %d", code)
	}
}

func TestNewDeviceEvent(t *testing.T) {
	ncc, _ := newNCC(t)
	defer ncc.Close()
	ph := httptest.NewServer(mocklab.PiHole("pw"))
	defer ph.Close()
	kea := httptest.NewServer(mocklab.Kea("ncc", "pw"))
	defer kea.Close()
	c := loggedIn(t, ncc.URL)
	// the first read is the baseline: no event per device
	addAndPoll(t, c, map[string]any{"vendor": "pihole", "name": "pihole", "address": ph.URL, "credentials": map[string]string{"password": "pw"}})
	// a second server brings devices never seen before: one event each
	addAndPoll(t, c, map[string]any{"vendor": "kea", "name": "kea", "address": kea.URL, "credentials": map[string]string{"username": "ncc", "password": "pw"}})
	var evs struct {
		Events []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"events"`
	}
	c.do("GET", "/api/hosts/events", nil, &evs)
	n := 0
	for _, e := range evs.Events {
		if e.Type == "network.new_device" {
			n++
		}
	}
	// Kea has 8 active leases with a MAC (the declined one is skipped); none were seen before
	if n != 8 {
		t.Fatalf("new device events: %d %+v", n, evs.Events)
	}
}
