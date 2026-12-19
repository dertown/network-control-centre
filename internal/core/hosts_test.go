package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/inventory"
)

func newPoller(t *testing.T) *Poller {
	t.Helper()
	tg, st := newTargets(t)
	return &Poller{DB: st.DB, Targets: tg, Hub: NewHub()}
}

func TestRandomMAC(t *testing.T) {
	for mac, want := range map[string]bool{
		"02:00:00:00:00:01": true, // locally administered, unicast
		"da:a1:19:00:00:01": true,
		"00:11:22:33:44:55": false, // universally administered
		"03:00:00:00:00:01": false, // multicast bit set
		"":                  false,
		"zz:00":             false,
	} {
		if got := RandomMAC(mac); got != want {
			t.Errorf("RandomMAC(%q) = %v, want %v", mac, got, want)
		}
	}
}

func TestParseTS(t *testing.T) {
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, in := range []string{"2026-01-02T03:04:05Z", "2026-01-02 03:04:05", "2026-01-02 05:04:05+02:00"} {
		if got := parseTS(in); !got.Equal(want) {
			t.Errorf("parseTS(%q) = %v", in, got)
		}
	}
	if !parseTS("garbage").IsZero() {
		t.Error("garbage should be the zero time")
	}
}

func TestRecordHostsBaselineThenNewDevice(t *testing.T) {
	p := newPoller(t)
	ctx := context.Background()
	target := &Target{Name: "router", Category: CategoryDevice, Kind: "unifi"}
	events, cancel := p.Hub.Subscribe()
	defer cancel()

	// the first poll fills an empty table: baseline, no events
	snap := &inventory.Snapshot{Clients: []inventory.Client{
		{MAC: "AA-BB-CC-DD-EE-01", IP: "10.0.0.5", Name: "laptop", Vendor: "Dell", Network: "LAN", VLAN: 1, Wired: true},
		{MAC: "bad", IP: "10.0.0.6"}, // not a MAC: ignored
	}}
	p.noteHosts(ctx, target, snap)
	hosts, _ := Hosts(ctx, p.DB)
	if len(hosts) != 1 || hosts[0].MAC != "aa:bb:cc:dd:ee:01" || hosts[0].Approved || hosts[0].Source != "router" {
		t.Fatalf("hosts = %+v", hosts)
	}
	if evs, _ := NewDeviceEvents(ctx, p.DB, 10); len(evs) != 0 {
		t.Errorf("baseline poll must not raise events: %+v", evs)
	}

	// a second poll with a new random-MAC device and a changed address for the first
	snap = &inventory.Snapshot{Clients: []inventory.Client{
		{MAC: "aa:bb:cc:dd:ee:01", IP: "10.0.0.9", Name: "", Vendor: ""},
		{MAC: "02:aa:bb:cc:dd:02", IP: "10.0.0.7", Name: "phone", Vendor: "Apple", Network: "LAN"},
	}}
	p.noteHosts(ctx, target, snap)
	evs, _ := NewDeviceEvents(ctx, p.DB, 10)
	if len(evs) != 1 || evs[0].Target != "host/02:aa:bb:cc:dd:02" || !strings.Contains(evs[0].Message, "randomised") || !strings.Contains(evs[0].Message, "phone") {
		t.Fatalf("events = %+v", evs)
	}
	select {
	case msg := <-events:
		if !strings.Contains(string(msg), "new_device") {
			t.Errorf("hub message = %s", msg)
		}
	default:
		t.Error("the hub should have been told")
	}
	h, _ := HostByMAC(ctx, p.DB, "aa:bb:cc:dd:ee:01")
	if h.IP != "10.0.0.9" || h.Name != "laptop" || h.Vendor != "Dell" || len(h.IPs) != 2 || h.IPs[0] != "10.0.0.9" {
		t.Errorf("a blank name must not erase the known one; ip history newest first: %+v", h)
	}
	if h, _ := HostByMAC(ctx, p.DB, "00:00:00:00:00:99"); h != nil {
		t.Error("unknown MAC should give nil")
	}
}

func TestNoteDHCPHostsSkipsStaleLeases(t *testing.T) {
	p := newPoller(t)
	ctx := context.Background()
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	inv := &dhcp.Inventory{Leases: []dhcp.Lease{
		{IP: "10.0.0.2", MAC: "aa:aa:aa:aa:aa:01", Hostname: "live", Expires: &future, State: "Active"},
		{IP: "10.0.0.3", MAC: "aa:aa:aa:aa:aa:02", Expires: &past},
		{IP: "10.0.0.4", MAC: "aa:aa:aa:aa:aa:03", State: "Expired"},
		{IP: "10.0.0.5", MAC: "aa:aa:aa:aa:aa:04", Reservation: true}, // reservation, no state: not a sighting
		{IP: "10.0.0.6"},
	}}
	p.noteDHCPHosts(ctx, &Target{Name: "kea"}, inv)
	hosts, _ := Hosts(ctx, p.DB)
	if len(hosts) != 1 || hosts[0].Name != "live" || hosts[0].Source != "kea (DHCP)" {
		t.Errorf("hosts = %+v", hosts)
	}
}

func TestApproveAndForgetHosts(t *testing.T) {
	p := newPoller(t)
	ctx := context.Background()
	p.recordHosts(ctx, &Target{Name: "r"}, "r", []sighting{{MAC: "aa:aa:aa:aa:aa:01"}, {MAC: "aa:aa:aa:aa:aa:02"}})
	n, err := ApproveHosts(ctx, p.DB, []string{"AA-AA-AA-AA-AA-01", "ff:ff:ff:ff:ff:ff"}, true, "derek", "my laptop")
	if err != nil || n != 1 {
		t.Fatalf("approved %d, %v", n, err)
	}
	h, _ := HostByMAC(ctx, p.DB, "aa:aa:aa:aa:aa:01")
	if !h.Approved || h.ApprovedBy != "derek" || h.ApprovedAt == nil || h.Note != "my laptop" {
		t.Errorf("host = %+v", h)
	}
	// approving with an empty note keeps the note; un-approving clears the approval
	_, _ = ApproveHosts(ctx, p.DB, []string{"aa:aa:aa:aa:aa:01"}, true, "derek", "")
	if h, _ := HostByMAC(ctx, p.DB, "aa:aa:aa:aa:aa:01"); h.Note != "my laptop" {
		t.Errorf("note lost: %q", h.Note)
	}
	_, _ = ApproveHosts(ctx, p.DB, []string{"aa:aa:aa:aa:aa:01"}, false, "", "")
	if h, _ := HostByMAC(ctx, p.DB, "aa:aa:aa:aa:aa:01"); h.Approved || h.ApprovedAt != nil {
		t.Errorf("still approved: %+v", h)
	}
	if ok, err := ForgetHost(ctx, p.DB, "AA-AA-AA-AA-AA-02"); err != nil || !ok {
		t.Errorf("forget = %v %v", ok, err)
	}
	if ok, _ := ForgetHost(ctx, p.DB, "aa:aa:aa:aa:aa:02"); ok {
		t.Error("second forget should report nothing removed")
	}
}

func TestHostFindings(t *testing.T) {
	now := time.Now()
	old := now.Add(-72 * time.Hour)
	hosts := []Host{
		{MAC: "00:00:00:00:00:01", Network: "LAN", FirstSeen: old},                  // approved, fine
		{MAC: "00:00:00:00:00:02", Network: "LAN", FirstSeen: old},                  // dup ip
		{MAC: "00:00:00:00:00:03", Network: "LAN", FirstSeen: old},                  // dup ip
		{MAC: "02:00:00:00:00:04", Network: "LAN", FirstSeen: now.Add(-time.Hour)},  // new + random
		{MAC: "00:00:00:00:00:05", Network: "LAN", FirstSeen: old},                  // wrong subnet
		{MAC: "00:00:00:00:00:06", Network: "LAN", FirstSeen: old, Approved: false}, // offline
	}
	hosts[0].Approved = true
	online := map[string]string{
		"00:00:00:00:00:01": "10.0.0.1", "00:00:00:00:00:02": "10.0.0.2", "00:00:00:00:00:03": "10.0.0.2",
		"02:00:00:00:00:04": "10.0.0.4", "00:00:00:00:00:05": "192.168.9.9",
	}
	got := map[string]Finding{}
	for _, f := range HostFindings(hosts, online, map[string]string{"LAN": "10.0.0.0/24"}, now) {
		got[f.Code] = f
	}
	if f := got["duplicate_ip"]; f.Severity != FindHigh || len(f.MACs) != 2 || !strings.Contains(f.Detail, "10.0.0.2") {
		t.Errorf("duplicate_ip = %+v", f)
	}
	if f := got["wrong_subnet"]; len(f.MACs) != 1 || f.MACs[0] != "00:00:00:00:00:05" {
		t.Errorf("wrong_subnet = %+v", f)
	}
	if f := got["new"]; len(f.MACs) != 1 || f.MACs[0] != "02:00:00:00:00:04" {
		t.Errorf("new = %+v", f)
	}
	if f := got["random_mac"]; len(f.MACs) != 1 {
		t.Errorf("random_mac = %+v", f)
	}
	if f := got["unknown"]; len(f.MACs) != 4 { // 02,03,04,05 are online and unapproved
		t.Errorf("unknown = %+v", f)
	}
	if len(HostFindings(nil, nil, nil, now)) != 0 {
		t.Error("no hosts, no findings")
	}
}
