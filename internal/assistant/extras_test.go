package assistant

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dhcp"
	hv "github.com/dertown/network-control-centre/internal/hypervisor"
	"github.com/dertown/network-control-centre/internal/pki"
	"github.com/dertown/network-control-centre/internal/siem"
	"github.com/dertown/network-control-centre/internal/storage"
)

// uncovered lists the JSON fields of src that view doesn't carry and skip doesn't excuse.
func uncovered(src, view reflect.Type, skip map[string]string) []string {
	have := jsonKeys(view)
	var out []string
	for k := range jsonKeys(src) {
		if !have[k] && skip[k] == "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Same idea as the router test: a new field on any of these records fails until it is sent
// to the assistant or listed with the reason it isn't.
func TestExtrasCoverEverythingNCCKnows(t *testing.T) {
	const noSecret = "not sent: could hold a secret or personal detail"
	for _, tc := range []struct {
		name      string
		src, view reflect.Type
		skip      map[string]string
	}{
		{"dhcp.Scope", reflect.TypeOf(dhcp.Scope{}), reflect.TypeOf(dhcp.Scope{}), nil},
		{"dhcp.Lease", reflect.TypeOf(dhcp.Lease{}), reflect.TypeOf(dhcp.Lease{}), nil},
		{"dhcp.Inventory", reflect.TypeOf(dhcp.Inventory{}), reflect.TypeOf(DHCPView{}), map[string]string{
			"taken_at": "age", "can_release": "NCC capability, not network state", "can_reserve": "NCC capability, not network state", "can_renew": "NCC capability, not network state",
			"scopes": "leases", "leases": "leases"}}, // scopes and leases are sent under the same names
		{"core.Host", reflect.TypeOf(core.Host{}), reflect.TypeOf(HostView{}), map[string]string{
			"approved_by": "a person's name", "approved_at": "not needed"}},
		{"hv.VM", reflect.TypeOf(hv.VM{}), reflect.TypeOf(VMView{}), map[string]string{"tags": noSecret, "notes": noSecret}},
		{"storage.System", reflect.TypeOf(storage.System{}), reflect.TypeOf(StorageSystem{}), map[string]string{
			"serial": noSecret}},
		{"storage.Disk", reflect.TypeOf(storage.Disk{}), reflect.TypeOf(DiskView{}), map[string]string{"serial": noSecret}},
		{"storage.Inventory", reflect.TypeOf(storage.Inventory{}), reflect.TypeOf(StorageView{}), map[string]string{
			"target": "named on the view", "taken_at": "age", "capabilities": "NCC capability, not device state", "snapshots": "counted per share"}},
		{"pki.Cert", reflect.TypeOf(pki.Cert{}), reflect.TypeOf(CertView{}), map[string]string{
			"id": "internal", "serial": "not needed", "not_before": "not needed", "fingerprint": "not needed",
			"chain_length": "chain_complete says it", "chain": "not needed", "dropped": "import response only"}},
		{"siem.Event", reflect.TypeOf(siem.Event{}), reflect.TypeOf(EventView{}), map[string]string{
			"id": "internal", "source": "only network events are sent", "actor": "a person's name", "detail": noSecret, "fields": noSecret}},
	} {
		if m := uncovered(tc.src, tc.view, tc.skip); len(m) > 0 {
			t.Errorf("%s: %v never reach the assistant: send them or add them to the skip list with a reason", tc.name, m)
		}
	}
	// storage pools, volumes, shares and alerts and hypervisor hosts are sent as they are
	for _, ty := range []reflect.Type{reflect.TypeOf(storage.Pool{}), reflect.TypeOf(storage.Volume{}), reflect.TypeOf(storage.Share{}),
		reflect.TypeOf(storage.Alert{}), reflect.TypeOf(hv.Host{})} {
		_ = ty // sent as the source type itself, so a new field flows through automatically
	}
}

const secretNote = "root password is hunter2"

func extrasInputs() Inputs {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)
	return Inputs{
		DHCP: []DHCPSource{{Name: "kea1", Kind: "kea", Inventory: &dhcp.Inventory{
			Scopes: []dhcp.Scope{{ID: "1", Name: "LAN", Subnet: "10.0.0.0/24", Pools: []dhcp.Range{{Start: "10.0.0.100", End: "10.0.0.200"}}, Active: true}},
			Leases: []dhcp.Lease{{IP: "10.0.0.101", MAC: "de:ad:00:00:00:01", Hostname: "printer-lease", Scope: "1", Expires: &exp}}, Warnings: []string{"kea warning"}}}},
		Hosts:    []HostView{{MAC: "de:ad:00:00:00:02", IP: "10.0.0.77", Name: "unknown-box", Vendor: "Espressif", Online: true, Approved: false, Flags: []string{"unknown-device"}, FirstSeen: now, LastSeen: now}},
		Findings: []core.Finding{{Code: "unknown-device", Severity: "warning", Title: "New device", Detail: "unknown-box appeared", MACs: []string{"de:ad:00:00:00:02"}}},
		VMHosts:  []hv.Host{{Name: "pve1", Online: true, CPUs: 16, Version: "8.2"}},
		VMs:      []hv.VM{{ID: "pve/qemu/101", Name: "web-vm", Type: "qemu", State: "running", Host: "pve1", IPs: []string{"10.0.0.90"}, Notes: secretNote, Tags: []string{secretNote}}},
		Storage: []StorageSource{{Name: "nas1", Kind: "synology", Inventory: &storage.Inventory{
			System: storage.System{Name: "nas1", Vendor: "Synology", Serial: "NAS-SERIAL-999", Health: "warning"},
			Pools:  []storage.Pool{{ID: "p1", Name: "Pool 1", RAID: "SHR", Status: "degraded", Health: "warning"}},
			Disks:  []storage.Disk{{ID: "d1", Slot: "Disk 1", Model: "WD40", Serial: "DISK-SERIAL-111", Health: "warning", SMART: "failing"}},
			Shares: []storage.Share{{Name: "media", Protocols: []string{"smb"}, Snapshots: 2}}, Alerts: []storage.Alert{{Level: "critical", Subject: "Disk 1", Message: "reallocated sectors"}},
			Snapshots: []storage.Snapshot{{ID: "s1", Share: "media", Name: "daily"}, {ID: "s2", Share: "media", Name: "weekly"}}}}},
		Certs:  []pki.Cert{{ID: 5, Name: "web", Subject: "CN=web.corp.lan", Issuer: "CN=Corp CA", SANs: []string{"web.corp.lan"}, NotAfter: exp, DaysLeft: 1, Status: "critical", HasKey: true, Fingerprint: "FP-SECRET-ISH"}},
		Events: []siem.Event{{ID: 9, Source: siem.SourceNetwork, Time: now, Type: "connection.down", Severity: 6, Target: "udr", Message: "router unreachable", Actor: "alice", Detail: `{"token":"x"}`, Fields: map[string]string{"k": "v"}}},
	}
}

func TestPromptsCarryDHCPHostsVMsStorageCertsEvents(t *testing.T) {
	p := BuildPicture(extrasInputs())
	prompt, err := Prompt(p, Baseline(p), "")
	if err != nil {
		t.Fatal(err)
	}
	chat, _ := ChatPrompt(p, &Plan{}, "is anything wrong?")
	for _, want := range []string{
		"kea1", "10.0.0.101", "printer-lease", "kea warning", // DHCP
		"unknown-box", "unknown-device", "Espressif", // scanner and findings
		"pve1", "web-vm", "10.0.0.90", // virtualization
		"Synology", "Pool 1", "degraded", "failing", "reallocated sectors", `"snapshots_per_share":{"media":2}`, // storage
		"web.corp.lan", "Corp CA", `"days_left":1`, // certificates
		"connection.down", "router unreachable", // events
	} {
		if !strings.Contains(prompt, want) || !strings.Contains(chat, want) {
			t.Errorf("a prompt is missing %q", want)
		}
	}
}

func TestExtrasNeverSendSecrets(t *testing.T) {
	raw, _ := json.Marshal(BuildPicture(extrasInputs()))
	for _, secret := range []string{secretNote, "hunter2", "NAS-SERIAL-999", "DISK-SERIAL-111", "FP-SECRET-ISH", "alice", `"token"`, "PRIVATE KEY", "BEGIN CERTIFICATE"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("picture leaks %q", secret)
		}
	}
}

func TestExtrasHandleNoData(t *testing.T) {
	raw, _ := json.Marshal(BuildPicture(Inputs{}))
	for _, k := range []string{"dhcp_servers", "scanned_hosts", "host_findings", "storage", "certificates", "recent_network_events"} {
		if !strings.Contains(string(raw), `"`+k+`":[]`) {
			t.Errorf("%s should be an empty list, got %s", k, raw)
		}
	}
	if !strings.Contains(string(raw), `"virtualization":{"hosts":[],"vms":[]}`) {
		t.Errorf("virtualization: %s", raw)
	}
	// a DHCP server or storage device that was never read must not crash
	p := BuildPicture(Inputs{DHCP: []DHCPSource{{Name: "x"}}, Storage: []StorageSource{{Name: "y"}}})
	if len(p.DHCP) != 1 || len(p.Storage) != 0 {
		t.Fatalf("%+v %+v", p.DHCP, p.Storage)
	}
}

func TestExtrasCaps(t *testing.T) {
	in := Inputs{DHCP: []DHCPSource{{Name: "d", Inventory: &dhcp.Inventory{}}}, Storage: []StorageSource{{Name: "s", Inventory: &storage.Inventory{}}}}
	for i := 0; i < maxLeases+4; i++ {
		in.DHCP[0].Inventory.Leases = append(in.DHCP[0].Inventory.Leases, dhcp.Lease{IP: fmt.Sprint(i)})
	}
	for i := 0; i < maxVMs+6; i++ {
		in.VMs = append(in.VMs, hv.VM{ID: fmt.Sprint(i)})
	}
	for i := 0; i < maxHosts+8; i++ {
		in.Hosts = append(in.Hosts, HostView{MAC: fmt.Sprint(i)})
	}
	for i := 0; i < maxEvents+3; i++ {
		in.Events = append(in.Events, siem.Event{ID: int64(i), Message: fmt.Sprint(i)})
	}
	for i := 0; i < maxCerts+2; i++ {
		in.Certs = append(in.Certs, pki.Cert{Name: fmt.Sprint(i)})
	}
	for i := 0; i < maxShares+5; i++ {
		in.Storage[0].Inventory.Shares = append(in.Storage[0].Inventory.Shares, storage.Share{Name: fmt.Sprint(i)})
	}
	p := BuildPicture(in)
	if d := p.DHCP[0]; len(d.Leases) != maxLeases || d.LeasesOmitted != 4 {
		t.Errorf("leases %d/%d", len(d.Leases), d.LeasesOmitted)
	}
	if len(p.Virt.VMs) != maxVMs || p.Virt.VMsOmitted != 6 {
		t.Errorf("vms %d/%d", len(p.Virt.VMs), p.Virt.VMsOmitted)
	}
	if len(p.Hosts) != maxHosts || len(p.Events) != maxEvents || len(p.Certificates) != maxCerts {
		t.Errorf("hosts %d events %d certs %d", len(p.Hosts), len(p.Events), len(p.Certificates))
	}
	if s := p.Storage[0]; len(s.Shares) != maxShares || s.SharesOm != 5 {
		t.Errorf("shares %d/%d", len(s.Shares), s.SharesOm)
	}
}
