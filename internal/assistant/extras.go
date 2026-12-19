package assistant

import (
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dhcp"
	hv "github.com/dertown/network-control-centre/internal/hypervisor"
	"github.com/dertown/network-control-centre/internal/pki"
	"github.com/dertown/network-control-centre/internal/siem"
	"github.com/dertown/network-control-centre/internal/storage"
)

// Caps for the sections beyond the routers, so a big network can't swamp the prompt. A cut
// list says how many entries were left out.
const (
	maxLeases  = 300
	maxHosts   = 400
	maxVMs     = 300
	maxCerts   = 100
	maxEvents  = 50
	maxShares  = 100
	maxFinding = 50
)

// DHCPSource is one DHCP server with its latest read.
type DHCPSource struct {
	Name      string
	Kind      string
	Inventory *dhcp.Inventory
}

// StorageSource is one storage device with its latest read.
type StorageSource struct {
	Name      string
	Kind      string
	Inventory *storage.Inventory
}

// DHCPView is one DHCP server as the assistant sees it: its scopes and the leases in them.
type DHCPView struct {
	Name          string       `json:"name"`
	Kind          string       `json:"kind"`
	Scopes        []dhcp.Scope `json:"scopes"`
	Leases        []dhcp.Lease `json:"leases"`
	LeasesOmitted int          `json:"leases_omitted,omitempty"`
	Warnings      []string     `json:"warnings,omitempty"`
}

// HostView is a device the IP scanner knows, with whether people approved it.
type HostView struct {
	MAC       string    `json:"mac"`
	IP        string    `json:"ip,omitempty"`
	Name      string    `json:"name,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	Network   string    `json:"network,omitempty"`
	VLAN      int       `json:"vlan,omitempty"`
	Wired     bool      `json:"wired"`
	Source    string    `json:"source,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	IPs       []string  `json:"ips,omitempty"`
	Approved  bool      `json:"approved"`
	Note      string    `json:"note,omitempty"`
	Online    bool      `json:"online"`
	// Flags are the codes of the findings this device is part of.
	Flags []string `json:"flags,omitempty"`
}

// VMView is a virtual machine. Its free-text notes and tags are left out: people paste
// passwords and other secrets into them.
type VMView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	State      string   `json:"state"`
	Host       string   `json:"host"`
	Template   bool     `json:"template,omitempty"`
	CPUs       int      `json:"cpus"`
	CPUUsage   float64  `json:"cpu_usage"`
	MemBytes   int64    `json:"mem_bytes"`
	MemUsed    int64    `json:"mem_used"`
	DiskBytes  int64    `json:"disk_bytes"`
	DiskUsed   int64    `json:"disk_used"`
	IPs        []string `json:"ips,omitempty"`
	MACs       []string `json:"macs,omitempty"`
	OS         string   `json:"os,omitempty"`
	UptimeS    int64    `json:"uptime_s"`
	GuestTools string   `json:"guest_tools,omitempty"`
	Target     string   `json:"target"`
	Platform   string   `json:"platform"`
}

// VirtView is every hypervisor host and virtual machine.
type VirtView struct {
	Hosts      []hv.Host `json:"hosts"`
	VMs        []VMView  `json:"vms"`
	VMsOmitted int       `json:"vms_omitted,omitempty"`
}

// StorageView is one storage device: health, pools, volumes, disks, shares and alerts.
// Disk serial numbers and the snapshot list are left out (snapshots are counted per share).
type StorageView struct {
	Name     string           `json:"name"`
	Kind     string           `json:"kind"`
	System   StorageSystem    `json:"system"`
	Pools    []storage.Pool   `json:"pools"`
	Volumes  []storage.Volume `json:"volumes"`
	Disks    []DiskView       `json:"disks"`
	Shares   []storage.Share  `json:"shares"`
	Alerts   []storage.Alert  `json:"alerts"`
	Warnings []string         `json:"warnings,omitempty"`
	SharesOm int              `json:"shares_omitted,omitempty"`
	Snaps    map[string]int   `json:"snapshots_per_share,omitempty"`
}

// StorageSystem is the device itself.
type StorageSystem struct {
	Name     string  `json:"name"`
	Vendor   string  `json:"vendor"`
	Model    string  `json:"model,omitempty"`
	Firmware string  `json:"firmware,omitempty"`
	OS       string  `json:"os,omitempty"`
	Health   string  `json:"health"`
	UptimeS  int64   `json:"uptime_s,omitempty"`
	CPUUsage float64 `json:"cpu_usage"`
	MemBytes int64   `json:"mem_bytes,omitempty"`
	MemUsed  int64   `json:"mem_used,omitempty"`
	TempC    int     `json:"temp_c,omitempty"`
	CPUTempC int     `json:"cpu_temp_c,omitempty"`
	// Update is a newer firmware on offer.
	Update string        `json:"update,omitempty"`
	Fans   []storage.Fan `json:"fans,omitempty"`
	NICs   []storage.NIC `json:"nics,omitempty"`
}

// DiskView is one drive without its serial number.
type DiskView struct {
	ID       string `json:"id"`
	Slot     string `json:"slot"`
	Model    string `json:"model,omitempty"`
	Type     string `json:"type,omitempty"`
	Size     int64  `json:"size,omitempty"`
	TempC    int    `json:"temp_c,omitempty"`
	Status   string `json:"status,omitempty"`
	SMART    string `json:"smart,omitempty"`
	Health   string `json:"health"`
	Pool     string `json:"pool,omitempty"`
	PowerOnH int    `json:"power_on_hours,omitempty"`
}

// CertView is a certificate NCC stores. Only facts about it are sent: never the key, never
// the certificate body.
type CertView struct {
	Name          string    `json:"name"`
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SANs          []string  `json:"sans"`
	NotAfter      time.Time `json:"not_after"`
	DaysLeft      int       `json:"days_left"`
	Status        string    `json:"status"`
	IsCA          bool      `json:"is_ca"`
	HasKey        bool      `json:"has_key"`
	ChainComplete bool      `json:"chain_complete"`
}

// EventView is a recent network event (a connection going down, a device appearing...).
type EventView struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Severity int       `json:"severity"`
	Target   string    `json:"target,omitempty"`
	Message  string    `json:"message"`
}

// capSlice returns s limited to n items plus how many were dropped; a nil slice becomes empty so it encodes as [].
func capSlice[T any](s []T, n int) ([]T, int) {
	if len(s) > n {
		return s[:n], len(s) - n
	}
	return nonNil(s), 0
}

// buildDHCP turns the DHCP sources into assistant views, capping the leases listed per source.
func buildDHCP(in []DHCPSource) []DHCPView {
	out := []DHCPView{}
	for _, d := range in {
		v := DHCPView{Name: d.Name, Kind: d.Kind, Scopes: []dhcp.Scope{}, Leases: []dhcp.Lease{}}
		if d.Inventory != nil {
			v.Scopes = nonNil(d.Inventory.Scopes)
			v.Leases, v.LeasesOmitted = capSlice(d.Inventory.Leases, maxLeases)
			v.Warnings = d.Inventory.Warnings
		}
		out = append(out, v)
	}
	return out
}

// buildHosts limits the host list to what the assistant is shown.
func buildHosts(hosts []HostView) []HostView {
	h, _ := capSlice(hosts, maxHosts)
	return h
}

// buildVirt turns hypervisor hosts and VMs into the assistant's virtualization view, capping the VM list.
func buildVirt(hosts []hv.Host, vms []hv.VM) *VirtView {
	v := &VirtView{Hosts: nonNil(hosts), VMs: []VMView{}}
	vms, v.VMsOmitted = capSlice(vms, maxVMs)
	for _, m := range vms {
		v.VMs = append(v.VMs, VMView{ID: m.ID, Name: m.Name, Type: m.Type, State: m.State, Host: m.Host, Template: m.Template,
			CPUs: m.CPUs, CPUUsage: m.CPUUsage, MemBytes: m.MemBytes, MemUsed: m.MemUsed, DiskBytes: m.DiskBytes, DiskUsed: m.DiskUsed,
			IPs: m.IPs, MACs: m.MACs, OS: m.OS, UptimeS: m.UptimeS, GuestTools: m.GuestTools, Target: m.Target, Platform: m.Platform})
	}
	return v
}

// buildStorage turns the storage inventories into assistant views; sources not read yet are skipped.
func buildStorage(in []StorageSource) []StorageView {
	out := []StorageView{}
	for _, s := range in {
		inv := s.Inventory
		if inv == nil {
			continue
		}
		v := StorageView{Name: s.Name, Kind: s.Kind, Pools: nonNil(inv.Pools), Volumes: nonNil(inv.Volumes), Alerts: nonNil(inv.Alerts),
			Warnings: inv.Warnings, Disks: []DiskView{}, System: StorageSystem{Name: inv.System.Name, Vendor: inv.System.Vendor,
				Model: inv.System.Model, Firmware: inv.System.Firmware, OS: inv.System.OS, Health: inv.System.Health, UptimeS: inv.System.UptimeS,
				CPUUsage: inv.System.CPUUsage, MemBytes: inv.System.MemBytes, MemUsed: inv.System.MemUsed, TempC: inv.System.TempC,
				CPUTempC: inv.System.CPUTempC, Update: inv.System.Update, Fans: inv.System.Fans, NICs: inv.System.NICs}}
		for _, d := range inv.Disks {
			v.Disks = append(v.Disks, DiskView{ID: d.ID, Slot: d.Slot, Model: d.Model, Type: d.Type, Size: d.Size, TempC: d.TempC,
				Status: d.Status, SMART: d.SMART, Health: d.Health, Pool: d.Pool, PowerOnH: d.PowerOnH})
		}
		v.Shares, v.SharesOm = capSlice(inv.Shares, maxShares)
		for _, sn := range inv.Snapshots {
			if v.Snaps == nil {
				v.Snaps = map[string]int{}
			}
			v.Snaps[sn.Share]++
		}
		out = append(out, v)
	}
	return out
}

// buildCerts turns certificates into assistant views (capped), leaving out private material.
func buildCerts(cs []pki.Cert) []CertView {
	cs, _ = capSlice(cs, maxCerts)
	out := []CertView{}
	for _, c := range cs {
		out = append(out, CertView{Name: c.Name, Subject: c.Subject, Issuer: c.Issuer, SANs: nonNil(c.SANs), NotAfter: c.NotAfter,
			DaysLeft: c.DaysLeft, Status: c.Status, IsCA: c.IsCA, HasKey: c.HasKey, ChainComplete: c.ChainComplete})
	}
	return out
}

// buildEvents keeps the newest network events. Audit events carry people's names and request
// details, so only what happened on the network is sent.
func buildEvents(es []siem.Event) []EventView {
	es, _ = capSlice(es, maxEvents)
	out := []EventView{}
	for _, e := range es {
		out = append(out, EventView{Time: e.Time, Type: e.Type, Severity: e.Severity, Target: e.Target, Message: e.Message})
	}
	return out
}

// buildFindings limits the findings list to what the assistant is shown.
func buildFindings(fs []core.Finding) []core.Finding {
	fs, _ = capSlice(fs, maxFinding)
	return fs
}
