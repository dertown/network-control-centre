package assistant

import (
	"cmp"
	"fmt"
	"sort"
	"strings"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dns"
	hv "github.com/dertown/network-control-centre/internal/hypervisor"
	"github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/iot"
	"github.com/dertown/network-control-centre/internal/pki"
	"github.com/dertown/network-control-centre/internal/siem"
)

// Picture is the whole network as the assistant sees it, and what is sent to the model.
// It is built from NCC's latest reads; nothing in it is fetched from a device on the spot.
type Picture struct {
	Routers []Router    `json:"routers"`
	DNS     []DNSServer `json:"dns_servers"`
	// Domain is the internal DNS domain NCC thinks the network uses, e.g. "home.lan.".
	Domain string `json:"internal_domain"`
	// The rest of what NCC knows besides the routers: DHCP servers and leases, devices the IP
	// scanner has seen, suspicious-device findings, hypervisors and virtual machines, storage
	// devices, stored certificates (facts only, never keys) and recent network events.
	DHCP         []DHCPView     `json:"dhcp_servers"`
	Hosts        []HostView     `json:"scanned_hosts"`
	HostFindings []core.Finding `json:"host_findings"`
	Virt         *VirtView      `json:"virtualization"`
	Storage      []StorageView  `json:"storage"`
	Certificates []CertView     `json:"certificates"`
	Events       []EventView    `json:"recent_network_events"`
	// DNSFixes are the problems the DNS check found that NCC can fix itself with a dhcp_dns or
	// dns_forwarders step.
	DNSFixes []DNSFix `json:"dns_fixes"`
}

// DNSFix is one DNS check finding NCC can fix.
type DNSFix struct {
	// Kind is StepDHCPDNS or StepDNSForwarders.
	Kind     string `json:"kind"`
	RouterID int64  `json:"router_id,omitempty"`
	// Network is the router network's id and NetworkName its name (dhcp_dns).
	Network     string `json:"-"`
	NetworkName string `json:"network,omitempty"`
	DNSServerID int64  `json:"dns_server_id,omitempty"`
	DNSServer   string `json:"dns_server,omitempty"`
	Problem     string `json:"problem"`
	Now         string `json:"now"`
	// Servers are what the fix sets: the DNS servers DHCP hands out, or the Recursor's forwarders.
	Servers []string `json:"will_set"`
	// SSHSaved says (dns_forwarders) whether NCC has a saved SSH login to the DNS server.
	SSHSaved bool `json:"ssh_login_saved,omitempty"`
}

// Router is one router or controller and everything on it.
type Router struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// CanChange is set when NCC can create networks and move clients on it.
	CanChange bool `json:"can_change"`
	// CanSetDomain is set when NCC can set the DNS domain a network hands out.
	CanSetDomain bool `json:"can_set_domain"`
	// CanFirewall is set when NCC can add firewall policies on it.
	CanFirewall bool `json:"can_firewall"`
	// CanSetZone is set when NCC can put a network in a firewall zone on it.
	CanSetZone bool `json:"can_set_zone"`
	// CanForward, CanObjects, CanRoute and CanDeleteNetwork say what else NCC can change on it:
	// port forwards, address and port objects, static routes, and deleting networks.
	CanForward       bool     `json:"can_forward"`
	CanObjects       bool     `json:"can_objects"`
	CanRoute         bool     `json:"can_route"`
	CanDeleteNetwork bool     `json:"can_delete_network"`
	Networks         []Net    `json:"networks"`
	Clients          []Client `json:"clients"`
	// Firewall is what NCC read of the router's firewall: zones, rules and port forwards.
	Firewall *FirewallView `json:"firewall,omitempty"`
	// Devices are the switches, access points and gateways; Links the cables and wireless
	// uplinks between them; Loops the switching loops NCC found; WiFi the wireless setup.
	Devices []Device         `json:"devices,omitempty"`
	Links   []inventory.Link `json:"links,omitempty"`
	// LinksOmitted and DevicesOmitted count what the size caps left out.
	LinksOmitted   int                 `json:"links_omitted,omitempty"`
	DevicesOmitted int                 `json:"devices_omitted,omitempty"`
	Loops          []inventory.Loop    `json:"loops,omitempty"`
	WiFi           *WiFiView           `json:"wifi,omitempty"`
	Snapshot       *inventory.Snapshot `json:"-"`
}

// Caps on what is sent to the model so a big network can't swamp the prompt. When a list is
// cut, the "..._omitted" count says so, so the model knows the list is partial.
const (
	maxDevices   = 100
	maxLinks     = 300
	maxLoops     = 50
	maxNeighbors = 40
)

// Device is one piece of network gear. The serial number and last-seen time are left out:
// the model has no use for them.
type Device struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Kind      string           `json:"kind"`
	Make      string           `json:"make,omitempty"`
	Model     string           `json:"model,omitempty"`
	MAC       string           `json:"mac,omitempty"`
	IP        string           `json:"ip,omitempty"`
	Firmware  string           `json:"firmware,omitempty"`
	Online    bool             `json:"online"`
	Managed   bool             `json:"managed"`
	Discovery string           `json:"discovery,omitempty"`
	NetworkID string           `json:"network_id,omitempty"`
	Clients   int              `json:"clients"`
	Ports     []inventory.Port `json:"ports,omitempty"`
}

// WiFiView is the router's wireless setup as the assistant sees it. Passphrases are never in
// the snapshot, so they can't reach the model.
type WiFiView struct {
	SSIDs            []inventory.SSID     `json:"ssids"`
	Radios           []inventory.Radio    `json:"radios"`
	Neighbors        []inventory.Neighbor `json:"neighbors,omitempty"`
	NeighborsOmitted int                  `json:"neighbors_omitted,omitempty"`
}

// buildWiFiView summarises the router's Wi-Fi for the assistant, listing at most maxNeighbors
// neighbouring networks and counting the rest.
func buildWiFiView(w *inventory.WiFi) *WiFiView {
	if w == nil {
		return nil
	}
	v := &WiFiView{SSIDs: nonNil(w.SSIDs), Radios: nonNil(w.Radios), Neighbors: w.Neighbors}
	if len(v.Neighbors) > maxNeighbors {
		v.NeighborsOmitted = len(v.Neighbors) - maxNeighbors
		v.Neighbors = v.Neighbors[:maxNeighbors]
	}
	return v
}

// nonNil returns an empty slice instead of nil, so JSON shows [] and not null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// buildDevices lists devices for the assistant, at most maxDevices, and says how many were left out.
func buildDevices(ds []inventory.Device) ([]Device, int) {
	omitted := 0
	if len(ds) > maxDevices {
		omitted, ds = len(ds)-maxDevices, ds[:maxDevices]
	}
	var out []Device
	for _, d := range ds {
		out = append(out, Device{ID: d.ID, Name: d.Name, Kind: d.Kind, Make: d.Make, Model: d.Model, MAC: d.MAC, IP: d.IP,
			Firmware: d.Firmware, Online: d.Online, Managed: d.Managed, Discovery: d.Discovery, NetworkID: d.Network,
			Clients: d.Clients, Ports: d.Ports})
	}
	return out, omitted
}

// buildLinks keeps the cables and uplinks between network gear. Links to end hosts repeat what
// each client already says (its switch, port and SSID), so they are left out.
func buildLinks(ls []inventory.Link) ([]inventory.Link, int) {
	var out []inventory.Link
	for _, l := range ls {
		if l.Source != "client" {
			out = append(out, l)
		}
	}
	omitted := 0
	if len(out) > maxLinks {
		omitted, out = len(out)-maxLinks, out[:maxLinks]
	}
	return out, omitted
}

// maxFirewallRules caps the rules sent to the model so a big rule base can't swamp the prompt.
const maxFirewallRules = 150

// FirewallView is the router's firewall as the assistant sees it (read-only).
type FirewallView struct {
	Mode         string      `json:"mode,omitempty"`
	Zones        []FWZone    `json:"zones,omitempty"`
	Rules        []FWRule    `json:"rules"`
	RulesOmitted int         `json:"rules_omitted,omitempty"`
	Forwards     []FWForward `json:"port_forwards,omitempty"`
	Objects      []FWObject  `json:"objects,omitempty"`
	Routes       []FWRoute   `json:"static_routes,omitempty"`
	Notes        []string    `json:"notes,omitempty"`
}

// FWObject is an address or port group that rules refer to.
type FWObject struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Members []string `json:"members"`
}

// FWRoute is a static route.
type FWRoute struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Route   string `json:"route"`
}

// FWZone is a firewall zone and the networks in it.
type FWZone struct {
	Name     string   `json:"name"`
	Key      string   `json:"key,omitempty"`
	Networks []string `json:"networks,omitempty"`
}

// FWRule is one firewall rule or policy, in short form.
type FWRule struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Action   string `json:"action"`
	Builtin  bool   `json:"builtin,omitempty"`
	Ruleset  string `json:"ruleset,omitempty"`
	From     string `json:"from"`
	To       string `json:"to"`
	Protocol string `json:"protocol,omitempty"`
}

// FWForward is one port forward.
type FWForward struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Rule    string `json:"rule"`
}

// fwEnd writes a firewall rule's source or destination in one line (zone, match, "not" and port).
func fwEnd(e inventory.FirewallEndpoint) string {
	s := strings.TrimSpace(e.Zone + " " + e.Match)
	if e.Negate {
		s = "not " + s
	}
	if e.Port != "" {
		s += " port " + e.Port
	}
	return strings.TrimSpace(s)
}

// buildFirewallView summarises the firewall for the assistant: mode, zones and at most
// maxFirewallRules rules, with the number left out.
func buildFirewallView(f *inventory.Firewall) *FirewallView {
	if f == nil {
		return nil
	}
	v := &FirewallView{Mode: f.Mode, Rules: []FWRule{}, Notes: f.Notes}
	for _, z := range f.Zones {
		v.Zones = append(v.Zones, FWZone{Name: z.Name, Key: z.Key, Networks: z.Networks})
	}
	rules := f.Rules
	if len(rules) > maxFirewallRules {
		v.RulesOmitted = len(rules) - maxFirewallRules
		rules = rules[:maxFirewallRules]
	}
	for _, r := range rules {
		v.Rules = append(v.Rules, FWRule{Name: r.Name, Enabled: r.Enabled, Action: r.Action, Builtin: r.Builtin,
			Ruleset: r.Ruleset, From: fwEnd(r.Source), To: fwEnd(r.Destination), Protocol: r.Protocol})
	}
	for _, pf := range f.Forwards {
		v.Forwards = append(v.Forwards, FWForward{Name: pf.Name, Enabled: pf.Enabled,
			Rule: fmt.Sprintf("%s %s -> %s:%s", strings.ToLower(pf.Protocol), pf.ExternalPort, pf.ForwardIP, pf.ForwardPort)})
	}
	for _, g := range f.Groups {
		v.Objects = append(v.Objects, FWObject{Name: g.Name, Type: g.Type, Members: g.Members})
	}
	for _, r := range f.Routes {
		via := "via " + r.NextHop
		if r.Type == "blackhole" {
			via = "blackhole"
		}
		v.Routes = append(v.Routes, FWRoute{Name: r.Name, Enabled: r.Enabled, Route: r.Network + " " + via})
	}
	return v
}

// Net is one VLAN network.
type Net struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Purpose  string `json:"purpose,omitempty"`
	VLAN     int    `json:"vlan"`
	Subnet   string `json:"subnet,omitempty"`
	Zone     string `json:"firewall_zone,omitempty"`
	Isolated bool   `json:"isolated,omitempty"`
	Internet bool   `json:"internet_access"`
	// IoT is set for networks NCC counts as IoT networks (IoT page setting or the name).
	IoT     bool `json:"iot,omitempty"`
	Clients int  `json:"clients"`
	// ZoneSource says whether the router reported the zone or NCC guessed it.
	ZoneSource string   `json:"zone_source,omitempty"`
	SSIDs      []string `json:"ssids,omitempty"`
	// DNS is the DHCP and DNS setup the router gives the network's clients.
	DNS *inventory.NetworkDNS `json:"dns,omitempty"`
}

// Client is one device on the network.
type Client struct {
	MAC       string `json:"mac"`
	Name      string `json:"name"`
	IP        string `json:"ip,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
	NetworkID string `json:"network_id,omitempty"`
	Wired     bool   `json:"wired"`
	// FixedIP is the address the router reserves for the device.
	FixedIP string `json:"fixed_ip,omitempty"`
	SSID    string `json:"ssid,omitempty"`
	// SwitchID and SwitchPort say which switch (or gateway) port a wired device is on; APID
	// which access point a wireless one is on.
	SwitchID   string `json:"switch_id,omitempty"`
	SwitchPort int    `json:"switch_port,omitempty"`
	APID       string `json:"ap_id,omitempty"`
	// IoTType is the IoT device type (camera, printer...) or "" for ordinary computers and phones.
	IoTType string `json:"iot_type,omitempty"`
	// KeepWhereItIs is set when people said this IoT device may stay off the IoT networks.
	KeepWhereItIs bool   `json:"keep_where_it_is,omitempty"`
	KeepReason    string `json:"keep_reason,omitempty"`
	// NotIoT is set when people said NCC's IoT guess was wrong.
	NotIoT bool `json:"not_iot,omitempty"`
	// Forwards are the internet port forwards that land on this device ("tcp 443").
	Forwards []string `json:"port_forwards,omitempty"`
	Location string   `json:"location,omitempty"`
}

// DNSServer is one DNS server connection and its zones.
type DNSServer struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Zones          []string `json:"zones"`
	CanCreateZones bool     `json:"can_create_zones"`
	Error          string   `json:"error,omitempty"`
}

// RouterInput is one router connection and its latest read, for BuildPicture.
type RouterInput struct {
	ID                                                 int64
	Name                                               string
	CanChange                                          bool
	CanSetDomain                                       bool
	CanFirewall                                        bool
	CanSetZone                                         bool
	CanForward, CanObjects, CanRoute, CanDeleteNetwork bool
	Snapshot                                           *inventory.Snapshot
}

// Inputs is what BuildPicture works from.
type Inputs struct {
	Routers []RouterInput
	// IoT is the IoT inventory; IoTNetworks the network ids counted as IoT networks.
	IoT         []iot.Device
	IoTNetworks map[string]bool
	DNS         []DNSServer
	DHCP        []DHCPSource
	Hosts       []HostView
	Findings    []core.Finding
	VMHosts     []hv.Host
	VMs         []hv.VM
	Storage     []StorageSource
	Certs       []pki.Cert
	Events      []siem.Event
	DNSFixes    []DNSFix
}

// BuildPicture puts NCC's reads together into one Picture.
func BuildPicture(in Inputs) *Picture {
	p := &Picture{Routers: []Router{}, DNS: []DNSServer{}, DNSFixes: append([]DNSFix{}, in.DNSFixes...)}
	inv := map[string]*iot.Device{}
	for i := range in.IoT {
		inv[in.IoT[i].MAC] = &in.IoT[i]
	}
	for _, ri := range in.Routers {
		r := Router{ID: ri.ID, Name: ri.Name, CanChange: ri.CanChange, CanSetDomain: ri.CanSetDomain, CanFirewall: ri.CanFirewall, CanSetZone: ri.CanSetZone,
			CanForward: ri.CanForward, CanObjects: ri.CanObjects, CanRoute: ri.CanRoute, CanDeleteNetwork: ri.CanDeleteNetwork, Networks: []Net{}, Clients: []Client{}, Snapshot: ri.Snapshot}
		snap := ri.Snapshot
		if snap == nil {
			p.Routers = append(p.Routers, r)
			continue
		}
		count := map[string]int{}
		for _, c := range snap.Clients {
			count[c.NetworkID]++
		}
		for _, n := range snap.Networks {
			if n.Purpose == "wan" || strings.Contains(n.Purpose, "vpn") {
				continue
			}
			isIoT := in.IoTNetworks[n.ID]
			if in.IoTNetworks == nil {
				isIoT = iot.DefaultIoTNetwork(n)
			}
			r.Networks = append(r.Networks, Net{ID: n.ID, Name: n.Name, Purpose: n.Purpose, VLAN: n.VLAN, Subnet: n.Subnet,
				Zone: n.Zone, ZoneSource: n.ZoneSource, Isolated: n.Isolated, Internet: n.InternetAccess, IoT: isIoT,
				Clients: count[n.ID], SSIDs: n.SSIDs, DNS: n.DNS})
		}
		r.Firewall = buildFirewallView(snap.Firewall)
		r.Devices, r.DevicesOmitted = buildDevices(snap.Devices)
		r.Links, r.LinksOmitted = buildLinks(snap.Links)
		r.Loops = snap.Loops
		if len(r.Loops) > maxLoops {
			r.Loops = r.Loops[:maxLoops]
		}
		r.WiFi = buildWiFiView(snap.WiFi)
		fwd := map[string][]string{}
		if snap.Firewall != nil {
			for _, f := range snap.Firewall.Forwards {
				if f.Enabled && f.ForwardIP != "" {
					fwd[f.ForwardIP] = append(fwd[f.ForwardIP], strings.ToLower(f.Protocol)+" "+f.ExternalPort)
				}
			}
		}
		for _, c := range snap.Clients {
			mac := iot.NormMAC(c.MAC)
			cl := Client{MAC: mac, Name: cmp.Or(c.Name, mac), IP: c.IP, Vendor: c.Vendor, NetworkID: c.NetworkID, Wired: c.Wired,
				FixedIP: c.FixedIP, SSID: c.SSID, SwitchID: c.SwitchMAC, SwitchPort: c.SwitchPort, APID: c.APMAC}
			if d := inv[mac]; d != nil {
				if d.Ignored {
					cl.NotIoT = true
				} else {
					cl.IoTType = cmp.Or(d.Type, iot.TypeOther)
					cl.KeepWhereItIs, cl.KeepReason = d.NetworkOK, d.NetworkOKReason
					if d.Label != "" {
						cl.Name = d.Label
					}
					cl.Location = strings.Join(nonEmpty(d.Site, d.Building, d.Floor, d.Room), " / ")
				}
			} else if t, ok := iot.Classify(c.Vendor, c.Name); ok {
				cl.IoTType = t
			}
			if c.IP != "" {
				cl.Forwards = fwd[c.IP]
			}
			r.Clients = append(r.Clients, cl)
		}
		sort.SliceStable(r.Clients, func(i, j int) bool { return strings.ToLower(r.Clients[i].Name) < strings.ToLower(r.Clients[j].Name) })
		p.Routers = append(p.Routers, r)
	}
	p.DNS = append(p.DNS, in.DNS...)
	p.DHCP = buildDHCP(in.DHCP)
	p.Hosts = buildHosts(in.Hosts)
	p.HostFindings = buildFindings(in.Findings)
	p.Virt = buildVirt(in.VMHosts, in.VMs)
	p.Storage = buildStorage(in.Storage)
	p.Certificates = buildCerts(in.Certs)
	p.Events = buildEvents(in.Events)
	p.Domain = guessDomain(p.DNS)
	return p
}

// guessDomain picks the internal domain: the shortest forward zone on the DNS servers that
// looks internal, else "lan.".
func guessDomain(servers []DNSServer) string {
	best := ""
	for _, s := range servers {
		for _, z := range s.Zones {
			z = dns.FQDN(z)
			if strings.HasSuffix(z, ".arpa.") {
				continue
			}
			if best == "" || strings.Count(z, ".") < strings.Count(best, ".") || (strings.Count(z, ".") == strings.Count(best, ".") && internalTLD(z) && !internalTLD(best)) {
				best = z
			}
		}
	}
	if best == "" {
		return "lan."
	}
	return best
}

// internalTLD reports whether a zone name ends in a suffix used only inside a network (.lan, .home,
// .internal, .local, .corp, .home.arpa).
func internalTLD(z string) bool {
	for _, t := range []string{".lan.", ".home.", ".internal.", ".local.", ".corp.", ".home.arpa."} {
		if strings.HasSuffix("."+z, t) {
			return true
		}
	}
	return false
}

// router finds a router in the picture by connection id, or nil.
func (p *Picture) router(id int64) *Router {
	for i := range p.Routers {
		if p.Routers[i].ID == id {
			return &p.Routers[i]
		}
	}
	return nil
}

// dnsServer returns the DNS server with this id, or nil.
func (p *Picture) dnsServer(id int64) *DNSServer {
	for i := range p.DNS {
		if p.DNS[i].ID == id {
			return &p.DNS[i]
		}
	}
	return nil
}

// client returns the router's client with this MAC address, or nil.
func (r *Router) client(mac string) *Client {
	for i := range r.Clients {
		if r.Clients[i].MAC == mac {
			return &r.Clients[i]
		}
	}
	return nil
}

// network finds a router's network by id, or else by name (ignoring case). It returns nil when there is none.
func (r *Router) network(ref string) *Net {
	for i := range r.Networks {
		if r.Networks[i].ID == ref {
			return &r.Networks[i]
		}
	}
	for i := range r.Networks {
		if strings.EqualFold(r.Networks[i].Name, ref) {
			return &r.Networks[i]
		}
	}
	return nil
}

// Size is a rough count of what the picture holds, for the page.
func (p *Picture) Size() string {
	nets, clients, zones := 0, 0, 0
	for _, r := range p.Routers {
		nets += len(r.Networks)
		clients += len(r.Clients)
	}
	for _, d := range p.DNS {
		zones += len(d.Zones)
	}
	return fmt.Sprintf("%d networks, %d devices, %d DNS zones", nets, clients, zones)
}

// nonEmpty returns the strings that are not blank.
func nonEmpty(ss ...string) []string {
	var out []string
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}
