// Package drivers defines the device driver interface and registry.
package drivers

import (
	"context"
	"fmt"
	"github.com/dertown/network-control-centre/internal/catalog"
	"sort"
	"sync"

	"github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/vault"
)

// Target is a configured controller or device NCC talks to.
type Target struct {
	ID      int64             `json:"id"`
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Address string            `json:"address"`
	Options map[string]string `json:"options"`
}

// Result is what a collection returns besides the snapshot.
type Result struct {
	Snapshot *inventory.Snapshot
	// OptionUpdates are persisted back into the target, e.g. a TLS fingerprint pinned on first use.
	OptionUpdates map[string]string
	// Traffic is per-client traffic, when the driver can report it.
	Traffic *inventory.TrafficReport
}

// Driver collects inventory from one kind of target. Read-only in the MVP.
type Driver interface {
	Kind() string
	Collect(ctx context.Context, t Target, creds vault.Secret) (*Result, error)
	// Test checks connectivity and credentials without collecting everything.
	Test(ctx context.Context, t Target, creds vault.Secret) (*Result, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Driver{}
)

// Register adds a driver and its entries for the Settings wizard (see package catalog).
// Drivers call it from init.
func Register(d Driver, entries ...catalog.Vendor) {
	mu.Lock()
	registry[d.Kind()] = d
	mu.Unlock()
	catalog.Register(d.Kind(), "device", entries...)
}

// Get returns a registered driver.
func Get(kind string) (Driver, error) {
	mu.RLock()
	defer mu.RUnlock()
	d, ok := registry[kind]
	if !ok {
		return nil, fmt.Errorf("no device driver %q", kind)
	}
	return d, nil
}

// Kinds lists registered drivers.
func Kinds() []string {
	mu.RLock()
	defer mu.RUnlock()
	var out []string
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// NetworkSpec describes a new VLAN network.
type NetworkSpec struct {
	Name string `json:"name"`
	VLAN int    `json:"vlan"`
	// Mode is "gateway" (the router routes the network and can hand out addresses) or
	// "vlan-only" (a VLAN with no gateway or DHCP on the router, for a third-party router).
	Mode string `json:"mode"`
	// Gateway is the router's address with the prefix length, e.g. 192.168.30.1/24 (gateway mode).
	Gateway   string `json:"gateway,omitempty"`
	DHCP      bool   `json:"dhcp"`
	DHCPStart string `json:"dhcp_start,omitempty"`
	DHCPStop  string `json:"dhcp_stop,omitempty"`
	// Isolated blocks traffic from this network to the router's other networks.
	Isolated       bool `json:"isolated"`
	InternetAccess bool `json:"internet_access"`
}

// Ways a client is moved to another network.
const (
	// MovePort sets the untagged (native) network of the switch port the client is cabled to.
	// Everything on that port moves together.
	MovePort = "port"
	// MoveClient overrides the network of one wireless client, keeping it on the same Wi-Fi.
	MoveClient = "client"
)

// ClientMove is one change that puts a client in another network.
type ClientMove struct {
	MAC    string `json:"mac"`
	Name   string `json:"name"`
	Method string `json:"method"`
	// SwitchMAC and SwitchPort name the port for MovePort.
	SwitchMAC  string `json:"switch_mac,omitempty"`
	SwitchPort int    `json:"switch_port,omitempty"`
}

// MoveResult is what happened to one ClientMove.
type MoveResult struct {
	MAC   string   `json:"mac"`
	Name  string   `json:"name"`
	OK    bool     `json:"ok"`
	Error string   `json:"error,omitempty"`
	Notes []string `json:"notes,omitempty"`
	// Warning is set when the change was saved but the client did not end up where it should,
	// e.g. a Wi-Fi client that rejoined on its old network.
	Warning string `json:"warning,omitempty"`
}

// NetworkWriter is a driver that can create networks and move clients between them.
type NetworkWriter interface {
	// CreateNetwork adds a VLAN network and returns its id.
	CreateNetwork(ctx context.Context, t Target, creds vault.Secret, spec NetworkSpec) (string, error)
	// MoveClients puts clients in the network with id networkID. With reconnect, clients are
	// made to ask for a new address straight away (see Reconnect).
	MoveClients(ctx context.Context, t Target, creds vault.Secret, networkID string, moves []ClientMove, reconnect bool) ([]MoveResult, error)
	// Reconnect makes clients ask for a new address: Wi-Fi clients rejoin, a wired client's
	// switch port is power-cycled (PoE) or switched off briefly.
	Reconnect(ctx context.Context, t Target, creds vault.Secret, moves []ClientMove) ([]MoveResult, error)
}

// FixedIPSetter is a driver whose built-in DHCP server can reserve an address for a client.
type FixedIPSetter interface {
	// SetFixedIP gives the client with this MAC the fixed address ip in the network with id
	// networkID, creating the client record when the router has none. name is optional.
	SetFixedIP(ctx context.Context, t Target, creds vault.Secret, mac, ip, networkID, name string) error
}

// NetworkDomainSetter is a driver that can set the DNS domain name a network's DHCP server
// hands out (the clients' search domain), so a VLAN's clients resolve short names in its zone.
type NetworkDomainSetter interface {
	// SetNetworkDomain sets the domain of the network with id networkID; "" clears it.
	// domain has no trailing dot.
	SetNetworkDomain(ctx context.Context, t Target, creds vault.Secret, networkID, domain string) error
}

// NetworkDNSSetter is a driver that can set the DNS servers a network's DHCP server hands out.
type NetworkDNSSetter interface {
	// SetNetworkDNS makes the network with id networkID hand out exactly these DNS server
	// addresses (up to four, in order); an empty list goes back to handing out the router itself.
	SetNetworkDNS(ctx context.Context, t Target, creds vault.Secret, networkID string, servers []string) error
}

// NetworkZoneSetter is a driver with a zone-based firewall that can put a network in a
// firewall zone (which decides what the zone policies do to its traffic).
type NetworkZoneSetter interface {
	// SetNetworkZone puts the network with id networkID in the firewall zone with id zoneID,
	// taking it out of the zone it was in.
	SetNetworkZone(ctx context.Context, t Target, creds vault.Secret, networkID, zoneID string) error
}

// WLANChange is an edit to one Wi-Fi network (SSID). Nil fields are left as they are.
type WLANChange struct {
	Name    *string `json:"name,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
	Hidden  *bool   `json:"hidden,omitempty"`
	// NetworkID is the network (VLAN) the SSID puts its clients in.
	NetworkID *string `json:"network_id,omitempty"`
	// Security is inventory.SecWPA2, SecWPA2WPA3 or SecWPA3. NCC never makes a network
	// open or weaker than WPA2.
	Security *string `json:"security,omitempty"`
	// Passphrase is the new Wi-Fi password. It is never marshalled, so a WLANChange can be
	// written to the audit log or a log line without leaking it.
	Passphrase *string `json:"-"`
	// Bands are the bands the network is broadcast on: "2.4", "5" and "6" (GHz).
	Bands []string `json:"bands,omitempty"`
}

// RadioSetting is a change to one radio of an access point. Nil fields are left as they are.
type RadioSetting struct {
	// Band is "2.4", "5" or "6" (GHz); it picks the radio.
	Band string `json:"band"`
	// Channel is the channel number, or 0 for auto (the access point picks).
	Channel *int `json:"channel,omitempty"`
	// WidthMHz is the channel width: 20, 40, 80, 160 or 320.
	WidthMHz *int `json:"width_mhz,omitempty"`
	// TxPowerMode is auto | high | medium | low | custom; TxPower is the power in dBm for custom.
	TxPowerMode *string `json:"tx_power_mode,omitempty"`
	TxPower     *int    `json:"tx_power,omitempty"`
}

// APChange is a change to one access point's radios and the Wi-Fi networks it broadcasts.
type APChange struct {
	Radios []RadioSetting `json:"radios,omitempty"`
	// SSIDsOff, when set, is the complete list per band ("2.4", "5", "6") of the Wi-Fi
	// networks (by SSID id) this access point stops broadcasting; networks not listed for a
	// band are broadcast there as the network itself says. Bands not in the map are left alone.
	SSIDsOff map[string][]string `json:"ssids_off,omitempty"`
}

// APRadioWriter is a driver that can change access point radios.
type APRadioWriter interface {
	// UpdateAPRadios changes the access point with device id deviceID (its normalised MAC).
	UpdateAPRadios(ctx context.Context, t Target, creds vault.Secret, deviceID string, ch APChange) error
}

// WiFiWriter is a driver that can change Wi-Fi networks.
type WiFiWriter interface {
	// UpdateWLAN changes the SSID with id ssidID.
	UpdateWLAN(ctx context.Context, t Target, creds vault.Secret, ssidID string, ch WLANChange) error
	// WLANPassphrase reads the current passphrase of the SSID with id ssidID.
	WLANPassphrase(ctx context.Context, t Target, creds vault.Secret, ssidID string) (string, error)
}

// FirewallRuleChange is a change to a firewall rule or zone policy. Nil fields are left as they are.
type FirewallRuleChange struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
	// Action is allow, block or reject.
	Action  *string `json:"action,omitempty"`
	Logging *bool   `json:"logging,omitempty"`
	// Protocol is all, tcp, udp, tcp_udp or icmp (zone policies only).
	Protocol *string `json:"protocol,omitempty"`
	// Source and Destination change the zone, addresses and ports a zone policy matches.
	Source      *EndpointChange `json:"source,omitempty"`
	Destination *EndpointChange `json:"destination,omitempty"`
}

// EndpointChange changes one end of a zone policy. Empty fields are left as they are.
type EndpointChange struct {
	ZoneID string `json:"zone_id,omitempty"`
	// AddrMode is any, ips or group; empty keeps the current match (also networks, clients...).
	AddrMode  string   `json:"addr_mode,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	IPGroupID string   `json:"ip_group_id,omitempty"`
	// PortMode is any, ports or group; empty keeps the current ports.
	PortMode    string `json:"port_mode,omitempty"`
	Ports       string `json:"ports,omitempty"`
	PortGroupID string `json:"port_group_id,omitempty"`
}

// NewFirewallPolicy is a zone policy to create: traffic from one zone to another, any source
// and destination address inside them.
type NewFirewallPolicy struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Action      string `json:"action"` // allow | block | reject
	SourceZone  string `json:"source_zone"`
	DestZone    string `json:"dest_zone"`
	// Protocol is all, tcp, udp, tcp_udp or icmp.
	Protocol string `json:"protocol"`
	// DestPort is a port list or range such as "443" or "80,443,8000-8100"; empty for any.
	DestPort string `json:"dest_port,omitempty"`
	Logging  bool   `json:"logging,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// FirewallWriter is a driver that can change firewall rules. mode is the inventory firewall
// mode of the router ("zones" or "legacy").
type FirewallWriter interface {
	UpdateFirewallRule(ctx context.Context, t Target, creds vault.Secret, mode, id string, ch FirewallRuleChange) error
	DeleteFirewallRule(ctx context.Context, t Target, creds vault.Secret, mode, id string) error
	CreateFirewallPolicy(ctx context.Context, t Target, creds vault.Secret, p NewFirewallPolicy) error
}

// PortForwardSpec is a port forward to create or change. On a change, nil Source leaves the
// current source limit (an address or an address group) as it is.
type PortForwardSpec struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Interface is wan, wan2, both or all; empty means wan.
	Interface string `json:"interface,omitempty"`
	// Protocol is tcp, udp or tcp_udp.
	Protocol     string `json:"protocol"`
	ExternalPort string `json:"external_port"`
	ForwardIP    string `json:"forward_ip"`
	ForwardPort  string `json:"forward_port"`
	// Source is "" or "any" for anyone, or an address or CIDR that may connect.
	Source  *string `json:"source,omitempty"`
	Logging bool    `json:"logging,omitempty"`
}

// PortForwardWriter is a driver that can add, change and remove port forwards.
type PortForwardWriter interface {
	CreatePortForward(ctx context.Context, t Target, creds vault.Secret, f PortForwardSpec) error
	UpdatePortForward(ctx context.Context, t Target, creds vault.Secret, id string, f PortForwardSpec) error
	DeletePortForward(ctx context.Context, t Target, creds vault.Secret, id string) error
}

// NetworkDeleter is a driver that can delete a network.
type NetworkDeleter interface {
	// DeleteNetwork removes the network with id networkID.
	DeleteNetwork(ctx context.Context, t Target, creds vault.Secret, networkID string) error
}

// FirewallGroupSpec is an address or port object.
type FirewallGroupSpec struct {
	Name string `json:"name"`
	// Type is address or port; it cannot change after the group is made.
	Type    string   `json:"type"`
	Members []string `json:"members"`
}

// FirewallGroupWriter is a driver that can add, change and remove address and port objects.
type FirewallGroupWriter interface {
	CreateFirewallGroup(ctx context.Context, t Target, creds vault.Secret, g FirewallGroupSpec) error
	UpdateFirewallGroup(ctx context.Context, t Target, creds vault.Secret, id string, g FirewallGroupSpec) error
	DeleteFirewallGroup(ctx context.Context, t Target, creds vault.Secret, id string) error
}

// StaticRouteSpec is a static route to create or change.
type StaticRouteSpec struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Network string `json:"network"`
	// Type is nexthop or blackhole.
	Type     string `json:"type"`
	NextHop  string `json:"next_hop,omitempty"`
	Distance int    `json:"distance"`
}

// RouteWriter is a driver that can add, change and remove static routes.
type RouteWriter interface {
	CreateRoute(ctx context.Context, t Target, creds vault.Secret, r StaticRouteSpec) error
	UpdateRoute(ctx context.Context, t Target, creds vault.Secret, id string, r StaticRouteSpec) error
	DeleteRoute(ctx context.Context, t Target, creds vault.Secret, id string) error
}
