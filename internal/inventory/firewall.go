package inventory

// Firewall modes: how the router's firewall is configured.
const (
	FirewallZones  = "zones"  // zone-based firewall policies (UniFi Network 9 and later)
	FirewallLegacy = "legacy" // rule sets such as WAN_IN and LAN_IN (older UniFi Network)
)

// Firewall is the router's firewall rules and port forwards, read-only.
type Firewall struct {
	// Mode is FirewallZones or FirewallLegacy; empty when no rule list could be read.
	Mode string `json:"mode,omitempty"`
	// Zones are the firewall zones (zone-based firewall only), with the networks in each.
	Zones    []FirewallZone `json:"zones,omitempty"`
	Rules    []FirewallRule `json:"rules"`
	Forwards []PortForward  `json:"forwards"`
	// Groups are the address and port objects that rules and forwards refer to.
	Groups []FirewallGroup `json:"groups"`
	// Routes are the static routes the admin set up.
	Routes []StaticRoute `json:"routes"`
	// Notes say which lists the router refused or does not have.
	Notes  []string `json:"notes,omitempty"`
	Target string   `json:"target"`
}

// FirewallZone is a firewall zone: a group of networks that policies are written between.
type FirewallZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Key is UniFi's own name for a built-in zone (internal, external, gateway, vpn, hotspot,
	// dmz); empty for zones the admin made.
	Key      string   `json:"key,omitempty"`
	Networks []string `json:"networks"`
}

// FirewallRule is one firewall policy or rule.
type FirewallRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	// Action is allow, block or reject.
	Action string `json:"action"`
	Index  int    `json:"index"`
	// Builtin is set for rules the router made itself (UniFi's predefined policies).
	Builtin bool `json:"builtin,omitempty"`
	// Ruleset is the legacy rule set (WAN_IN, LAN_IN...), empty for zone policies.
	Ruleset     string           `json:"ruleset,omitempty"`
	Source      FirewallEndpoint `json:"source"`
	Destination FirewallEndpoint `json:"destination"`
	Protocol    string           `json:"protocol"`
	IPVersion   string           `json:"ip_version,omitempty"`
	// States are the connection states matched (new, established...); empty means all.
	States   []string `json:"states,omitempty"`
	Schedule string   `json:"schedule,omitempty"`
	Logging  bool     `json:"logging,omitempty"`
	Target   string   `json:"target"`
}

// FirewallEndpoint is the source or destination of a rule.
type FirewallEndpoint struct {
	Zone   string `json:"zone,omitempty"` // zone name, for zone policies
	ZoneID string `json:"zone_id,omitempty"`
	// Match is what the rule matches in that zone, e.g. "Any", "IoT network", "10.0.0.5".
	Match string `json:"match"`
	Port  string `json:"port,omitempty"`
	// Negate is set when the rule matches everything except Match.
	Negate bool `json:"negate,omitempty"`
	// The fields below say how the endpoint is set, for editing (zone policies only).
	// AddrKind is any, ips, group or other (a network, client, region, app... NCC leaves alone).
	AddrKind  string   `json:"addr_kind,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	GroupID   string   `json:"group_id,omitempty"`
	PortKind  string   `json:"port_kind,omitempty"` // any, ports or group
	Ports     string   `json:"ports,omitempty"`
	PortGroup string   `json:"port_group_id,omitempty"`
}

// FirewallGroup is an address or port object.
type FirewallGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type is "address" or "port".
	Type    string   `json:"type"`
	Members []string `json:"members"`
	// UsedBy names the rules and port forwards that use the group.
	UsedBy []string `json:"used_by,omitempty"`
	Target string   `json:"target"`
}

// StaticRoute is a static route in the router's routing table.
type StaticRoute struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Network is the destination, such as 10.20.0.0/16.
	Network string `json:"network"`
	// Type is nexthop (via a gateway address), interface (out of a WAN or network) or blackhole.
	Type     string `json:"type"`
	NextHop  string `json:"next_hop,omitempty"`
	Distance int    `json:"distance"`
	Target   string `json:"target"`
}

// PortForward is a port forwarding (destination NAT) rule.
type PortForward struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Interface is the WAN it listens on: "WAN", "WAN2", "Both" or "All".
	Interface string `json:"interface,omitempty"`
	// InterfaceKey is the router's own value for Interface: wan, wan2, both or all.
	InterfaceKey string `json:"interface_key,omitempty"`
	Protocol     string `json:"protocol"`
	ExternalPort string `json:"external_port"`
	// Source limits who may connect: "Any", an address, or a group name.
	Source string `json:"source"`
	// Destination is the WAN address it applies to, when limited to one.
	Destination string `json:"destination,omitempty"`
	ForwardIP   string `json:"forward_ip"`
	ForwardPort string `json:"forward_port"`
	// ForwardClient is the name of the client at ForwardIP, when known.
	ForwardClient string `json:"forward_client,omitempty"`
	Logging       bool   `json:"logging,omitempty"`
	Target        string `json:"target"`
}
