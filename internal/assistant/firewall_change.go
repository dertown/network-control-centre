package assistant

import (
	"fmt"
	"strings"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/fwplan"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Firewall changes the assistant can propose: port forwards, edits to an existing rule,
// address and port objects and static routes, plus deleting a network. The model names things
// as people do; NCC finds them on the router, builds the same request the Firewall page would,
// and checks it with the same code (fwplan), so a step the page would refuse has a Problem.

const (
	// StepFirewallChange is a port forward, rule edit, object or static route change.
	StepFirewallChange = "firewall_change"
	// StepDeleteNetwork deletes a VLAN network.
	StepDeleteNetwork = "delete_network"
)

// FirewallChange is one change as the model writes it. Name is the existing item to change or
// delete (a port forward, rule, object, route), or the name of the new one. Fields left out
// keep the item's current value on an edit.
type FirewallChange struct {
	// Op is port_forward_add | port_forward_edit | port_forward_delete | rule_edit |
	// object_add | object_edit | object_delete | route_add | route_edit | route_delete.
	Op      string `json:"op"`
	Name    string `json:"name"`
	NewName string `json:"new_name,omitempty"`

	Enabled *bool `json:"enabled,omitempty"`
	Logging *bool `json:"logging,omitempty"`

	// port forwards
	WAN          string `json:"wan,omitempty"`      // wan | wan2 | both | all
	Protocol     string `json:"protocol,omitempty"` // tcp | udp | tcp_udp (rule_edit also all, icmp)
	ExternalPort string `json:"external_port,omitempty"`
	ForwardIP    string `json:"forward_ip,omitempty"`
	ForwardPort  string `json:"forward_port,omitempty"`
	AllowedFrom  string `json:"allowed_from,omitempty"` // any, an address or a range

	// rule_edit
	Action string `json:"action,omitempty"`
	// FromZone and ToZone are zone names; FromAddresses and ToAddresses are "any", a list of
	// addresses, or "object:<name>"; FromPorts and ToPorts are "any", a port list, or "object:<name>".
	FromZone      string   `json:"from_zone,omitempty"`
	ToZone        string   `json:"to_zone,omitempty"`
	FromAddresses []string `json:"from_addresses,omitempty"`
	ToAddresses   []string `json:"to_addresses,omitempty"`
	FromPorts     string   `json:"from_ports,omitempty"`
	ToPorts       string   `json:"to_ports,omitempty"`

	// objects
	Type    string   `json:"type,omitempty"` // address | port
	Members []string `json:"members,omitempty"`

	// routes
	Network  string `json:"network,omitempty"`
	NextHop  string `json:"next_hop,omitempty"`
	Distance int    `json:"distance,omitempty"`
	Route    string `json:"route_type,omitempty"` // nexthop | blackhole
}

// findNamed returns the single item whose name matches (ignoring case and spaces); none or several is an error.
func findNamed[T any](items []T, name string, nameOf func(T) string) (*T, error) {
	var hit *T
	for i := range items {
		if strings.EqualFold(strings.TrimSpace(nameOf(items[i])), strings.TrimSpace(name)) {
			if hit != nil {
				return nil, fmt.Errorf("more than one is called %q", name)
			}
			hit = &items[i]
		}
	}
	if hit == nil {
		return nil, fmt.Errorf("there is nothing called %q on the router", name)
	}
	return hit, nil
}

// zoneByName returns the id of the firewall zone with this name.
func zoneByName(fw *inventory.Firewall, name string) (string, error) {
	for _, z := range fw.Zones {
		if strings.EqualFold(z.Name, strings.TrimSpace(name)) {
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("there is no firewall zone called %q", name)
}

// groupByName returns the id of the address or port group with this name, checking it is of the type wanted.
func groupByName(fw *inventory.Firewall, name, typ string) (string, error) {
	g, err := findNamed(fw.Groups, name, func(g inventory.FirewallGroup) string { return g.Name })
	if err != nil {
		return "", err
	}
	if g.Type != typ {
		return "", fmt.Errorf("%q is a %s object, not a %s object", name, g.Type, typ)
	}
	return g.ID, nil
}

// endpointChange turns the model's address and port words into an edit of one end of a rule.
func endpointChange(fw *inventory.Firewall, zone string, addrs []string, ports string) (*drivers.EndpointChange, error) {
	if zone == "" && len(addrs) == 0 && ports == "" {
		return nil, nil
	}
	ec := &drivers.EndpointChange{}
	if zone != "" {
		id, err := zoneByName(fw, zone)
		if err != nil {
			return nil, err
		}
		ec.ZoneID = id
	}
	switch {
	case len(addrs) == 0:
	case len(addrs) == 1 && strings.EqualFold(strings.TrimSpace(addrs[0]), "any"):
		ec.AddrMode = "any"
	case len(addrs) == 1 && strings.HasPrefix(strings.ToLower(addrs[0]), "object:"):
		id, err := groupByName(fw, strings.TrimSpace(addrs[0][len("object:"):]), "address")
		if err != nil {
			return nil, err
		}
		ec.AddrMode, ec.IPGroupID = "group", id
	default:
		ec.AddrMode, ec.IPs = "ips", addrs
	}
	switch p := strings.TrimSpace(ports); {
	case p == "":
	case strings.EqualFold(p, "any"):
		ec.PortMode = "any"
	case strings.HasPrefix(strings.ToLower(p), "object:"):
		id, err := groupByName(fw, strings.TrimSpace(p[len("object:"):]), "port")
		if err != nil {
			return nil, err
		}
		ec.PortMode, ec.PortGroupID = "group", id
	default:
		ec.PortMode, ec.Ports = "ports", p
	}
	return ec, nil
}

// strp returns a pointer to s.
func strp(s string) *string { return &s }

// buildFirewallRequest finds what a change names on the router and builds the request the
// Firewall page would send for it.
func buildFirewallRequest(fw *inventory.Firewall, c FirewallChange) (fwplan.Request, error) {
	var req fwplan.Request
	op := strings.ToLower(strings.TrimSpace(c.Op))
	switch op {
	case "port_forward_add", "port_forward_edit", "port_forward_delete":
		spec := drivers.PortForwardSpec{Name: c.Name, Enabled: true, Interface: "wan", Protocol: "tcp"}
		if op != "port_forward_add" {
			f, err := findNamed(fw.Forwards, c.Name, func(f inventory.PortForward) string { return f.Name })
			if err != nil {
				return req, err
			}
			req.ForwardID = f.ID
			if op == "port_forward_delete" {
				req.Delete = true
				return req, nil
			}
			spec = drivers.PortForwardSpec{Name: f.Name, Enabled: f.Enabled, Interface: f.InterfaceKey, Protocol: strings.ToLower(strings.ReplaceAll(f.Protocol, "/", "_")),
				ExternalPort: f.ExternalPort, ForwardIP: f.ForwardIP, ForwardPort: f.ForwardPort, Logging: f.Logging}
		}
		if c.NewName != "" {
			spec.Name = c.NewName
		}
		if c.Enabled != nil {
			spec.Enabled = *c.Enabled
		}
		if c.Logging != nil {
			spec.Logging = *c.Logging
		}
		for _, o := range []struct {
			to *string
			v  string
		}{{&spec.Interface, c.WAN}, {&spec.Protocol, strings.ToLower(c.Protocol)}, {&spec.ExternalPort, c.ExternalPort},
			{&spec.ForwardIP, c.ForwardIP}, {&spec.ForwardPort, c.ForwardPort}} {
			if o.v != "" {
				*o.to = o.v
			}
		}
		if c.AllowedFrom != "" {
			spec.Source = strp(c.AllowedFrom)
		}
		req.Forward = &spec
	case "rule_edit":
		r, err := findNamed(fw.Rules, c.Name, func(r inventory.FirewallRule) string { return r.Name })
		if err != nil {
			return req, err
		}
		req.RuleID = r.ID
		if c.NewName != "" {
			req.Name = strp(c.NewName)
		}
		req.Enabled, req.Logging = c.Enabled, c.Logging
		if c.Action != "" {
			req.Action = strp(strings.ToLower(c.Action))
		}
		if c.Protocol != "" {
			req.Protocol = strp(strings.ToLower(c.Protocol))
		}
		if req.Source, err = endpointChange(fw, c.FromZone, c.FromAddresses, c.FromPorts); err != nil {
			return req, err
		}
		if req.Destination, err = endpointChange(fw, c.ToZone, c.ToAddresses, c.ToPorts); err != nil {
			return req, err
		}
	case "object_add", "object_edit", "object_delete":
		spec := drivers.FirewallGroupSpec{Name: c.Name, Type: strings.ToLower(c.Type), Members: c.Members}
		if op != "object_add" {
			g, err := findNamed(fw.Groups, c.Name, func(g inventory.FirewallGroup) string { return g.Name })
			if err != nil {
				return req, err
			}
			req.GroupID = g.ID
			if op == "object_delete" {
				req.Delete = true
				return req, nil
			}
			spec.Type = g.Type
			if len(c.Members) == 0 {
				spec.Members = g.Members
			}
			if c.NewName != "" {
				spec.Name = c.NewName
			} else {
				spec.Name = g.Name
			}
		}
		req.Group = &spec
	case "route_add", "route_edit", "route_delete":
		spec := drivers.StaticRouteSpec{Name: c.Name, Enabled: true, Network: c.Network, Type: strings.ToLower(c.Route), NextHop: c.NextHop, Distance: c.Distance}
		if spec.Type == "" {
			spec.Type = "nexthop"
		}
		if c.Enabled != nil {
			spec.Enabled = *c.Enabled
		}
		if op != "route_add" {
			r, err := findNamed(fw.Routes, c.Name, func(r inventory.StaticRoute) string { return r.Name })
			if err != nil {
				return req, err
			}
			req.RouteID = r.ID
			if op == "route_delete" {
				req.Delete = true
				return req, nil
			}
			if r.Type == "interface" {
				return req, fmt.Errorf("%q goes out of an interface, which NCC does not edit", r.Name)
			}
			cur := drivers.StaticRouteSpec{Name: r.Name, Enabled: r.Enabled, Network: r.Network, Type: r.Type, NextHop: r.NextHop, Distance: r.Distance}
			if c.NewName != "" {
				cur.Name = c.NewName
			}
			if c.Enabled != nil {
				cur.Enabled = *c.Enabled
			}
			if c.Network != "" {
				cur.Network = c.Network
			}
			if c.Route != "" {
				cur.Type = strings.ToLower(c.Route)
			}
			if c.NextHop != "" {
				cur.NextHop = c.NextHop
			}
			if c.Distance != 0 {
				cur.Distance = c.Distance
			}
			spec = cur
		}
		req.Route = &spec
	default:
		return req, fmt.Errorf("NCC does not know the change %q", c.Op)
	}
	return req, nil
}

// capabilityFor says whether the router's driver can perform the operation (firewall rules, port forwards,
// objects or static routes) and names that kind of change for messages.
func capabilityFor(r *Router, op string) (bool, string) {
	switch {
	case strings.HasPrefix(op, "port_forward"):
		return r.CanForward, "port forwards"
	case strings.HasPrefix(op, "object"):
		return r.CanObjects, "address and port objects"
	case strings.HasPrefix(op, "route"):
		return r.CanRoute, "static routes"
	}
	return r.CanFirewall, "firewall rules"
}

// checkFirewallChange fills in a firewall_change step: the request to send, the changes it
// makes and its warnings, or a Problem when the Firewall page would refuse it.
func checkFirewallChange(r *Router, c FirewallChange, st *Step) {
	st.Change = &c
	st.Title = "Change the firewall on " + r.Name
	var fw *inventory.Firewall
	if r.Snapshot != nil {
		fw = r.Snapshot.Firewall
	}
	if ok, what := capabilityFor(r, strings.ToLower(c.Op)); !ok {
		st.Problem = "NCC cannot change " + what + " on " + r.Name + " yet"
		return
	}
	if fw == nil {
		st.Problem = "NCC has not read the firewall of " + r.Name + " yet"
		return
	}
	req, err := buildFirewallRequest(fw, c)
	if err != nil {
		st.Problem = err.Error()
		return
	}
	plan, err := fwplan.Make(fw, req)
	if err != nil {
		st.Problem = err.Error()
		return
	}
	st.Request, st.Changes = &req, plan.Changes
	st.Title = plan.Summary + " on " + r.Name
	st.Warnings = append(st.Warnings, plan.Warnings...)
}

// checkDeleteNetwork fills in a delete_network step with the same checks as the VLANs page.
func checkDeleteNetwork(r *Router, as AnswerStep, st *Step) {
	st.NetworkName = strings.TrimSpace(as.Network)
	st.Title = "Delete the network " + st.NetworkName + " on " + r.Name
	if !r.CanDeleteNetwork {
		st.Problem = "NCC cannot delete networks on " + r.Name + " yet"
		return
	}
	if r.Snapshot == nil {
		st.Problem = "NCC has not read " + r.Name + " yet"
		return
	}
	n, err := findNamed(r.Snapshot.Networks, st.NetworkName, func(n inventory.Network) string { return n.Name })
	if err != nil {
		st.Problem = err.Error()
		return
	}
	st.NetworkID, st.NetworkName = n.ID, n.Name
	st.Title = "Delete the network " + n.Name + " on " + r.Name
	plan, err := fwplan.DeleteNetwork(r.Snapshot, n.ID)
	if err != nil {
		st.Problem = err.Error()
		return
	}
	st.Warnings = append(st.Warnings, plan.Warnings...)
}
