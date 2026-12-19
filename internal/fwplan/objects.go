package fwplan

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Rule endpoint edits (zones, addresses, ports, protocol), address and port objects, and
// static routes. They share the firewall plan and apply calls.

var protoDisplay = map[string]string{"all": "Any", "tcp": "TCP", "udp": "UDP", "tcp_udp": "TCP/UDP", "icmp": "ICMP"}

// protoKey turns a protocol as shown to the person (Any, TCP/UDP) into the router's key (all, tcp_udp).
func protoKey(display string) string {
	switch strings.ToLower(display) {
	case "any", "":
		return "all"
	case "tcp/udp":
		return "tcp_udp"
	}
	return strings.ToLower(display)
}

// validAddress accepts an IP address, a CIDR prefix or an "a-b" range of one family in order.
func validAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return false
	}
	x, e1 := netip.ParseAddr(strings.TrimSpace(a))
	y, e2 := netip.ParseAddr(strings.TrimSpace(b))
	return e1 == nil && e2 == nil && x.Is4() == y.Is4() && x.Compare(y) <= 0
}

// validPortOrRange accepts one port or one range (no lists) within 1-65535.
func validPortOrRange(s string) bool {
	_, _, err := portBounds(s)
	return err == nil && !strings.ContainsAny(s, ",")
}

// findGroup returns the address or port object with the given id, or nil.
func findGroup(fw *inventory.Firewall, id string) *inventory.FirewallGroup {
	for i := range fw.Groups {
		if fw.Groups[i].ID == id {
			return &fw.Groups[i]
		}
	}
	return nil
}

// planEndpoint checks a change to one end of a zone policy and returns what that end will show.
func planEndpoint(fw *inventory.Firewall, side string, old inventory.FirewallEndpoint, ch *drivers.EndpointChange, proto string) (zone, match, port string, err error) {
	zone, match, port = old.Zone, old.Match, old.Port
	if ch == nil {
		return
	}
	if ch.ZoneID != "" {
		found := false
		for _, z := range fw.Zones {
			if z.ID == ch.ZoneID {
				zone, found = z.Name, true
			}
		}
		if !found {
			return "", "", "", fmt.Errorf("pick the %s zone from the router's zones", side)
		}
	}
	switch ch.AddrMode {
	case "":
	case "any":
		match = "Any"
	case "ips":
		if len(ch.IPs) == 0 || len(ch.IPs) > 64 {
			return "", "", "", fmt.Errorf("give the %s one to 64 addresses", side)
		}
		for i, ip := range ch.IPs {
			ch.IPs[i] = strings.TrimSpace(ip)
			if !validAddress(ch.IPs[i]) {
				return "", "", "", fmt.Errorf("%q is not an address, range or 10.0.0.0/24 style network", ip)
			}
		}
		match = strings.Join(ch.IPs, ", ")
	case "group":
		g := findGroup(fw, ch.IPGroupID)
		if g == nil || g.Type != "address" {
			return "", "", "", fmt.Errorf("pick an address object for the %s", side)
		}
		match = g.Name
	default:
		return "", "", "", errors.New("address must be any, ips or group")
	}
	switch ch.PortMode {
	case "":
	case "any":
		port = ""
	case "ports", "group":
		if proto != "tcp" && proto != "udp" && proto != "tcp_udp" {
			return "", "", "", errors.New("ports need the protocol TCP, UDP or TCP/UDP")
		}
		if ch.PortMode == "ports" {
			ch.Ports = strings.ReplaceAll(ch.Ports, " ", "")
			if !portList.MatchString(ch.Ports) {
				return "", "", "", errors.New("ports look like 443 or 80,443,8000-8100")
			}
			port = ch.Ports
		} else {
			g := findGroup(fw, ch.PortGroupID)
			if g == nil || g.Type != "port" {
				return "", "", "", fmt.Errorf("pick a port object for the %s", side)
			}
			port = g.Name + " (" + strings.Join(g.Members, ", ") + ")"
		}
	default:
		return "", "", "", errors.New("port mode must be any, ports or group")
	}
	return
}

// planRuleEndpoints adds the protocol, zone, address and port changes of an edit to its plan.
func planRuleEndpoints(fw *inventory.Firewall, rule *inventory.FirewallRule, in Request, p *Plan, add func(string, string, string)) error {
	if in.Protocol == nil && in.Source == nil && in.Destination == nil {
		return nil
	}
	if fw.Mode != inventory.FirewallZones {
		return errors.New("NCC edits zones, addresses, ports and protocol only on a router with the zone-based firewall")
	}
	proto := protoKey(rule.Protocol)
	if in.Protocol != nil {
		pk := strings.ToLower(*in.Protocol)
		if _, ok := protoDisplay[pk]; !ok {
			return errors.New("protocol must be all, tcp, udp, tcp_udp or icmp")
		}
		proto = pk
		add("Protocol", rule.Protocol, protoDisplay[pk])
	}
	for _, side := range []struct {
		name string
		old  inventory.FirewallEndpoint
		ch   *drivers.EndpointChange
	}{{"source", rule.Source, in.Source}, {"destination", rule.Destination, in.Destination}} {
		z, m, port, err := planEndpoint(fw, side.name, side.old, side.ch, proto)
		if err != nil {
			return err
		}
		title := strings.ToUpper(side.name[:1]) + side.name[1:]
		add(title+" zone", side.old.Zone, z)
		add(title+" address", side.old.Match, m)
		add(title+" port", orAny(side.old.Port), orAny(port))
		if side.ch != nil && side.ch.PortMode == "" && port != "" && proto != "tcp" && proto != "udp" && proto != "tcp_udp" {
			return errors.New("this rule has ports, so the protocol must stay TCP, UDP or TCP/UDP")
		}
	}
	// a change to the zones on both sides to the same zone is allowed by the router; only warn on allow-all
	if rule.Action == "allow" && in.Source != nil && in.Source.AddrMode == "any" && in.Destination != nil && in.Destination.AddrMode == "any" {
		p.Warnings = append(p.Warnings, "This rule now allows traffic from any address to any address between its zones.")
	}
	return nil
}

// orAny returns s, or "any" when it is empty.
func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// ---- objects ----

// planGroup checks creating, changing or deleting an address or port object and returns the plan.
// An object that rules still use cannot be deleted.
func planGroup(fw *inventory.Firewall, in Request) (*Plan, error) {
	var old *inventory.FirewallGroup
	if in.GroupID != "" {
		if old = findGroup(fw, in.GroupID); old == nil {
			return nil, errors.New("that object is not in the last poll of the router; refresh and try again")
		}
	}
	if in.Delete {
		if old == nil {
			return nil, errors.New("pick the object to delete")
		}
		if len(old.UsedBy) > 0 {
			return nil, fmt.Errorf("%s is used by %s; change those first", old.Name, strings.Join(old.UsedBy, ", "))
		}
		return &Plan{Kind: "delete", Summary: "Delete object “" + old.Name + "”", Warnings: []string{"Deleting cannot be undone from NCC."},
			Changes: []Change{{"Object", old.Name + " (" + strings.Join(old.Members, ", ") + ")", "deleted"}}}, nil
	}
	g := in.Group
	if g == nil {
		return nil, errors.New("nothing to change")
	}
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || len(g.Name) > 128 {
		return nil, errors.New("the name must be 1 to 128 characters")
	}
	if g.Type != "address" && g.Type != "port" {
		return nil, errors.New("an object is an address or a port object")
	}
	if old != nil && old.Type != g.Type {
		return nil, errors.New("an object's type cannot change; make a new one")
	}
	if len(g.Members) == 0 || len(g.Members) > 256 {
		return nil, errors.New("an object needs 1 to 256 entries")
	}
	for i, m := range g.Members {
		m = strings.TrimSpace(m)
		g.Members[i] = m
		if (g.Type == "address" && !validAddress(m)) || (g.Type == "port" && !validPortOrRange(m)) {
			return nil, fmt.Errorf("%q is not a valid %s entry", m, g.Type)
		}
	}
	for _, o := range fw.Groups {
		if (old == nil || o.ID != old.ID) && strings.EqualFold(o.Name, g.Name) {
			return nil, errors.New("an object named " + o.Name + " already exists")
		}
	}
	p := &Plan{Changes: []Change{}, Warnings: []string{}}
	var oldMembers, oldName string
	if old != nil {
		p.Kind, p.Summary = "edit", "Change object “"+old.Name+"”"
		oldMembers, oldName = strings.Join(old.Members, ", "), old.Name
		if len(old.UsedBy) > 0 {
			p.Warnings = append(p.Warnings, "Changing this object changes what "+strings.Join(old.UsedBy, ", ")+" match, at once.")
		}
	} else {
		p.Kind, p.Summary = "create", "Add object “"+g.Name+"”"
		p.Changes = append(p.Changes, Change{"Type", "", g.Type})
	}
	add := func(s, from, to string) {
		if old == nil || from != to {
			p.Changes = append(p.Changes, Change{s, from, to})
		}
	}
	add("Name", oldName, g.Name)
	add("Entries", oldMembers, strings.Join(g.Members, ", "))
	if old != nil && len(p.Changes) == 0 {
		return nil, errors.New("nothing to change")
	}
	return p, nil
}

// ---- static routes ----

// planRoute checks creating, changing or deleting a static route and returns the plan.
func planRoute(fw *inventory.Firewall, in Request) (*Plan, error) {
	var old *inventory.StaticRoute
	if in.RouteID != "" {
		for i := range fw.Routes {
			if fw.Routes[i].ID == in.RouteID {
				old = &fw.Routes[i]
			}
		}
		if old == nil {
			return nil, errors.New("that route is not in the last poll of the router; refresh and try again")
		}
	}
	if in.Delete {
		if old == nil {
			return nil, errors.New("pick the route to delete")
		}
		return &Plan{Kind: "delete", Summary: "Delete route “" + old.Name + "”", Warnings: []string{"Traffic to " + old.Network + " follows the router's other routes once this is gone."},
			Changes: []Change{{"Route", old.Name + " (" + routeText(*old) + ")", "deleted"}}}, nil
	}
	r := in.Route
	if r == nil {
		return nil, errors.New("nothing to change")
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 128 {
		return nil, errors.New("the name must be 1 to 128 characters")
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(r.Network))
	if err != nil || !pfx.Addr().Is4() {
		return nil, errors.New("the destination looks like 10.20.0.0/16")
	}
	if pfx.Masked() != pfx {
		return nil, fmt.Errorf("%s has host bits set; use %s", r.Network, pfx.Masked())
	}
	r.Network = pfx.String()
	switch r.Type {
	case "nexthop":
		if a, err := netip.ParseAddr(strings.TrimSpace(r.NextHop)); err != nil || !a.Is4() {
			return nil, errors.New("the next hop is a gateway address such as 192.168.1.2")
		}
		r.NextHop = strings.TrimSpace(r.NextHop)
		if pfx.Contains(netip.MustParseAddr(r.NextHop)) {
			return nil, errors.New("the next hop cannot be inside the destination network")
		}
	case "blackhole":
		r.NextHop = ""
	default:
		return nil, errors.New("route type must be nexthop or blackhole")
	}
	if r.Distance == 0 {
		r.Distance = 1
	}
	if r.Distance < 1 || r.Distance > 255 {
		return nil, errors.New("the distance runs from 1 to 255")
	}
	p := &Plan{Changes: []Change{}, Warnings: []string{}}
	var o inventory.StaticRoute
	if old != nil {
		o = *old
		p.Kind, p.Summary = "edit", "Change route “"+o.Name+"”"
	} else {
		p.Kind, p.Summary = "create", "Add route “"+r.Name+"”"
	}
	add := func(s, from, to string) {
		if old == nil || from != to {
			p.Changes = append(p.Changes, Change{s, from, to})
		}
	}
	add("Name", o.Name, r.Name)
	add("Destination", o.Network, r.Network)
	via := "via " + r.NextHop
	oldVia := ""
	if old != nil {
		oldVia = routeText(o)[len(o.Network)+1:]
	}
	if r.Type == "blackhole" {
		via = "blackhole (drop)"
	}
	add("Next hop", oldVia, via)
	add("Distance", fmt.Sprint(o.Distance), fmt.Sprint(r.Distance))
	add("Enabled", onOffIf(old != nil, o.Enabled), onOff(r.Enabled))
	if old != nil && len(p.Changes) == 0 {
		return nil, errors.New("nothing to change")
	}
	if r.Enabled {
		if pfx.Bits() == 0 {
			p.Warnings = append(p.Warnings, "A route to 0.0.0.0/0 can replace the router's internet connection.")
		}
		if r.Type == "blackhole" {
			p.Warnings = append(p.Warnings, "This drops all traffic to "+r.Network+" as soon as it is saved.")
		}
		if pfx.Bits() < 8 && pfx.Bits() > 0 {
			p.Warnings = append(p.Warnings, "This is a very wide route ("+r.Network+"); it may catch traffic meant for your own networks.")
		}
	}
	for _, x := range fw.Routes {
		if (old == nil || x.ID != old.ID) && x.Enabled && r.Enabled && x.Network == r.Network {
			p.Warnings = append(p.Warnings, "“"+x.Name+"” already routes "+x.Network+"; the lower distance wins.")
		}
	}
	return p, nil
}

// routeText describes a static route in words: "net blackhole (drop)" or "net via next-hop".
func routeText(r inventory.StaticRoute) string {
	if r.Type == "blackhole" {
		return r.Network + " blackhole (drop)"
	}
	return r.Network + " via " + r.NextHop
}
