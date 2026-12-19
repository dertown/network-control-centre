// Package fwplan checks a requested firewall change against what NCC last read of a router and
// says what it will do. The Firewall and VLANs pages and the assistant share it, so a change is
// held to the same rules whoever asks for it.
package fwplan

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Request is a requested firewall change: edit or delete the rule RuleID, or create New.
type Request struct {
	TargetID    int64   `json:"target_id"`
	RuleID      string  `json:"rule_id,omitempty"`
	Delete      bool    `json:"delete,omitempty"`
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
	Action      *string `json:"action,omitempty"`
	Logging     *bool   `json:"logging,omitempty"`

	New *drivers.NewFirewallPolicy `json:"new,omitempty"`

	// Forward creates a port forward, or sets the one ForwardID to these values; ForwardID with
	// Delete removes it.
	Forward   *drivers.PortForwardSpec `json:"forward,omitempty"`
	ForwardID string                   `json:"forward_id,omitempty"`

	// Protocol, Source and Destination change what an existing zone policy matches.
	Protocol    *string                 `json:"protocol,omitempty"`
	Source      *drivers.EndpointChange `json:"source,omitempty"`
	Destination *drivers.EndpointChange `json:"destination,omitempty"`

	// Group (with GroupID to change one) and Route (with RouteID) edit objects and static routes.
	Group   *drivers.FirewallGroupSpec `json:"group,omitempty"`
	GroupID string                     `json:"group_id,omitempty"`
	Route   *drivers.StaticRouteSpec   `json:"route,omitempty"`
	RouteID string                     `json:"route_id,omitempty"`
}

// Change is one line of a plan: a setting, what it is now and what it will become.
type Change struct {
	Setting string `json:"setting"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// Plan is what a Request will do, written for the person to confirm: a one-line summary, the
// kind of change, the field-level changes and any warnings about side effects.
type Plan struct {
	Summary  string   `json:"summary"`
	Kind     string   `json:"kind"` // edit | delete | create
	Changes  []Change `json:"changes"`
	Warnings []string `json:"warnings"`
}

// portList matches a port list such as 443 or 80,443,8000-8100.
var portList = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$`)

// onOff renders a boolean as "on" or "off" for the change list.
func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// validAction reports whether a is a firewall action the router understands.
func validAction(a string) bool { return a == "allow" || a == "block" || a == "reject" }

// Make checks a requested change against the router's firewall and says what it will do.
func Make(fw *inventory.Firewall, in Request) (*Plan, error) {
	if in.Forward != nil || in.ForwardID != "" {
		return planPortForward(fw, in)
	}
	if in.Group != nil || in.GroupID != "" {
		return planGroup(fw, in)
	}
	if in.Route != nil || in.RouteID != "" {
		return planRoute(fw, in)
	}
	if in.New != nil {
		return NewPolicy(fw, *in.New)
	}
	var rule *inventory.FirewallRule
	for i := range fw.Rules {
		if fw.Rules[i].ID == in.RuleID {
			rule = &fw.Rules[i]
		}
	}
	if rule == nil {
		return nil, errors.New("that rule is not in the last poll of the router; refresh and try again")
	}
	if rule.Builtin {
		return nil, errors.New(rule.Name + " is one of the router's own policies; change it in UniFi Network")
	}
	p := &Plan{Changes: []Change{}, Warnings: []string{}}
	if in.Delete {
		p.Kind, p.Summary = "delete", "Delete “"+rule.Name+"”"
		p.Changes = append(p.Changes, Change{"Rule", rule.Name + " (" + rule.Action + ")", "deleted"})
		p.Warnings = append(p.Warnings, "Deleting cannot be undone from NCC. Traffic the rule matched is handled by the next rule or the zone's default.")
		if rule.Action == "block" || rule.Action == "reject" {
			p.Warnings = append(p.Warnings, "This rule blocks traffic; once it is gone that traffic may be allowed.")
		}
		return p, nil
	}
	p.Kind, p.Summary = "edit", "Change “"+rule.Name+"”"
	add := func(setting, from, to string) {
		if from != to {
			p.Changes = append(p.Changes, Change{setting, from, to})
		}
	}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" || len(n) > 128 {
			return nil, errors.New("the name must be 1 to 128 characters")
		}
		add("Name", rule.Name, n)
		in.Name = &n
	}
	if in.Description != nil {
		add("Description", rule.Description, strings.TrimSpace(*in.Description))
	}
	if in.Action != nil {
		a := strings.ToLower(*in.Action)
		if !validAction(a) {
			return nil, errors.New("action must be allow, block or reject")
		}
		add("Action", rule.Action, a)
		if a != "allow" && rule.Action == "allow" {
			p.Warnings = append(p.Warnings, "This stops traffic the rule used to allow. It takes effect on the router at once.")
		}
	}
	if in.Enabled != nil {
		add("Enabled", onOff(rule.Enabled), onOff(*in.Enabled))
		if !*in.Enabled && rule.Enabled && rule.Action != "allow" {
			p.Warnings = append(p.Warnings, "Turning this blocking rule off lets the traffic it blocked through.")
		}
		if !*in.Enabled && rule.Enabled && rule.Action == "allow" {
			p.Warnings = append(p.Warnings, "Turning this allow rule off may cut traffic that depends on it.")
		}
	}
	if in.Logging != nil {
		add("Logging", onOff(rule.Logging), onOff(*in.Logging))
	}
	if err := planRuleEndpoints(fw, rule, in, p, add); err != nil {
		return nil, err
	}
	if len(p.Changes) == 0 {
		return nil, errors.New("nothing to change")
	}
	return p, nil
}

// NewPolicy checks a new zone policy (name, action, zones, protocol and ports) and returns the
// plan to create it. Only routers with the zone-based firewall can take new policies.
func NewPolicy(fw *inventory.Firewall, n drivers.NewFirewallPolicy) (*Plan, error) {
	if fw.Mode != inventory.FirewallZones {
		return nil, errors.New("NCC can add rules only on a router with the zone-based firewall")
	}
	zone := func(id string) (string, bool) {
		for _, z := range fw.Zones {
			if z.ID == id {
				return z.Name, true
			}
		}
		return "", false
	}
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" || len(n.Name) > 128 {
		return nil, errors.New("the name must be 1 to 128 characters")
	}
	if !validAction(n.Action) {
		return nil, errors.New("action must be allow, block or reject")
	}
	src, ok1 := zone(n.SourceZone)
	dst, ok2 := zone(n.DestZone)
	if !ok1 || !ok2 {
		return nil, errors.New("pick a source and a destination zone from the router's zones")
	}
	switch n.Protocol {
	case "", "all", "tcp", "udp", "tcp_udp", "icmp":
	default:
		return nil, errors.New("protocol must be all, tcp, udp, tcp_udp or icmp")
	}
	n.DestPort = strings.ReplaceAll(n.DestPort, " ", "")
	if n.DestPort != "" {
		if !portList.MatchString(n.DestPort) {
			return nil, errors.New("ports look like 443 or 80,443,8000-8100")
		}
		if n.Protocol == "" || n.Protocol == "all" || n.Protocol == "icmp" {
			return nil, errors.New("a port needs the protocol TCP, UDP or TCP/UDP")
		}
	}
	proto := n.Protocol
	if proto == "" {
		proto = "all"
	}
	port := n.DestPort
	if port == "" {
		port = "any"
	}
	p := &Plan{Kind: "create", Summary: "Add policy “" + n.Name + "”", Warnings: []string{}, Changes: []Change{
		{"Name", "", n.Name}, {"Action", "", n.Action}, {"From zone", "", src}, {"To zone", "", dst},
		{"Protocol", "", proto}, {"Destination port", "", port}, {"Enabled", "", onOff(n.Enabled)}, {"Logging", "", onOff(n.Logging)},
	}}
	if n.Action != "allow" && n.Enabled {
		p.Warnings = append(p.Warnings, fmt.Sprintf("This blocks %s traffic from %s to %s as soon as it is saved.", proto, src, dst))
	}
	if n.Action == "allow" && n.Enabled && proto == "all" && n.DestPort == "" {
		p.Warnings = append(p.Warnings, fmt.Sprintf("This allows all traffic from %s to %s.", src, dst))
	}
	return p, nil
}
