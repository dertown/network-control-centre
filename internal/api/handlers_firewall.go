package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Firewall page: the rules and zone policies each router has, and changes to them (preview
// first, then apply). NCC changes only the admin's own rules; the console's built-in
// policies are shown but never edited.

// firewallView is a router's firewall as the page shows it.
type firewallView struct {
	inventory.Firewall
	TargetID int64 `json:"target_id"`
	// Writable is set when NCC can change this router's firewall rules.
	Writable bool `json:"writable"`
	// CanCreate is set when NCC can add rules (zone policies only).
	CanCreate bool `json:"can_create"`
	// CanForward is set when NCC can add, change and delete port forwards.
	CanForward bool `json:"can_forward"`
	// CanObjects and CanRoute are set when NCC can change address and port objects and static routes.
	CanObjects bool `json:"can_objects"`
	CanRoute   bool `json:"can_route"`
}

func (s *Server) firewall(w http.ResponseWriter, r *http.Request) {
	snaps, err := core.LatestSnapshots(r.Context(), s.Store.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	ts, err := s.Targets.List(r.Context(), core.CategoryDevice)
	if err != nil {
		s.fail(w, err)
		return
	}
	byName := map[string]*core.Target{}
	for i := range ts {
		byName[ts[i].Name] = &ts[i]
	}
	out := []firewallView{}
	for _, sn := range snaps {
		if sn.Firewall == nil {
			continue
		}
		v := firewallView{Firewall: *sn.Firewall}
		if t := byName[sn.Target]; t != nil {
			v.TargetID = t.ID
			if d, err := drivers.Get(t.Kind); err == nil {
				_, v.Writable = d.(drivers.FirewallWriter)
				_, v.CanForward = d.(drivers.PortForwardWriter)
				_, v.CanObjects = d.(drivers.FirewallGroupWriter)
				_, v.CanRoute = d.(drivers.RouteWriter)
				v.CanCreate = v.Writable && v.Mode == inventory.FirewallZones
			}
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	writeJSON(w, 200, out)
}

// firewallIn is a requested firewall change: edit or delete the rule RuleID, or create New.
type firewallIn struct {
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

type firewallChange struct {
	Setting string `json:"setting"`
	From    string `json:"from"`
	To      string `json:"to"`
}

type firewallPlan struct {
	Summary  string           `json:"summary"`
	Kind     string           `json:"kind"` // edit | delete | create
	Changes  []firewallChange `json:"changes"`
	Warnings []string         `json:"warnings"`
}

var portList = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$`)

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func validAction(a string) bool { return a == "allow" || a == "block" || a == "reject" }

// planFirewall checks a requested change against the router's firewall and says what it will do.
func planFirewall(fw *inventory.Firewall, in firewallIn) (*firewallPlan, error) {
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
		return planNewPolicy(fw, *in.New)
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
	p := &firewallPlan{Changes: []firewallChange{}, Warnings: []string{}}
	if in.Delete {
		p.Kind, p.Summary = "delete", "Delete “"+rule.Name+"”"
		p.Changes = append(p.Changes, firewallChange{"Rule", rule.Name + " (" + rule.Action + ")", "deleted"})
		p.Warnings = append(p.Warnings, "Deleting cannot be undone from NCC. Traffic the rule matched is handled by the next rule or the zone's default.")
		if rule.Action == "block" || rule.Action == "reject" {
			p.Warnings = append(p.Warnings, "This rule blocks traffic; once it is gone that traffic may be allowed.")
		}
		return p, nil
	}
	p.Kind, p.Summary = "edit", "Change “"+rule.Name+"”"
	add := func(setting, from, to string) {
		if from != to {
			p.Changes = append(p.Changes, firewallChange{setting, from, to})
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

func planNewPolicy(fw *inventory.Firewall, n drivers.NewFirewallPolicy) (*firewallPlan, error) {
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
	p := &firewallPlan{Kind: "create", Summary: "Add policy “" + n.Name + "”", Warnings: []string{}, Changes: []firewallChange{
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

func (s *Server) firewallPlanFor(w http.ResponseWriter, r *http.Request, in firewallIn) (*core.Target, *inventory.Firewall, *firewallPlan, bool) {
	t, err := s.Targets.Get(r.Context(), in.TargetID)
	if err != nil {
		s.fail(w, err)
		return nil, nil, nil, false
	}
	snap, err := s.snapshotFor(r.Context(), t)
	if err != nil {
		s.fail(w, err)
		return nil, nil, nil, false
	}
	if snap == nil || snap.Firewall == nil {
		writeErr(w, 409, "NCC has not read the firewall of "+t.Name+" yet; wait for the next refresh")
		return nil, nil, nil, false
	}
	plan, err := planFirewall(snap.Firewall, in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, nil, nil, false
	}
	return t, snap.Firewall, plan, true
}

func (s *Server) planFirewall(w http.ResponseWriter, r *http.Request) {
	var in firewallIn
	if !readJSON(w, r, &in) {
		return
	}
	if _, _, plan, ok := s.firewallPlanFor(w, r, in); ok {
		writeJSON(w, 200, plan)
	}
}

func (s *Server) applyFirewall(w http.ResponseWriter, r *http.Request) {
	var in firewallIn
	if !readJSON(w, r, &in) {
		return
	}
	t, fw, plan, ok := s.firewallPlanFor(w, r, in)
	if !ok {
		return
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		writeErr(w, 409, t.Name+" is not an enabled router connection")
		return
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		s.fail(w, err)
		return
	}
	isFwd := in.Forward != nil || in.ForwardID != ""
	isGrp := in.Group != nil || in.GroupID != ""
	isRoute := in.Route != nil || in.RouteID != ""
	fwr, ok := d.(drivers.FirewallWriter)
	pfw, okPF := d.(drivers.PortForwardWriter)
	gw, okG := d.(drivers.FirewallGroupWriter)
	rw, okR := d.(drivers.RouteWriter)
	if (isFwd && !okPF) || (isGrp && !okG) || (isRoute && !okR) || (!isFwd && !isGrp && !isRoute && !ok) {
		writeErr(w, 501, t.Kind+" connections cannot change firewall rules or port forwards yet")
		return
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	switch {
	case isGrp && in.Delete:
		err = gw.DeleteFirewallGroup(ctx, devTarget(t), creds, in.GroupID)
	case isGrp && in.GroupID != "":
		err = gw.UpdateFirewallGroup(ctx, devTarget(t), creds, in.GroupID, *in.Group)
	case isGrp:
		err = gw.CreateFirewallGroup(ctx, devTarget(t), creds, *in.Group)
	case isRoute && in.Delete:
		err = rw.DeleteRoute(ctx, devTarget(t), creds, in.RouteID)
	case isRoute && in.RouteID != "":
		err = rw.UpdateRoute(ctx, devTarget(t), creds, in.RouteID, *in.Route)
	case isRoute:
		err = rw.CreateRoute(ctx, devTarget(t), creds, *in.Route)
	case isFwd && in.Delete:
		err = pfw.DeletePortForward(ctx, devTarget(t), creds, in.ForwardID)
	case isFwd && in.ForwardID != "":
		err = pfw.UpdatePortForward(ctx, devTarget(t), creds, in.ForwardID, *in.Forward)
	case isFwd:
		err = pfw.CreatePortForward(ctx, devTarget(t), creds, *in.Forward)
	case in.New != nil:
		err = fwr.CreateFirewallPolicy(ctx, devTarget(t), creds, *in.New)
	case in.Delete:
		err = fwr.DeleteFirewallRule(ctx, devTarget(t), creds, fw.Mode, in.RuleID)
	default:
		err = fwr.UpdateFirewallRule(ctx, devTarget(t), creds, fw.Mode, in.RuleID,
			drivers.FirewallRuleChange{Name: in.Name, Description: in.Description, Enabled: in.Enabled, Action: in.Action, Logging: in.Logging,
				Protocol: in.Protocol, Source: in.Source, Destination: in.Destination})
	}
	_ = s.Audit.Record(r.Context(), actor(r), "firewall."+plan.Kind, "firewall/"+t.Name+"/"+plan.Summary,
		map[string]any{"rule_id": in.RuleID, "forward_id": in.ForwardID, "group_id": in.GroupID, "route_id": in.RouteID, "changes": plan.Changes, "result": errText(err)})
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	s.refreshTarget(t.ID, 0, 10*time.Second)
	writeJSON(w, 200, map[string]any{"ok": true, "summary": plan.Summary})
}
