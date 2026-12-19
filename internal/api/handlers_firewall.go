package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/fwplan"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Firewall page: the rules and zone policies each router has, and changes to them (preview
// first, then apply). NCC changes only the admin's own rules; the console's built-in
// policies are shown but never edited.

// firewallView is a router's firewall as the page shows it.
type firewallIn = fwplan.Request

type firewallPlan = fwplan.Plan

// planFirewall builds the plan for a firewall change request against the router's current rules.
func planFirewall(fw *inventory.Firewall, in firewallIn) (*firewallPlan, error) {
	return fwplan.Make(fw, in)
}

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

// firewall returns each router's firewall (zones, rules, groups) from its latest snapshot and what changes its driver supports.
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

// firewallPlanFor loads the target and its snapshot and plans the requested change. On failure it has already
// written the error response and returns false.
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

// planFirewall previews a firewall change without applying it.
func (s *Server) planFirewall(w http.ResponseWriter, r *http.Request) {
	var in firewallIn
	if !readJSON(w, r, &in) {
		return
	}
	if _, _, plan, ok := s.firewallPlanFor(w, r, in); ok {
		writeJSON(w, 200, plan)
	}
}

// applyFirewall plans and then sends a firewall change to the router, audited.
func (s *Server) applyFirewall(w http.ResponseWriter, r *http.Request) {
	var in firewallIn
	if !readJSON(w, r, &in) {
		return
	}
	t, fw, plan, ok := s.firewallPlanFor(w, r, in)
	if !ok {
		return
	}
	if code, err := s.sendFirewall(r.Context(), t, fw, plan, in, actor(r), ""); err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "summary": plan.Summary})
}

// sendFirewall sends a checked firewall change to the router and records it. via names who
// asked, when it was not the Firewall page ("assistant"). On failure it returns the HTTP status
// the page answers with.
func (s *Server) sendFirewall(parent context.Context, t *core.Target, fw *inventory.Firewall, plan *firewallPlan, in firewallIn, who, via string) (int, error) {
	if t.Category != core.CategoryDevice || !t.Enabled {
		return 409, errors.New(t.Name + " is not an enabled router connection")
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return 500, err
	}
	isFwd := in.Forward != nil || in.ForwardID != ""
	isGrp := in.Group != nil || in.GroupID != ""
	isRoute := in.Route != nil || in.RouteID != ""
	fwr, ok := d.(drivers.FirewallWriter)
	pfw, okPF := d.(drivers.PortForwardWriter)
	gw, okG := d.(drivers.FirewallGroupWriter)
	rw, okR := d.(drivers.RouteWriter)
	if (isFwd && !okPF) || (isGrp && !okG) || (isRoute && !okR) || (!isFwd && !isGrp && !isRoute && !ok) {
		return 501, errors.New(t.Kind + " connections cannot change firewall rules or port forwards yet")
	}
	creds, err := s.Vault.Get(parent, t.SecretPath)
	if err != nil {
		return 500, err
	}
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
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
	detail := map[string]any{"rule_id": in.RuleID, "forward_id": in.ForwardID, "group_id": in.GroupID, "route_id": in.RouteID, "changes": plan.Changes, "result": errText(err)}
	if via != "" {
		detail["via"] = via
	}
	_ = s.Audit.Record(parent, who, "firewall."+plan.Kind, "firewall/"+t.Name+"/"+plan.Summary, detail)
	if err != nil {
		return 502, err
	}
	s.refreshTarget(t.ID, 0, 10*time.Second)
	return 200, nil
}
