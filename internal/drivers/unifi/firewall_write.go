package unifi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/dertown/network-control-centre/internal/drivers"
	inv "github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/vault"
)

// Changing firewall rules.
//
// Zone policies live in v2/api/site/<site>/firewall-policies; like Wi-Fi, UniFi wants the whole
// object back on a PUT, so the current one is read, changed and sent back, which keeps the
// settings NCC does not know about. The older rule sets are rest/firewallrule/<id>.
// The console's predefined policies are never changed from here.

var _ drivers.FirewallWriter = Driver{}

// UpdateFirewallRule implements drivers.FirewallWriter.
func (d Driver) UpdateFirewallRule(ctx context.Context, t drivers.Target, creds vault.Secret, mode, id string, ch drivers.FirewallRuleChange) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		if mode == inv.FirewallZones {
			p, err := findPolicy(ctx, c, id)
			if err != nil {
				return err
			}
			applyPolicyChange(p, ch)
			return c.req(ctx, http.MethodPut, c.v2Path("firewall-policies/"+url.PathEscape(id)), stripReadOnly(p), nil)
		}
		rules, err := getList[map[string]any](ctx, c, "rest/firewallrule")
		if err != nil {
			return err
		}
		for _, r := range rules {
			if rid, _ := r["_id"].(string); rid == id {
				applyRuleChange(r, ch)
				_, err = write[map[string]any](ctx, c, http.MethodPut, "rest/firewallrule/"+url.PathEscape(id), r)
				return err
			}
		}
		return fmt.Errorf("unifi: the firewall rule %s no longer exists", id)
	})
}

// DeleteFirewallRule implements drivers.FirewallWriter.
func (d Driver) DeleteFirewallRule(ctx context.Context, t drivers.Target, creds vault.Secret, mode, id string) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		if mode == inv.FirewallZones {
			p, err := findPolicy(ctx, c, id)
			if err != nil {
				return err
			}
			if predefined, _ := p["predefined"].(bool); predefined {
				return fmt.Errorf("unifi: %v is one of the console's own policies and cannot be deleted", p["name"])
			}
			return c.req(ctx, http.MethodDelete, c.v2Path("firewall-policies/"+url.PathEscape(id)), nil, nil)
		}
		_, err := write[map[string]any](ctx, c, http.MethodDelete, "rest/firewallrule/"+url.PathEscape(id), nil)
		return err
	})
}

// CreateFirewallPolicy implements drivers.FirewallWriter.
func (d Driver) CreateFirewallPolicy(ctx context.Context, t drivers.Target, creds vault.Secret, p drivers.NewFirewallPolicy) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		return c.req(ctx, http.MethodPost, c.v2Path("firewall-policies"), newPolicyBody(p), nil)
	})
}

// findPolicy returns the raw zone-based firewall policy with this id. The console's own predefined policies are refused.
func findPolicy(ctx context.Context, c *client, id string) (map[string]any, error) {
	var pols []map[string]any
	if err := c.req(ctx, http.MethodGet, c.v2Path("firewall-policies"), nil, &pols); err != nil {
		return nil, err
	}
	for _, p := range pols {
		if pid, _ := p["_id"].(string); pid == id {
			if predefined, _ := p["predefined"].(bool); predefined {
				return nil, fmt.Errorf("unifi: %v is one of the console's own policies; change it in UniFi Network", p["name"])
			}
			return p, nil
		}
	}
	return nil, fmt.Errorf("unifi: the firewall policy %s no longer exists", id)
}

// applyPolicyChange edits a raw zone-based policy in place with only the fields the change sets.
func applyPolicyChange(p map[string]any, ch drivers.FirewallRuleChange) {
	if ch.Name != nil {
		p["name"] = *ch.Name
	}
	if ch.Description != nil {
		p["description"] = *ch.Description
	}
	if ch.Enabled != nil {
		p["enabled"] = *ch.Enabled
	}
	if ch.Action != nil {
		p["action"] = strings.ToUpper(*ch.Action)
	}
	if ch.Logging != nil {
		p["logging"] = *ch.Logging
	}
	if ch.Protocol != nil {
		proto := strings.ToLower(*ch.Protocol)
		if proto == "" {
			proto = "all"
		}
		p["protocol"] = proto
	}
	applyEndpointChange(p, "source", ch.Source)
	applyEndpointChange(p, "destination", ch.Destination)
}

// applyEndpointChange sets the zone, address match and ports of one end of a zone policy,
// leaving everything else on that end (and any match NCC does not edit) as it is.
func applyEndpointChange(p map[string]any, key string, ch *drivers.EndpointChange) {
	if ch == nil {
		return
	}
	e, _ := p[key].(map[string]any)
	if e == nil {
		e = map[string]any{}
	}
	if ch.ZoneID != "" {
		e["zone_id"] = ch.ZoneID
	}
	clear := func(keys ...string) {
		for _, k := range keys {
			delete(e, k)
		}
	}
	switch ch.AddrMode {
	case "any":
		clear("ips", "ip_group_id", "network_ids", "client_macs", "regions", "web_domains", "app_ids", "app_category_ids")
		e["matching_target"] = "ANY"
		delete(e, "matching_target_type")
		e["match_opposite_ips"] = false
	case "ips":
		clear("ip_group_id", "network_ids", "client_macs", "regions", "web_domains", "app_ids", "app_category_ids")
		e["matching_target"], e["matching_target_type"], e["ips"] = "IP", "SPECIFIC", ch.IPs
	case "group":
		clear("ips", "network_ids", "client_macs", "regions", "web_domains", "app_ids", "app_category_ids")
		e["matching_target"], e["matching_target_type"], e["ip_group_id"] = "IP", "OBJECT", ch.IPGroupID
	}
	switch ch.PortMode {
	case "any":
		clear("port", "port_group_id")
		e["port_matching_type"] = "ANY"
	case "ports":
		clear("port_group_id")
		e["port_matching_type"], e["port"] = "SPECIFIC", ch.Ports
	case "group":
		clear("port")
		e["port_matching_type"], e["port_group_id"] = "OBJECT", ch.PortGroupID
	}
	p[key] = e
}

// applyRuleChange edits a raw legacy firewall rule in place with only the fields the change sets.
func applyRuleChange(r map[string]any, ch drivers.FirewallRuleChange) {
	if ch.Protocol != nil {
		r["protocol"] = strings.ToLower(*ch.Protocol)
	}
	if ch.Name != nil {
		r["name"] = *ch.Name
	}
	if ch.Enabled != nil {
		r["enabled"] = *ch.Enabled
	}
	if ch.Action != nil {
		r["action"] = map[string]string{"allow": "accept", "block": "drop", "reject": "reject"}[strings.ToLower(*ch.Action)]
	}
	if ch.Logging != nil {
		r["logging"] = *ch.Logging
	}
}

// newPolicyBody is the POST body for a new zone policy, as the console's own form sends it.
func newPolicyBody(p drivers.NewFirewallPolicy) map[string]any {
	end := func(zone, port string) map[string]any {
		e := map[string]any{"zone_id": zone, "matching_target": "ANY", "port_matching_type": "ANY"}
		if port != "" {
			e["port_matching_type"] = "SPECIFIC"
			e["port"] = port
		}
		return e
	}
	proto := strings.ToLower(p.Protocol)
	if proto == "" {
		proto = "all"
	}
	return map[string]any{
		"name": p.Name, "description": p.Description, "enabled": p.Enabled, "action": strings.ToUpper(p.Action),
		"protocol": proto, "ip_version": "BOTH", "logging": p.Logging,
		"connection_state_type": "ALL", "connection_states": []string{},
		"create_allow_respond": false, "match_ip_sec": false, "match_opposite_protocol": false,
		"icmp_typename": "ANY", "icmp_v6_typename": "ANY",
		"schedule": map[string]any{"mode": "ALWAYS"},
		"source":   end(p.SourceZone, ""), "destination": end(p.DestZone, p.DestPort),
	}
}

// SetNetworkZone implements drivers.NetworkZoneSetter: the console keeps a zone's networks on
// the zone (v2 firewall/zone, network_ids), so the network is added to the new zone and taken
// out of any other zone that still lists it.
func (d Driver) SetNetworkZone(ctx context.Context, t drivers.Target, creds vault.Secret, networkID, zoneID string) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		var zones []map[string]any
		if err := c.req(ctx, http.MethodGet, c.v2Path("firewall/zone"), nil, &zones); err != nil {
			return err
		}
		ids := func(z map[string]any) []string {
			var out []string
			list, _ := z["network_ids"].([]any)
			for _, v := range list {
				if s, ok := v.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
		var dest map[string]any
		for _, z := range zones {
			if id, _ := z["_id"].(string); id == zoneID {
				dest = z
			}
		}
		if dest == nil {
			return fmt.Errorf("unifi: the firewall zone %s no longer exists", zoneID)
		}
		switch key, _ := dest["zone_key"].(string); key {
		case "external", "gateway":
			return fmt.Errorf("unifi: the %v zone is for the router itself and the internet; a network can't be put in it", dest["name"])
		}
		nets, err := getList[map[string]any](ctx, c, "rest/networkconf")
		if err != nil {
			return err
		}
		found := false
		for _, n := range nets {
			if id, _ := n["_id"].(string); id == networkID {
				found = true
				if p, _ := n["purpose"].(string); p == "wan" || strings.Contains(p, "vpn") {
					return fmt.Errorf("unifi: %v is a %s network; its zone is set by the console", n["name"], p)
				}
			}
		}
		if !found {
			return fmt.Errorf("unifi: %s", friendlyMsg("api.err.NetworkNotFound"))
		}
		// leave the old zones first, so the network is never in two zones at once
		for _, z := range zones {
			zid, _ := z["_id"].(string)
			if zid == zoneID {
				continue
			}
			cur := ids(z)
			keep := make([]string, 0, len(cur))
			for _, id := range cur {
				if id != networkID {
					keep = append(keep, id)
				}
			}
			if len(keep) == len(cur) {
				continue
			}
			z["network_ids"] = keep
			if err := c.req(ctx, http.MethodPut, c.v2Path("firewall/zone/"+url.PathEscape(zid)), zoneBody(z), nil); err != nil {
				return err
			}
		}
		cur := ids(dest)
		for _, id := range cur {
			if id == networkID {
				return nil
			}
		}
		dest["network_ids"] = append(cur, networkID)
		return c.req(ctx, http.MethodPut, c.v2Path("firewall/zone/"+url.PathEscape(zoneID)), zoneBody(dest), nil)
	})
}

// stripReadOnly drops the read-only bookkeeping fields (attr_no_edit, attr_hidden_id...) that
// the v2 API sends with an object but rejects when the object is sent back.
func stripReadOnly(o map[string]any) map[string]any {
	for k := range o {
		if strings.HasPrefix(k, "attr_") {
			delete(o, k)
		}
	}
	return o
}

// zoneBody is what a zone update sends: only the fields the console's zone API is known to
// take (the same ones the official Integration API documents), because the v2 endpoint
// rejects any field it does not know, and echoing back everything it sent fails on
// bookkeeping such as attr_no_edit and cloud_template.
func zoneBody(z map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"_id", "name", "network_ids"} {
		if v, ok := z[k]; ok {
			out[k] = v
		}
	}
	return out
}
