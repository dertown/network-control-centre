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
			return c.req(ctx, http.MethodPut, c.v2Path("firewall-policies/"+url.PathEscape(id)), p, nil)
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
}

func applyRuleChange(r map[string]any, ch drivers.FirewallRuleChange) {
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
		"source": end(p.SourceZone, ""), "destination": end(p.DestZone, p.DestPort),
	}
}
