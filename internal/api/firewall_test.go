package api_test

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

type firewallView struct {
	inventory.Firewall
	TargetID  int64 `json:"target_id"`
	Writable  bool  `json:"writable"`
	CanCreate bool  `json:"can_create"`
}

type firewallPlan struct {
	Changes []struct {
		Setting, From, To string
	} `json:"changes"`
	Warnings []string `json:"warnings"`
}

func firewallOf(t *testing.T, c *client) firewallView {
	t.Helper()
	var v []firewallView
	if code := c.do("GET", "/api/firewall", nil, &v); code != 200 || len(v) != 1 {
		t.Fatalf("firewall: %d %+v", code, v)
	}
	return v[0]
}

func fwRule(v firewallView, id string) (inventory.FirewallRule, bool) {
	for _, r := range v.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return inventory.FirewallRule{}, false
}

func TestFirewallZonesAndEdit(t *testing.T) {
	c, lab, id, done := vlanSetup(t, "ncc")
	defer done()

	v := firewallOf(t, c)
	if v.Mode != inventory.FirewallZones || !v.Writable || !v.CanCreate || v.TargetID != id || len(v.Zones) != 7 {
		t.Fatalf("view: mode %q writable %v create %v target %d zones %d", v.Mode, v.Writable, v.CanCreate, v.TargetID, len(v.Zones))
	}
	block, _ := fwRule(v, "fp_iot_block")
	if block.Source.ZoneID != "z_iot" || block.Destination.ZoneID != "z_internal" {
		t.Fatalf("zone ids: %+v", block)
	}

	// preview changes nothing
	off := false
	var plan firewallPlan
	if code := c.do("POST", "/api/firewall/plan", map[string]any{"target_id": id, "rule_id": "fp_iot_block", "enabled": off}, &plan); code != 200 {
		t.Fatalf("plan: %d", code)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].To != "off" || len(plan.Warnings) == 0 {
		t.Fatalf("plan: %+v", plan)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("plan wrote: %v", lab.Writes())
	}

	// built-in policies and no-op changes are refused
	if code := c.do("POST", "/api/firewall/plan", map[string]any{"target_id": id, "rule_id": "fp_pre_1", "enabled": false}, nil); code != 400 {
		t.Errorf("built-in: %d", code)
	}
	if code := c.do("POST", "/api/firewall/plan", map[string]any{"target_id": id, "rule_id": "fp_iot_block", "enabled": true}, nil); code != 400 {
		t.Errorf("no-op: %d", code)
	}
	if code := c.do("POST", "/api/firewall/plan", map[string]any{"target_id": id, "rule_id": "fp_iot_block", "action": "maybe"}, nil); code != 400 {
		t.Errorf("bad action: %d", code)
	}

	// apply: the rule is switched off and renamed, the rest of the policy is kept
	if code := c.do("POST", "/api/firewall/apply", map[string]any{"target_id": id, "rule_id": "fp_iot_block", "enabled": off, "name": "Block IoT to LAN", "action": "reject"}, nil); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	pollUntil(c, id)
	got, _ := fwRule(firewallOf(t, c), "fp_iot_block")
	if got.Enabled || got.Name != "Block IoT to LAN" || got.Action != "reject" || !got.Logging || got.Source.Zone != "IoT" {
		t.Fatalf("after edit: %+v", got)
	}

	// create a policy
	body := map[string]any{"target_id": id, "new": map[string]any{"name": "Allow SSH to DMZ", "action": "allow", "source_zone": "z_internal",
		"dest_zone": "z_dmz", "protocol": "tcp", "dest_port": "22", "enabled": true}}
	if code := c.do("POST", "/api/firewall/apply", body, nil); code != 200 {
		t.Fatalf("create: %d", code)
	}
	pollUntil(c, id)
	var created inventory.FirewallRule
	for _, r := range firewallOf(t, c).Rules {
		if r.Name == "Allow SSH to DMZ" {
			created = r
		}
	}
	if created.Destination.Zone != "Dmz" || created.Destination.Port != "22" || created.Protocol != "TCP" || created.Source.Zone != "Internal" {
		t.Fatalf("created: %+v", created)
	}
	for _, bad := range []map[string]any{
		{"name": "", "action": "allow", "source_zone": "z_internal", "dest_zone": "z_dmz"},
		{"name": "x", "action": "allow", "source_zone": "nope", "dest_zone": "z_dmz"},
		{"name": "x", "action": "allow", "source_zone": "z_internal", "dest_zone": "z_dmz", "protocol": "tcp", "dest_port": "22; drop"},
		{"name": "x", "action": "allow", "source_zone": "z_internal", "dest_zone": "z_dmz", "protocol": "all", "dest_port": "22"},
	} {
		if code := c.do("POST", "/api/firewall/plan", map[string]any{"target_id": id, "new": bad}, nil); code != 400 {
			t.Errorf("bad new policy %v: %d", bad, code)
		}
	}

	// delete
	if code := c.do("POST", "/api/firewall/apply", map[string]any{"target_id": id, "rule_id": created.ID, "delete": true}, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	pollUntil(c, id)
	if _, ok := fwRule(firewallOf(t, c), created.ID); ok {
		t.Error("rule still there after delete")
	}
	w := strings.Join(lab.Writes(), "\n")
	for _, want := range []string{"PUT firewall-policies/fp_iot_block", "POST firewall-policies/", "DELETE firewall-policies/" + created.ID} {
		if !strings.Contains(w, want) {
			t.Errorf("writes missing %q:\n%s", want, w)
		}
	}
}

func TestFirewallViewOnlyAccount(t *testing.T) {
	c, _, id, done := vlanSetup(t, "viewer")
	defer done()
	if code := c.do("POST", "/api/firewall/apply", map[string]any{"target_id": id, "rule_id": "fp_iot_block", "enabled": false}, nil); code != 502 {
		t.Fatalf("view-only apply: %d", code)
	}
}
