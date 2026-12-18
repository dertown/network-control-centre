package api_test

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

type firewallView struct {
	inventory.Firewall
	TargetID   int64 `json:"target_id"`
	Writable   bool  `json:"writable"`
	CanCreate  bool  `json:"can_create"`
	CanForward bool  `json:"can_forward"`
	CanObjects bool  `json:"can_objects"`
	CanRoute   bool  `json:"can_route"`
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

func TestPortForwardEdit(t *testing.T) {
	c, lab, id, done := vlanSetup(t, "ncc")
	defer done()

	v := firewallOf(t, c)
	if !v.CanForward || len(v.Forwards) != 4 {
		t.Fatalf("view: can_forward %v, %d forwards", v.CanForward, len(v.Forwards))
	}
	web := func(v firewallView, name string) (inventory.PortForward, bool) {
		for _, f := range v.Forwards {
			if f.Name == name {
				return f, true
			}
		}
		return inventory.PortForward{}, false
	}
	game, _ := web(v, "Game server")

	// preview changes nothing; turning the game server on and limiting who may connect
	req := map[string]any{"target_id": id, "forward_id": game.ID, "forward": map[string]any{"name": "Game server", "enabled": true,
		"interface": game.InterfaceKey, "protocol": "udp", "external_port": "27015-27030", "forward_ip": "192.168.1.80",
		"forward_port": "27015-27030", "source": "203.0.113.0/24"}}
	var plan firewallPlan
	if code := c.do("POST", "/api/firewall/plan", req, &plan); code != 200 || len(plan.Changes) != 2 {
		t.Fatalf("plan: %d %+v", code, plan)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("plan wrote: %v", lab.Writes())
	}

	// bad input
	fwd := func(m map[string]any) map[string]any {
		b := map[string]any{"name": "x", "enabled": true, "protocol": "tcp", "external_port": "8080", "forward_ip": "192.168.1.9", "forward_port": "80"}
		for k, val := range m {
			b[k] = val
		}
		return map[string]any{"target_id": id, "forward": b}
	}
	for _, bad := range []map[string]any{
		{"name": ""}, {"protocol": "icmp"}, {"external_port": "80,443"}, {"external_port": "0"}, {"external_port": "8000-8010"},
		{"forward_ip": "not-an-ip"}, {"forward_ip": "::1"}, {"source": "somebody"},
		{"external_port": "443", "forward_port": "443", "interface": "wan"}, // clashes with Web server
	} {
		if code := c.do("POST", "/api/firewall/plan", fwd(bad), nil); code != 400 {
			t.Errorf("bad forward %v: %d", bad, code)
		}
	}
	// exposing SSH-like risky ports to anyone is warned about
	var rp firewallPlan
	if code := c.do("POST", "/api/firewall/plan", fwd(map[string]any{"external_port": "33890", "forward_port": "3389"}), &rp); code != 200 || len(rp.Warnings) < 2 {
		t.Fatalf("risky plan: %d %+v", code, rp)
	}

	// apply the edit, create one, delete one
	if code := c.do("POST", "/api/firewall/apply", req, nil); code != 200 {
		t.Fatalf("edit: %d", code)
	}
	if code := c.do("POST", "/api/firewall/apply", fwd(map[string]any{"name": "Dev site", "source": "198.51.100.4"}), nil); code != 200 {
		t.Fatalf("create: %d", code)
	}
	plex, _ := web(v, "Plex")
	if code := c.do("POST", "/api/firewall/apply", map[string]any{"target_id": id, "forward_id": plex.ID, "delete": true}, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	pollUntil(c, id)
	v = firewallOf(t, c)
	if g, _ := web(v, "Game server"); !g.Enabled || g.Source != "203.0.113.0/24" {
		t.Errorf("game after edit: %+v", g)
	}
	if d, ok := web(v, "Dev site"); !ok || d.ForwardIP != "192.168.1.9" || d.Source != "198.51.100.4" || d.ExternalPort != "8080" {
		t.Errorf("created: %+v", d)
	}
	if _, ok := web(v, "Plex"); ok {
		t.Error("Plex still there after delete")
	}
	// a forward limited to an address group keeps its limit when the source is not sent
	ssh, _ := web(v, "NAS SSH (office only)")
	nameOnly := map[string]any{"target_id": id, "forward_id": ssh.ID, "forward": map[string]any{"name": "NAS SSH", "enabled": true, "interface": ssh.InterfaceKey,
		"protocol": "tcp", "external_port": "2222", "forward_ip": "192.168.1.50", "forward_port": "22"}}
	if code := c.do("POST", "/api/firewall/apply", nameOnly, nil); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	pollUntil(c, id)
	if s, _ := web(firewallOf(t, c), "NAS SSH"); s.Source != ssh.Source {
		t.Errorf("source limit lost: %q -> %q", ssh.Source, s.Source)
	}
	w := strings.Join(lab.Writes(), "\n")
	for _, want := range []string{"PUT portforward/pf_game", "POST portforward/", "DELETE portforward/pf_plex"} {
		if !strings.Contains(w, want) {
			t.Errorf("writes missing %q:\n%s", want, w)
		}
	}
}

func TestFirewallRuleEndpointsObjectsAndRoutes(t *testing.T) {
	c, lab, id, done := vlanSetup(t, "ncc")
	defer done()
	v := firewallOf(t, c)
	if !v.CanObjects || !v.CanRoute || len(v.Groups) != 3 || len(v.Routes) != 2 {
		t.Fatalf("view: objects %v route %v, %d groups, %d routes", v.CanObjects, v.CanRoute, len(v.Groups), len(v.Routes))
	}
	plan := func(body map[string]any, want int) firewallPlan {
		t.Helper()
		body["target_id"] = id
		var p firewallPlan
		if code := c.do("POST", "/api/firewall/plan", body, &p); code != want {
			t.Fatalf("plan %v: %d (want %d)", body, code, want)
		}
		return p
	}
	apply := func(body map[string]any) {
		t.Helper()
		body["target_id"] = id
		if code := c.do("POST", "/api/firewall/apply", body, nil); code != 200 {
			t.Fatalf("apply %v: %d", body, code)
		}
		pollUntil(c, id)
	}

	// rule: protocol, zones, addresses and ports
	plan(map[string]any{"rule_id": "fp_iot_block", "protocol": "icmpx"}, 400)
	plan(map[string]any{"rule_id": "fp_iot_block", "destination": map[string]any{"port_mode": "ports", "ports": "22"}}, 400) // protocol is all
	plan(map[string]any{"rule_id": "fp_iot_block", "protocol": "tcp", "destination": map[string]any{"zone_id": "nope"}}, 400)
	plan(map[string]any{"rule_id": "fp_iot_block", "protocol": "tcp", "destination": map[string]any{"addr_mode": "ips", "ips": []string{"not-an-ip"}}}, 400)
	plan(map[string]any{"rule_id": "fp_iot_block", "protocol": "tcp", "destination": map[string]any{"port_mode": "group", "port_group_id": "fg_office"}}, 400) // address object
	p := plan(map[string]any{"rule_id": "fp_iot_block", "protocol": "tcp",
		"destination": map[string]any{"zone_id": "z_dmz", "addr_mode": "ips", "ips": []string{"192.168.50.10", "192.168.50.0/28"}, "port_mode": "group", "port_group_id": "fg_web"}}, 200)
	if len(p.Changes) != 4 || len(lab.Writes()) != 0 {
		t.Fatalf("plan: %+v writes %v", p, lab.Writes())
	}
	apply(map[string]any{"rule_id": "fp_iot_block", "protocol": "tcp",
		"destination": map[string]any{"zone_id": "z_dmz", "addr_mode": "ips", "ips": []string{"192.168.50.10"}, "port_mode": "group", "port_group_id": "fg_web"}})
	r, _ := fwRule(firewallOf(t, c), "fp_iot_block")
	if r.Protocol != "TCP" || r.Destination.ZoneID != "z_dmz" || r.Destination.Match != "192.168.50.10" || r.Destination.PortKind != "group" || r.Destination.PortGroup != "fg_web" || r.Source.ZoneID != "z_iot" || !r.Logging {
		t.Fatalf("rule after edit: %+v", r)
	}
	// back to any address and port, keeping the rest of the policy
	apply(map[string]any{"rule_id": "fp_iot_block", "destination": map[string]any{"addr_mode": "any", "port_mode": "any"}})
	if r, _ = fwRule(firewallOf(t, c), "fp_iot_block"); r.Destination.AddrKind != "any" || r.Destination.PortKind != "any" || r.Protocol != "TCP" {
		t.Fatalf("rule after reset: %+v", r)
	}

	// objects
	plan(map[string]any{"group_id": "fg_dns", "delete": true}, 400)                                                // used by Allow IoT DNS
	plan(map[string]any{"group": map[string]any{"name": "Web", "type": "port", "members": []string{"8080"}}}, 400) // duplicate name
	plan(map[string]any{"group": map[string]any{"name": "Bad", "type": "port", "members": []string{"99999"}}}, 400)
	plan(map[string]any{"group": map[string]any{"name": "Bad", "type": "address", "members": []string{"nope"}}}, 400)
	plan(map[string]any{"group_id": "fg_web", "group": map[string]any{"name": "Web", "type": "address", "members": []string{"10.0.0.1"}}}, 400) // type change
	if p = plan(map[string]any{"group_id": "fg_web", "group": map[string]any{"name": "Web", "type": "port", "members": []string{"80", "443", "8443"}}}, 200); len(p.Warnings) == 0 {
		t.Errorf("editing a used object should warn: %+v", p)
	}
	apply(map[string]any{"group": map[string]any{"name": "Admin ports", "type": "port", "members": []string{"22", "8000-8100"}}})
	apply(map[string]any{"group_id": "fg_web", "group": map[string]any{"name": "Web", "type": "port", "members": []string{"80", "443", "8443"}}})
	v = firewallOf(t, c)
	var admin string
	for _, g := range v.Groups {
		if g.Name == "Admin ports" {
			admin = g.ID
		}
		if g.ID == "fg_web" && len(g.Members) != 3 {
			t.Errorf("web object: %+v", g)
		}
	}
	if admin == "" {
		t.Fatal("new object missing")
	}
	apply(map[string]any{"group_id": admin, "delete": true})

	// static routes
	plan(map[string]any{"route": map[string]any{"name": "x", "network": "10.0.0.1/24", "type": "nexthop", "next_hop": "192.168.1.2", "enabled": true}}, 400) // host bits
	plan(map[string]any{"route": map[string]any{"name": "x", "network": "10.0.0.0/24", "type": "nexthop", "next_hop": "10.0.0.2", "enabled": true}}, 400)    // hop inside
	plan(map[string]any{"route": map[string]any{"name": "x", "network": "10.0.0.0/24", "type": "nexthop", "next_hop": "nope", "enabled": true}}, 400)
	plan(map[string]any{"route": map[string]any{"name": "x", "network": "10.0.0.0/24", "type": "nexthop", "next_hop": "192.168.1.2", "distance": 300, "enabled": true}}, 400)
	if p = plan(map[string]any{"route": map[string]any{"name": "Drop", "network": "172.16.0.0/12", "type": "blackhole", "enabled": true}}, 200); len(p.Warnings) == 0 {
		t.Errorf("blackhole should warn: %+v", p)
	}
	apply(map[string]any{"route": map[string]any{"name": "Office", "network": "10.50.0.0/16", "type": "nexthop", "next_hop": "192.168.1.2", "distance": 5, "enabled": true}})
	apply(map[string]any{"route_id": "rt_block", "route": map[string]any{"name": "Block test range", "network": "198.18.0.0/15", "type": "blackhole", "distance": 1, "enabled": true}})
	apply(map[string]any{"route_id": "rt_lab", "delete": true})
	v = firewallOf(t, c)
	byName := map[string]inventory.StaticRoute{}
	for _, r := range v.Routes {
		byName[r.Name] = r
	}
	if o := byName["Office"]; o.NextHop != "192.168.1.2" || o.Distance != 5 || o.Type != "nexthop" || !o.Enabled {
		t.Errorf("office: %+v", o)
	}
	if b := byName["Block test range"]; !b.Enabled || b.Type != "blackhole" {
		t.Errorf("block: %+v", b)
	}
	if _, ok := byName["Lab network via NAS"]; ok || len(v.Routes) != 2 {
		t.Errorf("routes: %+v", v.Routes)
	}
	w := strings.Join(lab.Writes(), "\n")
	for _, want := range []string{"POST firewallgroup/", "PUT firewallgroup/fg_web", "DELETE firewallgroup/fg_new_", "POST routing/", "PUT routing/rt_block", "DELETE routing/rt_lab"} {
		if !strings.Contains(w, want) {
			t.Errorf("writes missing %q:\n%s", want, w)
		}
	}
}
