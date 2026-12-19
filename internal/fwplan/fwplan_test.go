package fwplan_test

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/fwplan"
	"github.com/dertown/network-control-centre/internal/inventory"
)

func ptr[T any](v T) *T { return &v }

// zoneFW is a small zone-based firewall: two zones, an editable allow rule, a block rule,
// a built-in rule, one port forward, one object and one route.
func zoneFW() *inventory.Firewall {
	return &inventory.Firewall{
		Mode:  inventory.FirewallZones,
		Zones: []inventory.FirewallZone{{ID: "z1", Name: "Internal"}, {ID: "z2", Name: "IoT"}},
		Rules: []inventory.FirewallRule{
			{ID: "r1", Name: "Allow web", Enabled: true, Action: "allow", Protocol: "TCP"},
			{ID: "r2", Name: "Block telnet", Enabled: true, Action: "block", Protocol: "TCP"},
			{ID: "rb", Name: "Default", Builtin: true, Enabled: true, Action: "allow"},
		},
		Forwards: []inventory.PortForward{{ID: "f1", Name: "Web", Enabled: true, Interface: "WAN", InterfaceKey: "wan",
			Protocol: "TCP", ExternalPort: "443", ForwardIP: "192.168.1.5", ForwardPort: "443", Source: "Any"}},
		Groups: []inventory.FirewallGroup{
			{ID: "g1", Name: "Servers", Type: "address", Members: []string{"10.0.0.1"}},
			{ID: "g2", Name: "Used", Type: "port", Members: []string{"80"}, UsedBy: []string{"Allow web"}},
		},
		Routes: []inventory.StaticRoute{{ID: "rt1", Name: "Lab", Enabled: true, Network: "10.9.0.0/16", Type: "nexthop", NextHop: "192.168.1.2", Distance: 1}},
	}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("error = %v, want containing %q", err, sub)
	}
}

func TestMakeRuleEdits(t *testing.T) {
	fw := zoneFW()
	p, err := fwplan.Make(fw, fwplan.Request{RuleID: "r1", Enabled: ptr(false), Action: ptr("BLOCK"), Name: ptr(" Renamed ")})
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != "edit" || len(p.Changes) != 3 || len(p.Warnings) != 2 {
		t.Errorf("plan = %+v", p)
	}
	// nothing differs from the current rule
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "r1", Enabled: ptr(true)})
	wantErr(t, err, "nothing to change")
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "nope"})
	wantErr(t, err, "not in the last poll")
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "rb", Enabled: ptr(false)})
	wantErr(t, err, "router's own")
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "r1", Action: ptr("maybe")})
	wantErr(t, err, "action must be")
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "r1", Name: ptr("  ")})
	wantErr(t, err, "1 to 128")
	// disabling a blocking rule warns that traffic gets through
	p, _ = fwplan.Make(fw, fwplan.Request{RuleID: "r2", Enabled: ptr(false)})
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "lets the traffic") {
		t.Errorf("warnings = %v", p.Warnings)
	}
}

func TestMakeDeleteRule(t *testing.T) {
	p, err := fwplan.Make(zoneFW(), fwplan.Request{RuleID: "r2", Delete: true})
	if err != nil || p.Kind != "delete" || len(p.Warnings) != 2 {
		t.Fatalf("plan %+v err %v", p, err)
	}
}

func TestMakeProtocolAndEndpoints(t *testing.T) {
	fw := zoneFW()
	p, err := fwplan.Make(fw, fwplan.Request{RuleID: "r1", Protocol: ptr("udp"),
		Destination: &drivers.EndpointChange{ZoneID: "z2", PortMode: "ports", Ports: "53"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) < 2 {
		t.Errorf("changes = %+v", p.Changes)
	}
	_, err = fwplan.Make(fw, fwplan.Request{RuleID: "r1", Protocol: ptr("gre")})
	wantErr(t, err, "protocol must be")
	legacy := zoneFW()
	legacy.Mode = inventory.FirewallLegacy
	_, err = fwplan.Make(legacy, fwplan.Request{RuleID: "r1", Protocol: ptr("tcp")})
	wantErr(t, err, "zone-based")
}

func TestNewPolicy(t *testing.T) {
	fw := zoneFW()
	ok := drivers.NewFirewallPolicy{Name: "Block IoT", Action: "block", SourceZone: "z2", DestZone: "z1", Protocol: "tcp", DestPort: "80, 443", Enabled: true}
	p, err := fwplan.NewPolicy(fw, ok)
	if err != nil || p.Kind != "create" || len(p.Warnings) != 1 {
		t.Fatalf("plan %+v err %v", p, err)
	}
	// via Make
	if _, err := fwplan.Make(fw, fwplan.Request{New: &ok}); err != nil {
		t.Error(err)
	}
	allowAll := drivers.NewFirewallPolicy{Name: "x", Action: "allow", SourceZone: "z1", DestZone: "z2", Enabled: true}
	if p, _ := fwplan.NewPolicy(fw, allowAll); len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "all traffic") {
		t.Errorf("allow-all warning missing: %+v", p)
	}
	for name, tc := range map[string]struct {
		mut  func(*drivers.NewFirewallPolicy)
		want string
	}{
		"name":        {func(n *drivers.NewFirewallPolicy) { n.Name = "" }, "1 to 128"},
		"action":      {func(n *drivers.NewFirewallPolicy) { n.Action = "x" }, "action must"},
		"zone":        {func(n *drivers.NewFirewallPolicy) { n.SourceZone = "zz" }, "zones"},
		"protocol":    {func(n *drivers.NewFirewallPolicy) { n.Protocol = "gre" }, "protocol must"},
		"ports":       {func(n *drivers.NewFirewallPolicy) { n.DestPort = "abc" }, "ports look like"},
		"portnoproto": {func(n *drivers.NewFirewallPolicy) { n.Protocol = "all" }, "needs the protocol"},
	} {
		n := ok
		tc.mut(&n)
		if _, err := fwplan.NewPolicy(fw, n); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	legacy := zoneFW()
	legacy.Mode = inventory.FirewallLegacy
	_, err = fwplan.NewPolicy(legacy, ok)
	wantErr(t, err, "zone-based")
}

func TestPortForward(t *testing.T) {
	fw := zoneFW()
	spec := drivers.PortForwardSpec{Name: "RDP", Enabled: true, Protocol: "tcp", ExternalPort: "3390", ForwardIP: "192.168.1.9", ForwardPort: "3389"}
	p, err := fwplan.Make(fw, fwplan.Request{Forward: &spec})
	if err != nil || p.Kind != "create" {
		t.Fatalf("%+v %v", p, err)
	}
	if len(p.Warnings) != 2 || !strings.Contains(p.Warnings[1], "Remote Desktop") {
		t.Errorf("warnings = %v", p.Warnings)
	}
	// limiting the source drops the warnings
	spec2 := spec
	spec2.Source = ptr("203.0.113.0/24")
	if p, _ := fwplan.Make(fw, fwplan.Request{Forward: &spec2}); len(p.Warnings) != 0 {
		t.Errorf("warnings = %v", p.Warnings)
	}
	bad := func(mut func(*drivers.PortForwardSpec), want string) {
		t.Helper()
		s := spec
		mut(&s)
		_, err := fwplan.Make(fw, fwplan.Request{Forward: &s})
		wantErr(t, err, want)
	}
	bad(func(s *drivers.PortForwardSpec) { s.Name = "" }, "1 to 128")
	bad(func(s *drivers.PortForwardSpec) { s.Protocol = "icmp" }, "protocol must")
	bad(func(s *drivers.PortForwardSpec) { s.Interface = "wan9" }, "WAN must")
	bad(func(s *drivers.PortForwardSpec) { s.ExternalPort = "80,81" }, "one port")
	bad(func(s *drivers.PortForwardSpec) { s.ExternalPort = "70000" }, "1 to 65535")
	bad(func(s *drivers.PortForwardSpec) { s.ExternalPort = "100-110" }, "same number")
	bad(func(s *drivers.PortForwardSpec) { s.ForwardIP = "example.com" }, "LAN address")
	bad(func(s *drivers.PortForwardSpec) { s.Source = ptr("bogus") }, "allowed-from")
	bad(func(s *drivers.PortForwardSpec) { s.ExternalPort = "443"; s.ForwardPort = "" }, "already forwards")

	// edit and delete an existing forward
	edit := drivers.PortForwardSpec{Name: "Web", Enabled: false, Protocol: "tcp", ExternalPort: "443", ForwardIP: "192.168.1.5", ForwardPort: "443"}
	p, err = fwplan.Make(fw, fwplan.Request{ForwardID: "f1", Forward: &edit})
	if err != nil || p.Kind != "edit" || len(p.Changes) == 0 {
		t.Errorf("edit: %+v %v", p, err)
	}
	same := drivers.PortForwardSpec{Name: "Web", Enabled: true, Protocol: "tcp", ExternalPort: "443", ForwardIP: "192.168.1.5", ForwardPort: "443"}
	_, err = fwplan.Make(fw, fwplan.Request{ForwardID: "f1", Forward: &same})
	wantErr(t, err, "nothing to change")
	if p, err := fwplan.Make(fw, fwplan.Request{ForwardID: "f1", Delete: true}); err != nil || p.Kind != "delete" {
		t.Errorf("delete: %+v %v", p, err)
	}
	_, err = fwplan.Make(fw, fwplan.Request{ForwardID: "zz", Delete: true})
	wantErr(t, err, "not in the last poll")
	_, err = fwplan.Make(fw, fwplan.Request{Forward: nil, ForwardID: "f1"})
	wantErr(t, err, "nothing to change")
}

func TestGroups(t *testing.T) {
	fw := zoneFW()
	p, err := fwplan.Make(fw, fwplan.Request{Group: &drivers.FirewallGroupSpec{Name: "Hosts", Type: "address", Members: []string{" 10.0.0.0/24 ", "10.1.0.1-10.1.0.9"}}})
	if err != nil || p.Kind != "create" {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = fwplan.Make(fw, fwplan.Request{GroupID: "g2", Group: &drivers.FirewallGroupSpec{Name: "Used", Type: "port", Members: []string{"80", "8000-8100"}}})
	if err != nil || p.Kind != "edit" || len(p.Warnings) != 1 {
		t.Errorf("edit: %+v %v", p, err)
	}
	g := func(spec drivers.FirewallGroupSpec, id string) error {
		_, err := fwplan.Make(fw, fwplan.Request{Group: &spec, GroupID: id})
		return err
	}
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "", Type: "address", Members: []string{"1.1.1.1"}}, ""), "1 to 128")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "a", Type: "zone", Members: []string{"1.1.1.1"}}, ""), "address or a port")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "a", Type: "address"}, ""), "1 to 256")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "a", Type: "address", Members: []string{"nope"}}, ""), "not a valid address")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "a", Type: "address", Members: []string{"2.2.2.2-1.1.1.1"}}, ""), "not a valid")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "a", Type: "port", Members: []string{"80,81"}}, ""), "not a valid port")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "servers", Type: "address", Members: []string{"1.1.1.1"}}, ""), "already exists")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "Servers", Type: "port", Members: []string{"80"}}, "g1"), "type cannot change")
	wantErr(t, g(drivers.FirewallGroupSpec{Name: "Servers", Type: "address", Members: []string{"10.0.0.1"}}, "g1"), "nothing to change")
	wantErr(t, g(drivers.FirewallGroupSpec{}, "zz"), "not in the last poll")

	if p, err := fwplan.Make(fw, fwplan.Request{GroupID: "g1", Delete: true}); err != nil || p.Kind != "delete" {
		t.Errorf("delete: %+v %v", p, err)
	}
	_, err = fwplan.Make(fw, fwplan.Request{GroupID: "g2", Delete: true})
	wantErr(t, err, "is used by")
	_, err = fwplan.Make(fw, fwplan.Request{Group: nil, GroupID: "g1"})
	wantErr(t, err, "nothing to change")
}

func TestRoutes(t *testing.T) {
	fw := zoneFW()
	r := drivers.StaticRouteSpec{Name: "Remote", Enabled: true, Network: "10.50.0.0/16", Type: "nexthop", NextHop: "192.168.1.2"}
	p, err := fwplan.Make(fw, fwplan.Request{Route: &r})
	if err != nil || p.Kind != "create" || len(p.Warnings) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if r.Distance != 1 {
		t.Errorf("distance should default to 1, got %d", r.Distance)
	}
	// duplicate destination, wide and default routes, blackhole
	dup := drivers.StaticRouteSpec{Name: "Dup", Enabled: true, Network: "10.9.0.0/16", Type: "blackhole"}
	p, err = fwplan.Make(fw, fwplan.Request{Route: &dup})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 2 {
		t.Errorf("warnings = %v", p.Warnings)
	}
	def := drivers.StaticRouteSpec{Name: "Def", Enabled: true, Network: "0.0.0.0/0", Type: "blackhole"}
	if p, _ := fwplan.Make(fw, fwplan.Request{Route: &def}); len(p.Warnings) != 2 || !strings.Contains(p.Warnings[0], "internet") {
		t.Errorf("default route warnings = %v", p.Warnings)
	}
	wide := drivers.StaticRouteSpec{Name: "Wide", Enabled: true, Network: "0.0.0.0/4", Type: "nexthop", NextHop: "192.168.1.2"}
	if p, _ := fwplan.Make(fw, fwplan.Request{Route: &wide}); len(p.Warnings) == 0 {
		t.Error("wide route should warn")
	}
	rt := func(mut func(*drivers.StaticRouteSpec), id string) error {
		s := drivers.StaticRouteSpec{Name: "x", Network: "10.60.0.0/16", Type: "nexthop", NextHop: "192.168.1.2", Distance: 1}
		mut(&s)
		_, err := fwplan.Make(fw, fwplan.Request{Route: &s, RouteID: id})
		return err
	}
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.Name = "" }, ""), "1 to 128")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.Network = "bad" }, ""), "looks like")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.Network = "10.60.1.1/16" }, ""), "host bits")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.NextHop = "x" }, ""), "next hop is a gateway")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.NextHop = "10.60.0.1" }, ""), "inside the destination")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.Type = "iface" }, ""), "route type")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) { s.Distance = 300 }, ""), "distance")
	wantErr(t, rt(func(s *drivers.StaticRouteSpec) {}, "zz"), "not in the last poll")

	// editing to identical values is "nothing to change"; changing the distance is an edit
	same := drivers.StaticRouteSpec{Name: "Lab", Enabled: true, Network: "10.9.0.0/16", Type: "nexthop", NextHop: "192.168.1.2", Distance: 1}
	_, err = fwplan.Make(fw, fwplan.Request{Route: &same, RouteID: "rt1"})
	wantErr(t, err, "nothing to change")
	same.Distance = 5
	if p, err := fwplan.Make(fw, fwplan.Request{Route: &same, RouteID: "rt1"}); err != nil || p.Kind != "edit" || len(p.Changes) != 1 {
		t.Errorf("edit: %+v %v", p, err)
	}
	if p, err := fwplan.Make(fw, fwplan.Request{RouteID: "rt1", Delete: true}); err != nil || p.Kind != "delete" {
		t.Errorf("delete: %+v %v", p, err)
	}
	_, err = fwplan.Make(fw, fwplan.Request{RouteID: "rt1"})
	wantErr(t, err, "nothing to change")
}

func TestDeleteNetwork(t *testing.T) {
	var clients []inventory.Client
	for i := 0; i < 8; i++ {
		clients = append(clients, inventory.Client{Name: string(rune('a' + i)), NetworkID: "n2"})
	}
	snap := &inventory.Snapshot{
		Networks: []inventory.Network{
			{ID: "n1", Name: "Default", VLAN: 0},
			{ID: "n2", Name: "IoT", VLAN: 20, Purpose: "corporate"},
			{ID: "n3", Name: "Guest", VLAN: 30, SSIDs: []string{"Guest-WiFi"}},
			{ID: "n4", Name: "Internet", VLAN: 5, Purpose: "wan"},
			{ID: "n5", Name: "Tunnel", VLAN: 6, Purpose: "remote-user-vpn"},
			{ID: "n6", Name: "Spare", VLAN: 40},
		},
		Clients: clients,
	}
	p, err := fwplan.DeleteNetwork(snap, "n2")
	if err != nil || len(p.Clients) != 8 || len(p.Warnings) != 3 || !strings.Contains(p.Warnings[1], "8 clients are") || !strings.Contains(p.Warnings[1], "…") {
		t.Fatalf("plan %+v err %v", p, err)
	}
	p, err = fwplan.DeleteNetwork(snap, "n6")
	if err != nil || len(p.Clients) != 0 || len(p.Warnings) != 2 {
		t.Errorf("empty network: %+v %v", p, err)
	}
	snap.Clients = clients[:1]
	if p, _ := fwplan.DeleteNetwork(snap, "n2"); !strings.Contains(p.Warnings[1], "1 client is") {
		t.Errorf("singular wording: %v", p.Warnings)
	}
	for id, want := range map[string]string{"n1": "untagged", "n3": "Guest-WiFi", "n4": "WAN or VPN", "n5": "WAN or VPN", "zz": "not in the last poll"} {
		_, err := fwplan.DeleteNetwork(snap, id)
		wantErr(t, err, want)
	}
}
