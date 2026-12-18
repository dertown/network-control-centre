package assistant

import (
	"context"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// editableNet is homeNet with port forwards, objects and routes the assistant may change.
func editableNet() Inputs {
	in := homeNet()
	r := &in.Routers[0]
	r.CanForward, r.CanObjects, r.CanRoute, r.CanDeleteNetwork = true, true, true, true
	fw := r.Snapshot.Firewall
	fw.Forwards = []inventory.PortForward{
		{ID: "pf1", Name: "Web server", Enabled: true, Interface: "WAN", InterfaceKey: "wan", Protocol: "TCP", ExternalPort: "443", Source: "Any", ForwardIP: "192.168.50.10", ForwardPort: "443"},
		{ID: "pf2", Name: "Game", Enabled: false, Interface: "WAN", InterfaceKey: "wan", Protocol: "UDP", ExternalPort: "27015", Source: "Any", ForwardIP: "192.168.1.80", ForwardPort: "27015"},
	}
	fw.Groups = []inventory.FirewallGroup{
		{ID: "g1", Name: "Web ports", Type: "port", Members: []string{"80", "443"}},
		{ID: "g2", Name: "Office IPs", Type: "address", Members: []string{"203.0.113.10"}, UsedBy: []string{"rule “Allow office”"}},
	}
	fw.Routes = []inventory.StaticRoute{{ID: "rt1", Name: "Lab", Enabled: true, Network: "10.99.0.0/24", Type: "nexthop", NextHop: "192.168.1.50", Distance: 1}}
	fw.Rules[1].Source.AddrKind, fw.Rules[1].Source.PortKind = "any", "any"
	fw.Rules[1].Destination.AddrKind, fw.Rules[1].Destination.PortKind = "any", "any"
	fw.Rules[1].Protocol = "Any"
	fw.Rules[1].Source.ZoneID, fw.Rules[1].Destination.ZoneID = "z-int", "z-dmz"
	return in
}

func changeAnswer(c FirewallChange) Answer {
	return Answer{Steps: []AnswerStep{{Kind: StepFirewallChange, RouterID: 1, Change: &c, Why: "because"}}}
}

func TestFirewallChangeSteps(t *testing.T) {
	off := false
	cases := []struct {
		name string
		c    FirewallChange
		want string // part of the problem, "" when the step must be applicable
		kind string // the request it builds
	}{
		{"add forward", FirewallChange{Op: "port_forward_add", Name: "Plex", Protocol: "tcp", ExternalPort: "32400", ForwardIP: "192.168.1.50", AllowedFrom: "203.0.113.0/24"}, "", "forward"},
		{"add forward bad ip", FirewallChange{Op: "port_forward_add", Name: "Plex", Protocol: "tcp", ExternalPort: "32400", ForwardIP: "plex"}, "LAN address", ""},
		{"add forward clash", FirewallChange{Op: "port_forward_add", Name: "Again", Protocol: "tcp", ExternalPort: "443", ForwardIP: "192.168.1.9"}, "already forwards", ""},
		{"edit forward on", FirewallChange{Op: "port_forward_edit", Name: "game", Enabled: boolp(true)}, "", "forward"},
		{"edit forward unknown", FirewallChange{Op: "port_forward_edit", Name: "nope", Enabled: &off}, "nothing called", ""},
		{"delete forward", FirewallChange{Op: "port_forward_delete", Name: "Game"}, "", "forward"},
		{"rule ports", FirewallChange{Op: "rule_edit", Name: "Block ame to LAN", Protocol: "tcp", ToPorts: "object:Web ports", ToAddresses: []string{"192.168.50.10"}}, "", "rule"},
		{"rule zone unknown", FirewallChange{Op: "rule_edit", Name: "Block ame to LAN", ToZone: "Mars"}, "no firewall zone", ""},
		{"rule builtin refused", FirewallChange{Op: "rule_edit", Name: "Block Dmz to Internal (builtin)", Enabled: &off}, "own policies", ""},
		{"rule wrong object type", FirewallChange{Op: "rule_edit", Name: "Block ame to LAN", Protocol: "tcp", ToPorts: "object:Office IPs"}, "port object", ""},
		{"add object", FirewallChange{Op: "object_add", Name: "Admin ports", Type: "port", Members: []string{"22", "8000-8100"}}, "", "group"},
		{"add object bad", FirewallChange{Op: "object_add", Name: "Bad", Type: "address", Members: []string{"nope"}}, "valid address", ""},
		{"delete used object", FirewallChange{Op: "object_delete", Name: "Office IPs"}, "used by", ""},
		{"delete free object", FirewallChange{Op: "object_delete", Name: "Web ports"}, "", "group"},
		{"add route", FirewallChange{Op: "route_add", Name: "Office", Network: "10.50.0.0/16", NextHop: "192.168.1.2"}, "", "route"},
		{"add route host bits", FirewallChange{Op: "route_add", Name: "Office", Network: "10.50.0.1/16", NextHop: "192.168.1.2"}, "host bits", ""},
		{"edit route distance", FirewallChange{Op: "route_edit", Name: "Lab", Distance: 5}, "", "route"},
		{"delete route", FirewallChange{Op: "route_delete", Name: "Lab"}, "", "route"},
		{"unknown op", FirewallChange{Op: "reboot", Name: "x"}, "does not know", ""},
	}
	for _, c := range cases {
		steps, _ := Check(BuildPicture(editableNet()), changeAnswer(c.c))
		if len(steps) != 1 {
			t.Fatalf("%s: %d steps", c.name, len(steps))
		}
		st := steps[0]
		if c.want == "" {
			if st.Problem != "" || st.Request == nil || len(st.Changes) == 0 || st.RouterName != "udr" {
				t.Errorf("%s: should be applicable: %+v", c.name, st)
			}
			continue
		}
		if !strings.Contains(st.Problem, c.want) || st.Recommended {
			t.Errorf("%s: problem %q, want %q and not recommended", c.name, st.Problem, c.want)
		}
	}
}

func boolp(b bool) *bool { return &b }

func TestFirewallChangeRequestsKeepWhatWasNotChanged(t *testing.T) {
	steps, _ := Check(BuildPicture(editableNet()), changeAnswer(FirewallChange{Op: "port_forward_edit", Name: "Web server", AllowedFrom: "198.51.100.4"}))
	f := steps[0].Request
	if steps[0].Problem != "" || f.ForwardID != "pf1" || f.Forward.ExternalPort != "443" || f.Forward.ForwardIP != "192.168.50.10" || f.Forward.Interface != "wan" ||
		f.Forward.Protocol != "tcp" || !f.Forward.Enabled || f.Forward.Source == nil || *f.Forward.Source != "198.51.100.4" {
		t.Fatalf("edit: %+v %+v", steps[0].Problem, f.Forward)
	}
	if len(steps[0].Changes) != 1 || steps[0].Changes[0].Setting != "Allowed from" {
		t.Fatalf("changes: %+v", steps[0].Changes)
	}
	// opening a forward to the world warns
	steps, _ = Check(BuildPicture(editableNet()), changeAnswer(FirewallChange{Op: "port_forward_edit", Name: "Game", Enabled: boolp(true)}))
	if len(steps[0].Warnings) == 0 {
		t.Errorf("turning a forward on for anyone should warn: %+v", steps[0])
	}
	// a route edit keeps the next hop
	steps, _ = Check(BuildPicture(editableNet()), changeAnswer(FirewallChange{Op: "route_edit", Name: "Lab", Distance: 5}))
	if r := steps[0].Request.Route; r == nil || r.NextHop != "192.168.1.50" || r.Network != "10.99.0.0/24" || r.Distance != 5 {
		t.Fatalf("route: %+v", steps[0].Request)
	}
}

func TestFirewallChangeNeedsTheDriver(t *testing.T) {
	for op, set := range map[string]func(*RouterInput){
		"port_forward_add": func(r *RouterInput) { r.CanForward = false },
		"object_add":       func(r *RouterInput) { r.CanObjects = false },
		"route_add":        func(r *RouterInput) { r.CanRoute = false },
		"rule_edit":        func(r *RouterInput) { r.CanFirewall = false },
	} {
		in := editableNet()
		set(&in.Routers[0])
		steps, _ := Check(BuildPicture(in), changeAnswer(FirewallChange{Op: op, Name: "Block ame to LAN"}))
		if !strings.Contains(steps[0].Problem, "cannot change") {
			t.Errorf("%s: %q", op, steps[0].Problem)
		}
	}
	in := editableNet()
	in.Routers[0].Snapshot.Firewall = nil
	if steps, _ := Check(BuildPicture(in), changeAnswer(FirewallChange{Op: "route_delete", Name: "Lab"})); !strings.Contains(steps[0].Problem, "not read the firewall") {
		t.Errorf("unread: %q", steps[0].Problem)
	}
}

func TestDeleteNetworkStep(t *testing.T) {
	ans := func(name string) Answer {
		return Answer{Steps: []AnswerStep{{Kind: StepDeleteNetwork, RouterID: 1, Network: name, Why: "unused"}}}
	}
	steps, _ := Check(BuildPicture(editableNet()), ans("guest"))
	if st := steps[0]; st.Problem != "" || st.NetworkID != "guest" || len(st.Warnings) == 0 {
		t.Fatalf("guest: %+v", st)
	}
	for name, want := range map[string]string{"Default": "default untagged", "Internet": "WAN", "Nope": "nothing called"} {
		if st, _ := Check(BuildPicture(editableNet()), ans(name)); !strings.Contains(st[0].Problem, want) {
			t.Errorf("%s: %q", name, st[0].Problem)
		}
	}
	in := editableNet()
	in.Routers[0].CanDeleteNetwork = false
	if st, _ := Check(BuildPicture(in), ans("guest")); !strings.Contains(st[0].Problem, "cannot delete") {
		t.Errorf("driver: %q", st[0].Problem)
	}
}

func TestDeployFirewallSteps(t *testing.T) {
	p := &Plan{}
	p.Steps, _ = Check(BuildPicture(editableNet()), Answer{Steps: []AnswerStep{
		{Kind: StepFirewallChange, RouterID: 1, Change: &FirewallChange{Op: "route_delete", Name: "Lab"}},
		{Kind: StepFirewallChange, RouterID: 1, Change: &FirewallChange{Op: "port_forward_delete", Name: "Game"}},
		{Kind: StepDeleteNetwork, RouterID: 1, Network: "Guest"},
	}})
	for i := range p.Steps {
		p.Steps[i].ID = string(rune('a' + i))
	}
	env := &fakeEnv{}
	Deploy(context.Background(), env, p, map[string]bool{"a": true, "b": true, "c": true}, nil)
	if p.Status != PlanDeployed || strings.Join(env.calls, "|") != "firewall rt1|firewall pf2|delete guest" {
		t.Fatalf("status %s calls %v", p.Status, env.calls)
	}
	// a failure is recorded on the step
	p.Status = PlanProposed
	env = &fakeEnv{failFirewall: true}
	Deploy(context.Background(), env, p, map[string]bool{"a": true}, nil)
	if p.Steps[0].Result.State != "failed" || p.Status != PlanFailed {
		t.Fatalf("failure: %+v %s", p.Steps[0].Result, p.Status)
	}
}

func TestFirewallChangeSurvivesChat(t *testing.T) {
	p := &Plan{}
	p.Steps, _ = Check(BuildPicture(editableNet()), changeAnswer(FirewallChange{Op: "route_delete", Name: "Lab"}))
	a := p.ToAnswer()
	if len(a.Steps) != 1 || a.Steps[0].Change == nil || a.Steps[0].Change.Op != "route_delete" || a.Steps[0].Change.Name != "Lab" {
		t.Fatalf("answer: %+v", a.Steps)
	}
	again, _ := Check(BuildPicture(editableNet()), a)
	if len(again) != 1 || again[0].Problem != "" || again[0].Request == nil {
		t.Fatalf("round trip: %+v", again)
	}
}
