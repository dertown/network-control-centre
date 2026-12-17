package assistant

import (
	"context"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// homeNet is a router with a zone-based firewall like the one the assistant advised on: ame
// and the main network in Internal, a separate Dmz zone, and a rule that already lets
// Internal reach Dmz.
func homeNet() Inputs {
	in := office()
	in.Routers[0].CanFirewall = true
	in.Routers[0].Snapshot.Firewall = &inventory.Firewall{
		Mode: inventory.FirewallZones,
		Zones: []inventory.FirewallZone{
			{ID: "z-int", Name: "Internal", Key: "internal", Networks: []string{"lan"}},
			{ID: "z-dmz", Name: "Dmz", Key: "dmz"},
		},
		Rules: []inventory.FirewallRule{
			{ID: "r1", Name: "Block Dmz to Internal (builtin)", Enabled: true, Builtin: true, Action: "block",
				Source: inventory.FirewallEndpoint{Zone: "Dmz"}, Destination: inventory.FirewallEndpoint{Zone: "Internal"}},
			{ID: "r2", Name: "Block ame to LAN", Enabled: true, Action: "block",
				Source: inventory.FirewallEndpoint{Zone: "Internal"}, Destination: inventory.FirewallEndpoint{Zone: "Dmz"}},
		},
	}
	return in
}

func policyAnswer(mod func(*AnswerStep)) Answer {
	as := AnswerStep{Kind: StepFirewallPolicy, RouterID: 1, Name: "Block DMZ to LAN", Action: "block",
		FromZone: "dmz", ToZone: "Internal", Why: "A break-in on the DMZ must not reach the LAN."}
	if mod != nil {
		mod(&as)
	}
	return Answer{Steps: []AnswerStep{as}}
}

func TestCheckFirewallPolicyResolvesZones(t *testing.T) {
	p := BuildPicture(homeNet())
	steps, notes := Check(p, policyAnswer(nil))
	if len(steps) != 1 || len(notes) != 0 {
		t.Fatalf("steps %d notes %v", len(steps), notes)
	}
	st := steps[0]
	if st.Problem != "" || !st.Recommended {
		t.Fatalf("should be applicable: %+v", st)
	}
	if st.Policy == nil || st.Policy.SourceZone != "z-dmz" || st.Policy.DestZone != "z-int" || !st.Policy.Enabled || st.Policy.Protocol != "all" {
		t.Fatalf("policy: %+v", st.Policy)
	}
	if st.FromZone != "Dmz" || st.ToZone != "Internal" || st.RouterName != "udr" {
		t.Fatalf("names: %q %q %q", st.FromZone, st.ToZone, st.RouterName)
	}
	if len(st.Warnings) == 0 || !strings.Contains(st.Warnings[0], "blocks") {
		t.Fatalf("a blocking policy should warn: %v", st.Warnings)
	}
}

func TestCheckFirewallPolicyProblems(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*AnswerStep)
		in   func(*Inputs)
		want string
	}{
		{"unknown zone", func(a *AnswerStep) { a.ToZone = "Servers" }, nil, "no firewall zone called Servers"},
		{"unknown source zone", func(a *AnswerStep) { a.FromZone = "Nope" }, nil, "no firewall zone called Nope"},
		{"bad action", func(a *AnswerStep) { a.Action = "drop" }, nil, "allow, block or reject"},
		{"no name", func(a *AnswerStep) { a.Name = " " }, nil, "needs a name"},
		{"bad protocol", func(a *AnswerStep) { a.Protocol = "gre" }, nil, "protocol must be"},
		{"port without protocol", func(a *AnswerStep) { a.Port = "443" }, nil, "needs the protocol"},
		{"bad port", func(a *AnswerStep) { a.Protocol, a.Port = "tcp", "web" }, nil, "ports look like"},
		{"legacy firewall", nil, func(in *Inputs) { in.Routers[0].Snapshot.Firewall.Mode = inventory.FirewallLegacy }, "zone-based firewall"},
		{"driver can't write", nil, func(in *Inputs) { in.Routers[0].CanFirewall = false }, "cannot change the firewall"},
		{"firewall unread", nil, func(in *Inputs) { in.Routers[0].Snapshot.Firewall = nil }, "not read the firewall"},
	}
	for _, c := range cases {
		in := homeNet()
		if c.in != nil {
			c.in(&in)
		}
		steps, _ := Check(BuildPicture(in), policyAnswer(c.mod))
		if len(steps) != 1 {
			t.Fatalf("%s: %d steps", c.name, len(steps))
		}
		if !strings.Contains(steps[0].Problem, c.want) {
			t.Errorf("%s: problem %q, want it to mention %q", c.name, steps[0].Problem, c.want)
		}
		if steps[0].Recommended {
			t.Errorf("%s: a step with a problem must not be picked by default", c.name)
		}
	}
}

func TestCheckFirewallPolicyPortsAndDuplicates(t *testing.T) {
	p := BuildPicture(homeNet())
	steps, _ := Check(p, policyAnswer(func(a *AnswerStep) {
		a.Action, a.Protocol, a.Port, a.FromZone, a.ToZone = "allow", "TCP", "80, 443,8000-8100", "Internal", "Dmz"
	}))
	st := steps[0]
	if st.Problem != "" || st.Policy.Protocol != "tcp" || st.Policy.DestPort != "80,443,8000-8100" {
		t.Fatalf("%+v %+v", st, st.Policy)
	}
	if len(st.Warnings) != 0 {
		t.Fatalf("a narrow allow needs no warning: %v", st.Warnings)
	}

	// allow-all warns, and an existing identical rule is pointed out
	steps, _ = Check(p, policyAnswer(func(a *AnswerStep) { a.Action, a.FromZone, a.ToZone = "allow", "Internal", "Dmz" }))
	if len(steps[0].Warnings) != 1 || !strings.Contains(steps[0].Warnings[0], "allows all traffic") {
		t.Fatalf("%v", steps[0].Warnings)
	}
	steps, _ = Check(p, policyAnswer(func(a *AnswerStep) { a.FromZone, a.ToZone = "Internal", "Dmz" }))
	if !strings.Contains(strings.Join(steps[0].Warnings, "|"), "already exists (“Block ame to LAN”)") {
		t.Fatalf("duplicate not noticed: %v", steps[0].Warnings)
	}
}

func TestCheckFirewallPolicyUnknownRouter(t *testing.T) {
	steps, notes := Check(BuildPicture(homeNet()), policyAnswer(func(a *AnswerStep) { a.RouterID = 99 }))
	if len(steps) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "router NCC doesn't know") {
		t.Fatalf("%v %v", steps, notes)
	}
}

func TestFirewallPolicyRoundTripsThroughChat(t *testing.T) {
	p := BuildPicture(homeNet())
	steps, _ := Check(p, policyAnswer(func(a *AnswerStep) { a.Protocol, a.Port = "tcp", "22" }))
	plan := &Plan{Steps: steps}
	back := plan.ToAnswer().Steps[0]
	if back.Kind != StepFirewallPolicy || back.Name != "Block DMZ to LAN" || back.Action != "block" || back.FromZone != "Dmz" ||
		back.ToZone != "Internal" || back.Protocol != "tcp" || back.Port != "22" || back.RouterID != 1 {
		t.Fatalf("%+v", back)
	}
	again, _ := Check(p, plan.ToAnswer())
	if len(again) != 1 || again[0].Problem != "" || *again[0].Policy != *steps[0].Policy {
		t.Fatalf("revised plan differs: %+v", again)
	}
}

func TestDeployFirewallPolicy(t *testing.T) {
	p := BuildPicture(homeNet())
	steps, _ := Check(p, policyAnswer(nil))
	plan := &Plan{Steps: steps, Status: PlanProposed}
	env := &fakeEnv{}
	Deploy(context.Background(), env, plan, map[string]bool{"s1": true}, nil)
	if strings.Join(env.calls, "|") != "policy block z-dmz>z-int" || plan.Status != PlanDeployed {
		t.Fatalf("calls %q status %s", env.calls, plan.Status)
	}
	if r := plan.Steps[0].Result; r.State != "ok" || !strings.Contains(r.Message, "Block DMZ to LAN") {
		t.Fatalf("%+v", r)
	}

	// a failure is recorded, not hidden
	plan = &Plan{Steps: steps, Status: PlanProposed}
	Deploy(context.Background(), &fakeEnv{failPolicy: true}, plan, map[string]bool{"s1": true}, nil)
	if r := plan.Steps[0].Result; r.State != "failed" || r.Message != "router said no" || plan.Status == PlanDeployed {
		t.Fatalf("%+v status %s", r, plan.Status)
	}
}

func TestPlanRulesOfferFirewallPolicy(t *testing.T) {
	if !strings.Contains(planRules, `"kind":"firewall_policy"`) {
		t.Fatal("the model is not told it may propose firewall policies")
	}
}
