package assistant

import (
	"context"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// zoneNet is homeNet plus an "ame" network and a DMZ network, both still in Internal, a WAN
// network in External and a custom IoT zone.
func zoneNet() Inputs {
	in := homeNet()
	in.Routers[0].CanSetZone = true
	snap := in.Routers[0].Snapshot
	snap.Networks = append(snap.Networks,
		inventory.Network{ID: "ame", Name: "ame", Purpose: "corporate", VLAN: 2, Subnet: "192.168.2.0/24", Zone: "internal"},
		inventory.Network{ID: "dmz", Name: "DMZ", Purpose: "corporate", VLAN: 50, Subnet: "192.168.50.0/24", Zone: "internal"},
	)
	snap.Firewall.Zones = []inventory.FirewallZone{
		{ID: "z-int", Name: "Internal", Key: "internal", Networks: []string{"Default", "ame", "DMZ"}},
		{ID: "z-ext", Name: "External", Key: "external", Networks: []string{"Internet"}},
		{ID: "z-gw", Name: "Gateway", Key: "gateway"},
		{ID: "z-dmz", Name: "Dmz", Key: "dmz"},
		{ID: "z-iot", Name: "IoT"},
	}
	return in
}

func zoneAnswer(network, zone string) Answer {
	return Answer{Steps: []AnswerStep{{Kind: StepNetworkZone, RouterID: 1, Network: network, ToZone: zone,
		Why: "Keep a break-in on the DMZ away from the LAN."}}}
}

func TestCheckNetworkZoneResolves(t *testing.T) {
	steps, notes := Check(BuildPicture(zoneNet()), zoneAnswer("dmz", "dmz"))
	if len(steps) != 1 || len(notes) != 0 {
		t.Fatalf("steps %d notes %v", len(steps), notes)
	}
	st := steps[0]
	if st.Problem != "" || !st.Recommended {
		t.Fatalf("should be applicable: %+v", st)
	}
	if st.NetworkID != "dmz" || st.NetworkName != "DMZ" || st.ZoneID != "z-dmz" || st.ToZone != "Dmz" || st.FromZone != "Internal" {
		t.Fatalf("resolved: %+v", st)
	}
	if !strings.Contains(st.Title, "DMZ") || !strings.Contains(st.Title, "Dmz") {
		t.Fatalf("title: %q", st.Title)
	}
	if len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "Internal") {
		t.Fatalf("a zone change should say which rules stop applying: %v", st.Warnings)
	}
}

func TestCheckNetworkZoneProblems(t *testing.T) {
	cases := []struct {
		name          string
		network, zone string
		in            func(*Inputs)
		want          string
	}{
		{"unknown network", "nowhere", "Dmz", nil, "no network called nowhere"},
		{"unknown zone", "ame", "Servers", nil, "no firewall zone called Servers"},
		{"router's own zone", "ame", "External", nil, "for the router itself"},
		{"gateway zone", "ame", "Gateway", nil, "for the router itself"},
		// the picture leaves WAN networks out, so the assistant can't name one
		{"wan network", "Internet", "Dmz", nil, "no network called Internet"},
		{"driver can't", "ame", "Dmz", func(in *Inputs) { in.Routers[0].CanSetZone = false }, "cannot change firewall zones"},
		{"legacy firewall", "ame", "Dmz", func(in *Inputs) { in.Routers[0].Snapshot.Firewall.Mode = inventory.FirewallLegacy }, "no zone-based firewall"},
		{"firewall unread", "ame", "Dmz", func(in *Inputs) { in.Routers[0].Snapshot.Firewall = nil }, "not read the firewall"},
	}
	for _, c := range cases {
		in := zoneNet()
		if c.in != nil {
			c.in(&in)
		}
		steps, _ := Check(BuildPicture(in), zoneAnswer(c.network, c.zone))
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

func TestCheckNetworkZoneAlreadyThere(t *testing.T) {
	steps, notes := Check(BuildPicture(zoneNet()), zoneAnswer("ame", "internal"))
	if len(steps) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "already in the Internal zone") {
		t.Fatalf("%v %v", steps, notes)
	}
}

func TestCheckNetworkZoneForNetworkAnotherStepCreates(t *testing.T) {
	a := Answer{Steps: []AnswerStep{
		{Kind: StepCreateVLAN, RouterID: 1, Name: "Lab", VLAN: 60, Gateway: "192.168.60.1/24", Why: "new"},
		{Kind: StepNetworkZone, RouterID: 1, Network: "Lab", ToZone: "dmz", Why: "isolate it"},
	}}
	steps, _ := Check(BuildPicture(zoneNet()), a)
	if len(steps) != 2 || steps[1].Problem != "" || steps[1].NetworkID != "new:Lab" || steps[1].ZoneID != "z-dmz" {
		t.Fatalf("%+v", steps)
	}

	// when the network can't be created, its zone step can't be applied either
	a.Steps[0].VLAN = 50
	steps, _ = Check(BuildPicture(zoneNet()), a)
	if steps[0].Problem == "" || steps[1].Problem == "" || steps[1].Recommended {
		t.Fatalf("dependent step: %+v", steps)
	}
}

func TestNetworkZoneRoundTripsThroughChat(t *testing.T) {
	p := BuildPicture(zoneNet())
	steps, _ := Check(p, zoneAnswer("DMZ", "dmz"))
	plan := &Plan{Steps: steps}
	back := plan.ToAnswer().Steps[0]
	if back.Kind != StepNetworkZone || back.Network != "DMZ" || back.ToZone != "Dmz" || back.RouterID != 1 {
		t.Fatalf("%+v", back)
	}
	again, _ := Check(p, plan.ToAnswer())
	if len(again) != 1 || again[0].Problem != "" || again[0].ZoneID != "z-dmz" {
		t.Fatalf("revised plan differs: %+v", again)
	}
}

func TestDeployNetworkZone(t *testing.T) {
	p := BuildPicture(zoneNet())
	steps, _ := Check(p, zoneAnswer("DMZ", "Dmz"))
	plan := &Plan{Steps: steps, Status: PlanProposed}
	env := &fakeEnv{}
	Deploy(context.Background(), env, plan, map[string]bool{"s1": true}, nil)
	if strings.Join(env.calls, "|") != "zone dmz z-dmz" || plan.Status != PlanDeployed {
		t.Fatalf("calls %q status %s", env.calls, plan.Status)
	}
	if r := plan.Steps[0].Result; r.State != "ok" || r.Message != "DMZ is now in the Dmz firewall zone" {
		t.Fatalf("%+v", r)
	}

	plan = &Plan{Steps: steps, Status: PlanProposed}
	Deploy(context.Background(), &fakeEnv{failZone: true}, plan, map[string]bool{"s1": true}, nil)
	if r := plan.Steps[0].Result; r.State != "failed" || r.Message != "console said no" || plan.Status == PlanDeployed {
		t.Fatalf("%+v status %s", r, plan.Status)
	}
}

// A new network gets its zone after it is created, with the id the router gave it.
func TestDeployNetworkZoneAfterCreatingTheNetwork(t *testing.T) {
	a := Answer{Steps: []AnswerStep{
		{Kind: StepCreateVLAN, RouterID: 1, Name: "Lab", VLAN: 60, Gateway: "192.168.60.1/24", Why: "new"},
		{Kind: StepNetworkZone, RouterID: 1, Network: "Lab", ToZone: "dmz", Why: "isolate it"},
	}}
	steps, _ := Check(BuildPicture(zoneNet()), a)
	plan := &Plan{Steps: steps, Status: PlanProposed}
	env := &fakeEnv{}
	Deploy(context.Background(), env, plan, map[string]bool{"s1": true, "s2": true}, nil)
	if strings.Join(env.calls, "|") != "create Lab|zone n-Lab z-dmz" {
		t.Fatalf("calls %q", env.calls)
	}
	// if the network wasn't created, the zone step is skipped, not applied to nothing
	plan = &Plan{Steps: steps, Status: PlanProposed}
	for i := range plan.Steps {
		plan.Steps[i].Result = nil
	}
	Deploy(context.Background(), &fakeEnv{failVLAN: true}, plan, map[string]bool{"s1": true, "s2": true}, nil)
	if plan.Steps[1].Result.State != "skipped" {
		t.Fatalf("%+v", plan.Steps[1].Result)
	}
}

func TestPlanRulesOfferNetworkZone(t *testing.T) {
	if !strings.Contains(planRules, `"kind":"network_zone"`) {
		t.Fatal("the model is not told it may move networks between firewall zones")
	}
	if strings.Contains(planRules, "does not move a network between zones") {
		t.Fatal("the rules still tell the model it can't move networks between zones")
	}
}
