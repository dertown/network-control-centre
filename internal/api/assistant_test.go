package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/assistant"
	"github.com/dertown/network-control-centre/internal/dnszones"
	"github.com/dertown/network-control-centre/internal/drivers/unifi"
	"github.com/dertown/network-control-centre/internal/mocklab"
)

func TestAssistant(t *testing.T) {
	unifi.BounceDown = 50 * time.Millisecond
	unifi.ProvisionWait, unifi.VerifyWait = 0, time.Second
	c, lab, _, done := vlanSetup(t, "ncc")
	defer done()

	var home struct {
		Providers []struct {
			ID        string `json:"id"`
			Connected bool   `json:"connected"`
			Enabled   bool   `json:"enabled"`
		} `json:"providers"`
		Plans []assistant.Plan `json:"plans"`
	}
	if code := c.do("GET", "/api/assistant", nil, &home); code != 200 || len(home.Providers) != 5 || len(home.Plans) != 0 {
		t.Fatalf("home: %d %+v", code, home)
	}
	if p := home.Providers[0]; p.ID != assistant.KindClaude || p.Connected || p.Enabled {
		t.Fatalf("claude: %+v", p)
	}
	if p := home.Providers[4]; p.ID != assistant.KindOllama || !p.Connected {
		t.Fatalf("ollama needs no sign-in: %+v", p)
	}

	// installing a tool shows its plan, and needs confirming
	var ip assistant.InstallPlan
	if code := c.do("GET", "/api/assistant/providers/ollama/install", nil, &ip); code != 200 || ip.CanInstall || ip.Problem == "" {
		t.Fatalf("ollama install plan: %d %+v", code, ip)
	}
	if code := c.do("POST", "/api/assistant/providers/claude-code/install", map[string]bool{"confirm": false}, nil); code != 400 {
		t.Fatalf("install without confirming: %d", code)
	}
	if code := c.do("POST", "/api/assistant/providers/ollama/install", map[string]bool{"confirm": true}, nil); code != 409 {
		t.Fatalf("installing ollama: %d", code)
	}

	// an API key for a provider with nothing to paste is refused
	if code := c.do("POST", "/api/assistant/providers/ollama/paste", map[string]string{"value": "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"}, nil); code != 400 {
		t.Fatalf("API key accepted: %d", code)
	}
	if code := c.do("POST", "/api/assistant/plans", map[string]string{"provider": "claude-code"}, nil); code != 409 {
		t.Fatalf("plan with a provider that is off: %d", code)
	}

	// what the assistant sees
	var pic struct {
		Picture assistant.Picture `json:"picture"`
		Size    string            `json:"size"`
	}
	if code := c.do("GET", "/api/assistant/picture", nil, &pic); code != 200 || len(pic.Picture.Routers) != 1 || !pic.Picture.Routers[0].CanChange {
		t.Fatalf("picture: %d %+v", code, pic)
	}
	// the router read reaches the assistant whole, not just the networks and clients
	if r := pic.Picture.Routers[0]; len(r.Devices) == 0 || len(r.Clients) == 0 || r.Firewall == nil {
		t.Fatalf("picture is missing sections: devices %d, clients %d, firewall %v", len(r.Devices), len(r.Clients), r.Firewall != nil)
	}
	// the other NCC sections are in the picture too (empty here, but present as lists)
	var rawPic map[string]json.RawMessage
	if code := c.do("GET", "/api/assistant/picture", nil, &struct {
		Picture *map[string]json.RawMessage `json:"picture"`
	}{&rawPic}); code != 200 {
		t.Fatalf("raw picture: %d", code)
	}
	for _, k := range []string{"dhcp_servers", "scanned_hosts", "host_findings", "virtualization", "storage", "certificates", "recent_network_events"} {
		if _, ok := rawPic[k]; !ok {
			t.Errorf("picture has no %q section", k)
		}
	}
	if !strings.Contains(pic.Size, "4 networks") {
		t.Fatalf("size: %s", pic.Size)
	}

	// NCC's own rules: the smart devices on Default go to IoT, the NAS behind the Plex
	// forward is offered for the DMZ but not picked
	var plan assistant.Plan
	if code := c.do("POST", "/api/assistant/plans", map[string]string{"goal": ""}, &plan); code != 201 {
		t.Fatalf("plan: %d", code)
	}
	if plan.Source != "rules" || plan.Status != assistant.PlanProposed || len(plan.Steps) != 2 {
		t.Fatalf("plan: %+v", plan)
	}
	mv := plan.Steps[0]
	names := []string{}
	for _, cl := range mv.Clients {
		names = append(names, cl.Name)
	}
	if mv.Kind != assistant.StepMove || mv.NetworkName != "IoT" || !mv.Recommended || !strings.Contains(strings.Join(names, ","), "garage-cam") ||
		strings.Contains(strings.Join(names, ","), "desk-pc") || strings.Contains(strings.Join(names, ","), "thermostat") {
		t.Fatalf("IoT move: %+v", mv)
	}
	if dmz := plan.Steps[1]; dmz.NetworkName != "DMZ" || dmz.Recommended || dmz.Clients[0].Name != "nas" {
		t.Fatalf("DMZ move: %+v", dmz)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("planning changed the console: %v", lab.Writes())
	}

	// nothing is applied without confirmation, or for a step that isn't in the plan
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s1"}}, nil); code != 400 {
		t.Fatalf("unconfirmed deploy: %d", code)
	}
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s9"}, "confirm": true}, nil); code != 400 {
		t.Fatalf("unknown step: %d", code)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("console changed: %v", lab.Writes())
	}

	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s1"}, "confirm": true}, nil); code != 202 {
		t.Fatalf("deploy: %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &plan)
		if plan.Status != assistant.PlanDeploying || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if plan.Status != assistant.PlanDeployed || plan.Steps[0].Result == nil || plan.Steps[0].Result.State != "ok" || plan.Steps[1].Result != nil {
		t.Fatalf("deployed: %s %+v %+v", plan.Status, plan.Steps[0].Result, plan.Steps[1].Result)
	}
	if !strings.Contains(plan.Steps[0].Result.Message, "to IoT") {
		t.Fatalf("result: %+v", plan.Steps[0].Result)
	}
	writes := strings.Join(lab.Writes(), "\n")
	if !strings.Contains(writes, "net_iot") {
		t.Fatalf("console writes: %s", writes)
	}
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s2"}, "confirm": true}, nil); code != 409 {
		t.Fatalf("second deploy of one plan: %d", code)
	}

	var audit []struct {
		Action string `json:"action"`
	}
	c.do("GET", "/api/audit", nil, &audit)
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	for _, want := range []string{"assistant.plan", "assistant.deploy", "assistant.deployed", "vlan.move"} {
		if !seen[want] {
			t.Errorf("audit misses %s", want)
		}
	}
}

func TestAssistantDNSZones(t *testing.T) {
	unifi.BounceDown = 50 * time.Millisecond
	unifi.ProvisionWait, unifi.VerifyWait = 0, time.Second
	c, lab, routerID, done := vlanSetup(t, "ncc")
	defer done()
	pdns := httptest.NewServer(mocklab.NewPowerDNS("pdns-key"))
	defer pdns.Close()
	if code := c.do("POST", "/api/targets", map[string]any{
		"kind": "powerdns", "category": "dns", "name": "pdns", "address": pdns.URL,
		"credentials": map[string]string{"api_key": "pdns-key"},
	}, nil); code != 201 {
		t.Fatalf("create dns target: %d", code)
	}

	// with a DNS server that can make zones, the plan gives IoT its own zone and hands it out
	var plan assistant.Plan
	if code := c.do("POST", "/api/assistant/plans", map[string]string{}, &plan); code != 201 {
		t.Fatalf("plan: %d", code)
	}
	var kinds []string
	for _, s := range plan.Steps {
		kinds = append(kinds, s.Kind)
		if (s.Kind == assistant.StepCreateZone || s.Kind == assistant.StepAssignZone) && s.Problem != "" {
			t.Fatalf("%s: %s", s.Title, s.Problem)
		}
	}
	if strings.Join(kinds, ",") != "move_clients,move_clients,create_zone,assign_zone" || plan.Steps[2].Zone != "iot.home.lan." {
		t.Fatalf("steps: %v %+v", kinds, plan.Steps)
	}

	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s3", "s4"}, "confirm": true}, nil); code != 202 {
		t.Fatalf("deploy: %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &plan)
		if plan.Status != assistant.PlanDeploying || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if plan.Status != assistant.PlanDeployed {
		t.Fatalf("deployed: %s %+v %+v", plan.Status, plan.Steps[2].Result, plan.Steps[3].Result)
	}
	if w := strings.Join(lab.Writes(), "\n"); !strings.Contains(w, "net_iot domain_name=iot.home.lan") {
		t.Fatalf("router writes: %s", w)
	}
	pollUntil(c, routerID)
	var rep dnszones.Report
	c.do("GET", "/api/dns/zonemap", nil, &rep)
	if r := zoneRow(rep, "IoT"); r.Zone != "iot.home.lan." || !r.ZoneFound || r.DHCPDomain != "iot.home.lan" {
		t.Fatalf("IoT after: %+v", r)
	}
}

// fakeModel is an Ollama server that answers conversation turns from a script.
func fakeModel(t *testing.T, answers ...string) (*httptest.Server, *[]string) {
	var prompts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Prompt string `json:"prompt"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		prompts = append(prompts, in.Prompt)
		a := "{}"
		if len(answers) > 0 {
			a, answers = answers[0], answers[1:]
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"response": a})
	}))
	t.Cleanup(srv.Close)
	return srv, &prompts
}

func TestAssistantChatRevisesPlan(t *testing.T) {
	unifi.BounceDown = 50 * time.Millisecond
	unifi.ProvisionWait, unifi.VerifyWait = 0, time.Second
	c, lab, _, done := vlanSetup(t, "ncc")
	defer done()

	// the model first explains, then drops the DMZ move, then gives an answer NCC can't use
	explain := `{"reply":"The DMZ move is not picked because it changes the NAS address.","plan":null}`
	revise := `{"reply":"Removed the DMZ move.","plan":{"summary":"Only move the IoT devices.","notes":[],"steps":[` +
		`{"kind":"move_clients","router_id":1,"network":"IoT","macs":["de:ad:be:ef:00:99"],"why":"no such device"}]}}`
	srv, prompts := fakeModel(t, explain, "", "plain words, no JSON")
	_ = srv

	var plan assistant.Plan
	if code := c.do("POST", "/api/assistant/plans", map[string]string{}, &plan); code != 201 || len(plan.Steps) != 2 || plan.Revision != 0 || plan.Chat == nil {
		t.Fatalf("plan: %d %+v", code, plan)
	}
	chat := func(body map[string]any, out any) int {
		return c.do("POST", "/api/assistant/plans/"+plan.ID+"/chat", body, out)
	}
	// the rules can't talk, and a provider must be switched on
	if code := chat(map[string]any{"message": "why?"}, nil); code != 400 {
		t.Fatalf("chat without a model: %d", code)
	}
	if code := chat(map[string]any{"message": "why?", "provider": "ollama"}, nil); code != 409 {
		t.Fatalf("chat with a model that is off: %d", code)
	}
	if code := c.do("PUT", "/api/assistant/providers/ollama", map[string]any{"enabled": true, "address": srv.URL}, nil); code != 200 {
		t.Fatalf("enable ollama: %d", code)
	}
	if code := chat(map[string]any{"message": "  ", "provider": "ollama"}, nil); code != 400 {
		t.Fatalf("empty message: %d", code)
	}

	// a question: answered, plan untouched
	var got assistant.Plan
	if code := chat(map[string]any{"message": "Why is the DMZ move not picked?", "provider": "ollama"}, &got); code != 200 {
		t.Fatalf("question: %d", code)
	}
	if got.Revision != 0 || len(got.Steps) != 2 || len(got.Chat) != 2 || got.Chat[0].Role != "user" || got.Chat[1].Revised ||
		!strings.Contains(got.Chat[1].Text, "NAS address") || got.Chat[0].By == "" {
		t.Fatalf("after question: %+v", got)
	}
	if !strings.Contains((*prompts)[0], "Why is the DMZ move not picked?") || !strings.Contains((*prompts)[0], `"kind":"move_clients"`) {
		t.Fatalf("the model was not shown the plan and the question: %s", (*prompts)[0])
	}

	// a revision the model sends that matches nothing is refused, and the plan stays
	reviseBad := revise
	srv2, _ := fakeModel(t, reviseBad)
	c.do("PUT", "/api/assistant/providers/ollama", map[string]any{"address": srv2.URL}, nil)
	var bad assistant.Plan
	if code := chat(map[string]any{"message": "make a mess", "provider": "ollama"}, &bad); code != 200 {
		t.Fatalf("bad revision: %d", code)
	}
	if bad.Revision != 0 || len(bad.Steps) != 2 || bad.Chat[len(bad.Chat)-1].Revised || !strings.Contains(bad.Chat[len(bad.Chat)-1].Text, "left as it was") {
		t.Fatalf("a revision matching nothing changed the plan: %+v", bad)
	}

	// a real revision: only the IoT move stays; the plan changes in place
	keep := plan.Steps[0]
	macs := []string{}
	for _, cl := range keep.Clients {
		macs = append(macs, `"`+cl.MAC+`"`)
	}
	good := `{"reply":"Removed the DMZ move.","plan":{"summary":"Only move the IoT devices.","notes":["DMZ left for later."],"steps":[` +
		`{"kind":"move_clients","router_id":1,"network":"IoT","macs":[` + strings.Join(macs, ",") + `],"why":"Cameras and plugs go there."}]}}`
	srv3, _ := fakeModel(t, good, "just chatting")
	c.do("PUT", "/api/assistant/providers/ollama", map[string]any{"address": srv3.URL}, nil)
	var rev assistant.Plan
	if code := chat(map[string]any{"message": "Leave out the DMZ", "provider": "ollama", "revision": 0}, &rev); code != 200 {
		t.Fatalf("revision: %d", code)
	}
	if rev.Revision != 1 || rev.Summary != "Only move the IoT devices." || len(rev.Steps) != 1 || rev.Steps[0].Kind != assistant.StepMove ||
		rev.Steps[0].NetworkName != "IoT" || len(rev.Notes) == 0 || rev.Notes[0] != "DMZ left for later." || rev.Source != "ai" {
		t.Fatalf("revised plan: %+v", rev)
	}
	last := rev.Chat[len(rev.Chat)-1]
	if !last.Revised || last.Revision != 1 {
		t.Fatalf("chat marks: %+v", last)
	}
	var reread assistant.Plan
	c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &reread)
	if reread.Revision != 1 || len(reread.Steps) != 1 || len(reread.Chat) != len(rev.Chat) {
		t.Fatalf("revision not kept: %+v", reread)
	}
	// a stale revision can't be talked to either
	if code := chat(map[string]any{"message": "again", "provider": "ollama", "revision": 0}, nil); code != 409 {
		t.Fatalf("stale chat: %d", code)
	}

	// nothing has been applied by talking
	if len(lab.Writes()) != 0 {
		t.Fatalf("the conversation changed the console: %v", lab.Writes())
	}

	// deploying needs the latest revision to be confirmed
	dep := func(rv *int) int {
		return c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s1"}, "confirm": true, "revision": rv}, nil)
	}
	zero, one := 0, 1
	if code := dep(&zero); code != 409 {
		t.Fatalf("deploy of the old revision: %d", code)
	}
	if code := dep(nil); code != 409 {
		t.Fatalf("deploy without naming the revision of a revised plan: %d", code)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("console changed: %v", lab.Writes())
	}
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{"s1"}, "confirm": true, "revision": &one}, nil); code != 202 {
		t.Fatalf("deploy of the latest: %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &reread)
		if reread.Status != assistant.PlanDeploying || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if reread.Status != assistant.PlanDeployed {
		t.Fatalf("deployed: %s", reread.Status)
	}
	// and a deployed plan is closed to conversation
	if code := chat(map[string]any{"message": "too late", "provider": "ollama"}, nil); code != 409 {
		t.Fatalf("chat after deploy: %d", code)
	}
	var audit []struct {
		Action string `json:"action"`
	}
	c.do("GET", "/api/audit", nil, &audit)
	seen := false
	for _, a := range audit {
		seen = seen || a.Action == "assistant.chat"
	}
	if !seen {
		t.Error("audit misses assistant.chat")
	}
}

// The assistant can plan a firewall policy, and deploying it creates the policy on the
// console with the Firewall page's checks and an audit record.
func TestAssistantFirewallPolicyStep(t *testing.T) {
	unifi.BounceDown = 50 * time.Millisecond
	unifi.ProvisionWait, unifi.VerifyWait = 0, time.Second
	c, lab, id, done := vlanSetup(t, "ncc")
	defer done()

	fw := firewallOf(t, c)
	zoneID := map[string]string{}
	for _, z := range fw.Zones {
		zoneID[z.Name] = z.ID
	}
	if zoneID["Internal"] == "" || zoneID["IoT"] == "" {
		t.Fatalf("zones: %+v", fw.Zones)
	}

	answer := fmt.Sprintf(`{"reply":"Added a policy.","plan":{"summary":"Keep IoT out of the LAN.","notes":[],"steps":[`+
		`{"kind":"firewall_policy","router_id":%d,"name":"Block IoT telnet to LAN","action":"block","from_zone":"iot","to_zone":"Internal","protocol":"tcp","port":"23","why":"Telnet from IoT is never wanted."},`+
		`{"kind":"firewall_policy","router_id":%d,"name":"Nonsense","action":"block","from_zone":"Nowhere","to_zone":"Internal","why":"bad zone"}]}}`, id, id)
	srv, _ := fakeModel(t, answer)
	var plan assistant.Plan
	if code := c.do("POST", "/api/assistant/plans", map[string]string{}, &plan); code != 201 {
		t.Fatalf("plan: %d", code)
	}
	if code := c.do("PUT", "/api/assistant/providers/ollama", map[string]any{"enabled": true, "address": srv.URL}, nil); code != 200 {
		t.Fatalf("enable ollama: %d", code)
	}
	var rev assistant.Plan
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/chat", map[string]any{"message": "Block telnet from IoT to my LAN", "provider": "ollama", "revision": 0}, &rev); code != 200 {
		t.Fatalf("chat: %d", code)
	}
	if len(rev.Steps) != 2 {
		t.Fatalf("steps: %+v", rev.Steps)
	}
	good, bad := rev.Steps[0], rev.Steps[1]
	if good.Kind != assistant.StepFirewallPolicy || good.Problem != "" || good.Policy == nil ||
		good.Policy.SourceZone != zoneID["IoT"] || good.Policy.DestZone != zoneID["Internal"] || good.Policy.DestPort != "23" {
		t.Fatalf("policy step: %+v %+v", good, good.Policy)
	}
	if bad.Problem == "" || bad.Recommended {
		t.Fatalf("a policy naming an unknown zone must be refused: %+v", bad)
	}
	if len(lab.Writes()) != 0 {
		t.Fatalf("planning changed the console: %v", lab.Writes())
	}

	// the step that can't be applied can't be deployed
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{bad.ID}, "confirm": true, "revision": rev.Revision}, nil); code == 202 {
		t.Fatalf("a step with a problem was accepted")
	}
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{good.ID}, "confirm": true, "revision": rev.Revision}, nil); code != 202 {
		t.Fatalf("deploy: %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &rev)
		if rev.Status != assistant.PlanDeploying || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rev.Status != assistant.PlanDeployed || rev.Steps[0].Result == nil || rev.Steps[0].Result.State != "ok" {
		t.Fatalf("deployed: %s %+v", rev.Status, rev.Steps[0].Result)
	}
	if w := strings.Join(lab.Writes(), "\n"); !strings.Contains(w, "firewall-policies") {
		t.Fatalf("console writes: %s", w)
	}
	pollUntil(c, id) // the refresh after a deploy runs in the background: read the console afresh
	var found bool
	for _, r := range firewallOf(t, c).Rules {
		if r.Name == "Block IoT telnet to LAN" && r.Action == "block" {
			found = true
		}
	}
	if !found {
		t.Fatal("the policy is not on the router")
	}
	var audit []struct {
		Action string `json:"action"`
		Detail any    `json:"detail"`
	}
	c.do("GET", "/api/audit", nil, &audit)
	var audited bool
	for _, a := range audit {
		audited = audited || a.Action == "firewall.create"
	}
	if !audited {
		t.Error("audit misses firewall.create")
	}
}

// The assistant can put a network in another firewall zone. This runs the real UniFi driver
// against the mock console: the network joins the new zone and leaves the old one.
func TestAssistantNetworkZoneStep(t *testing.T) {
	unifi.BounceDown = 50 * time.Millisecond
	unifi.ProvisionWait, unifi.VerifyWait = 0, time.Second
	c, lab, id, done := vlanSetup(t, "ncc")
	defer done()

	zoneOf := func(network string) string {
		for _, z := range firewallOf(t, c).Zones {
			for _, n := range z.Networks {
				if n == network {
					return z.Name
				}
			}
		}
		return ""
	}
	if zoneOf("IoT") != "IoT" {
		t.Fatalf("setup: IoT is in %q", zoneOf("IoT"))
	}

	answer := fmt.Sprintf(`{"reply":"Moved it.","plan":{"summary":"Treat IoT like the DMZ.","notes":[],"steps":[`+
		`{"kind":"network_zone","router_id":%d,"network":"IoT","to_zone":"dmz","why":"Same rules as the DMZ."},`+
		`{"kind":"network_zone","router_id":%d,"network":"IoT","to_zone":"external","why":"nonsense"},`+
		`{"kind":"network_zone","router_id":%d,"network":"IoT","to_zone":"Nowhere","why":"nonsense"}]}}`, id, id, id)
	srv, _ := fakeModel(t, answer)
	var plan assistant.Plan
	if code := c.do("POST", "/api/assistant/plans", map[string]string{}, &plan); code != 201 {
		t.Fatalf("plan: %d", code)
	}
	if code := c.do("PUT", "/api/assistant/providers/ollama", map[string]any{"enabled": true, "address": srv.URL}, nil); code != 200 {
		t.Fatalf("enable ollama: %d", code)
	}
	var rev assistant.Plan
	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/chat", map[string]any{"message": "Put IoT in the Dmz zone", "provider": "ollama", "revision": 0}, &rev); code != 200 {
		t.Fatalf("chat: %d", code)
	}
	if len(rev.Steps) != 3 {
		t.Fatalf("steps: %+v", rev.Steps)
	}
	good := rev.Steps[0]
	if good.Kind != assistant.StepNetworkZone || good.Problem != "" || good.ZoneID != "z_dmz" || good.FromZone != "IoT" || good.ToZone != "Dmz" {
		t.Fatalf("zone step: %+v", good)
	}
	if rev.Steps[1].Problem == "" || rev.Steps[2].Problem == "" {
		t.Fatalf("a zone for the router itself, or one that doesn't exist, must be refused: %+v %+v", rev.Steps[1], rev.Steps[2])
	}
	if len(lab.Writes()) != 0 || zoneOf("IoT") != "IoT" {
		t.Fatalf("planning changed the console: %v", lab.Writes())
	}

	if code := c.do("POST", "/api/assistant/plans/"+plan.ID+"/deploy", map[string]any{"steps": []string{good.ID}, "confirm": true, "revision": rev.Revision}, nil); code != 202 {
		t.Fatalf("deploy: %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.do("GET", "/api/assistant/plans/"+plan.ID, nil, &rev)
		if rev.Status != assistant.PlanDeploying || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rev.Status != assistant.PlanDeployed || rev.Steps[0].Result == nil || rev.Steps[0].Result.State != "ok" {
		t.Fatalf("deployed: %s %+v", rev.Status, rev.Steps[0].Result)
	}
	pollUntil(c, id) // the refresh after a deploy runs in the background: read the console afresh
	if zoneOf("IoT") != "Dmz" || zoneOf("DMZ") != "Dmz" {
		t.Fatalf("after the move IoT is in %q and DMZ in %q", zoneOf("IoT"), zoneOf("DMZ"))
	}
	for _, z := range firewallOf(t, c).Zones {
		if z.Name == "IoT" && len(z.Networks) != 0 {
			t.Fatalf("IoT zone still lists %v", z.Networks)
		}
	}
	w := strings.Join(lab.Writes(), "\n")
	// only the destination zone is updated: the console takes the network out of the old zone
	// itself, and refuses an update that drops a network from a zone (NetworkCantBeRemovedFromDefaultZone)
	if !strings.Contains(w, "PUT firewall/zone/z_dmz") || strings.Contains(w, "firewall/zone/z_iot") {
		t.Fatalf("the move should update only the destination zone:\n%s", w)
	}
	var audit []struct {
		Action string `json:"action"`
	}
	c.do("GET", "/api/audit", nil, &audit)
	var audited bool
	for _, a := range audit {
		audited = audited || a.Action == "firewall.network_zone"
	}
	if !audited {
		t.Error("audit misses firewall.network_zone")
	}
}
