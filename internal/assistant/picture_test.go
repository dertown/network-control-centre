package assistant

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// jsonKeys returns the JSON field names of a struct type, skipping "-" fields.
func jsonKeys(t reflect.Type) map[string]bool {
	keys := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		tag := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			keys[tag] = true
		}
	}
	return keys
}

// Every field a router read produces must either reach the assistant or be listed here with
// the reason it doesn't. A new field on inventory.Snapshot, Network, Client or Firewall fails
// this test until someone decides which it is, so the assistant can't silently go blind to
// new data (as happened with firewall rules).
func TestPictureCoversEverythingTheRouterReads(t *testing.T) {
	skip := map[string]string{
		"Snapshot.target":    "the router is already named on the Router",
		"Snapshot.taken_at":  "not useful to the model",
		"Network.target":     "the router is already named on the Router",
		"Network.zone_name":  "Zone already names the zone",
		"Network.vlan":       "covered by Net.VLAN",
		"Client.vlan":        "derivable from the client's network",
		"Client.network":     "NetworkID is sent instead",
		"Client.parent_id":   "covered by SwitchID/APID",
		"Client.parent_port": "covered by SwitchPort",
		"Client.signal":      "radio detail the model does not plan with",
		"Client.band":        "radio detail the model does not plan with",
		"Client.channel":     "radio detail the model does not plan with",
		"Firewall.target":    "the router is already named on the Router",
		"Firewall.zones":     "sent as FirewallView.Zones",
	}
	// where each inventory field is expected to show up in the JSON the model gets
	snap := snapshotEverything()
	p := BuildPicture(Inputs{Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: snap}}})
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	r := generic["routers"].([]any)[0].(map[string]any)

	// Snapshot sections
	for k, want := range map[string]string{"devices": "devices", "links": "links", "clients": "clients", "networks": "networks",
		"loops": "loops", "firewall": "firewall", "wifi": "wifi"} {
		if _, ok := r[want]; !ok {
			t.Errorf("snapshot section %q (%s) is missing from what the assistant sees", k, want)
		}
	}
	for k := range jsonKeys(reflect.TypeOf(inventory.Snapshot{})) {
		switch k {
		case "devices", "links", "clients", "networks", "loops", "firewall", "wifi":
		default:
			if skip["Snapshot."+k] == "" {
				t.Errorf("Snapshot.%s is neither sent to the assistant nor listed as skipped", k)
			}
		}
	}

	// Network, Client and Firewall fields: each key must appear in the JSON, or be skipped.
	check := func(name string, typ reflect.Type, got map[string]any) {
		for k := range jsonKeys(typ) {
			if _, ok := got[k]; ok || skip[name+"."+k] != "" {
				continue
			}
			// the picture may use different names for the same fact
			alias := map[string]string{"Network.internet_access": "internet_access", "Network.dns": "dns", "Network.ssids": "ssids",
				"Network.zone": "firewall_zone", "Network.zone_source": "zone_source", "Network.id": "id", "Network.name": "name",
				"Network.purpose": "purpose", "Network.subnet": "subnet", "Network.isolated": "isolated",
				"Client.switch_mac": "switch_id", "Client.switch_port": "switch_port", "Client.ap_mac": "ap_id", "Client.network_id": "network_id",
				"Client.fixed_ip": "fixed_ip", "Client.ssid": "ssid", "Client.mac": "mac", "Client.name": "name", "Client.ip": "ip",
				"Client.vendor": "vendor", "Client.wired": "wired"}[name+"."+k]
			if _, ok := got[alias]; !ok {
				t.Errorf("%s.%s never reaches the assistant: send it or add it to the skip list with a reason", name, k)
			}
		}
	}
	check("Network", reflect.TypeOf(inventory.Network{}), r["networks"].([]any)[0].(map[string]any))
	check("Client", reflect.TypeOf(inventory.Client{}), r["clients"].([]any)[0].(map[string]any))
	fw := r["firewall"].(map[string]any)
	for k, want := range map[string]string{"mode": "mode", "zones": "zones", "rules": "rules", "forwards": "port_forwards", "groups": "objects", "routes": "static_routes", "notes": "notes"} {
		if _, ok := fw[want]; !ok {
			t.Errorf("Firewall.%s (%s) never reaches the assistant", k, want)
		}
	}
	for k := range jsonKeys(reflect.TypeOf(inventory.Firewall{})) {
		switch k {
		case "mode", "zones", "rules", "forwards", "groups", "routes", "notes":
		default:
			if skip["Firewall."+k] == "" {
				t.Errorf("Firewall.%s is neither sent nor skipped", k)
			}
		}
	}
}

// snapshotEverything fills every section of a snapshot with one recognisable value.
func snapshotEverything() *inventory.Snapshot {
	return &inventory.Snapshot{
		Target: "r",
		Devices: []inventory.Device{{ID: "sw1", Name: "Core switch", Kind: inventory.KindSwitch, Model: "USW-24", IP: "10.0.0.2", Firmware: "7.1.2", Serial: "SERIAL-SECRET-123", Online: true, Managed: true,
			Ports: []inventory.Port{{Index: 1, Name: "Port 1", Up: true, Uplink: true, STP: "forwarding", NativeNetwork: "lan", TaggedNetworks: []string{"iot"}}}}},
		Links: []inventory.Link{{A: "gw", B: "sw1", Medium: "wired", Source: "uplink", Networks: []string{"lan"}}, {A: "sw1", B: "de:ad:00:00:00:09", Medium: "wired", Source: "client"}},
		Networks: []inventory.Network{{ID: "lan", Name: "Default", Purpose: "corporate", Subnet: "10.0.0.0/24", Zone: "internal", ZoneSource: "firewall", Isolated: true, InternetAccess: true, SSIDs: []string{"Office"},
			DNS: &inventory.NetworkDNS{DHCP: true, DHCPStart: "10.0.0.100", DHCPStop: "10.0.0.200", Servers: []string{"10.0.0.53"}, Domain: "corp.lan"}}},
		Clients: []inventory.Client{{MAC: "de:ad:00:00:00:09", Name: "laptop", Vendor: "Dell", IP: "10.0.0.50", FixedIP: "10.0.0.50", NetworkID: "lan", SSID: "Office", APMAC: "ap1", SwitchMAC: "sw1", SwitchPort: 7}},
		Loops:   []inventory.Loop{{ID: "l1", Severity: inventory.LoopCritical, Kind: inventory.LoopSelf, Summary: "Ports 3 and 4 are cabled together"}},
		Firewall: &inventory.Firewall{Mode: inventory.FirewallZones, Zones: []inventory.FirewallZone{{Name: "Internal", Key: "internal", Networks: []string{"lan"}}},
			Rules:    []inventory.FirewallRule{{Name: "Allow all", Enabled: true, Action: "allow"}},
			Forwards: []inventory.PortForward{{Name: "NAS", Enabled: true, Protocol: "TCP", ExternalPort: "5001", ForwardIP: "10.0.0.60", ForwardPort: "5001"}},
			Groups:   []inventory.FirewallGroup{{ID: "g1", Name: "Office IPs", Type: "address", Members: []string{"203.0.113.10"}}},
			Routes:   []inventory.StaticRoute{{ID: "r1", Name: "Lab", Enabled: true, Network: "10.99.0.0/24", Type: "nexthop", NextHop: "10.0.0.50"}},
			Notes:    []string{"policy list refused"}},
		WiFi: &inventory.WiFi{SSIDs: []inventory.SSID{{ID: "s1", Name: "Office", Enabled: true, Security: inventory.SecWPA2, NetworkID: "lan"}},
			Radios: []inventory.Radio{{DeviceID: "ap1", DeviceName: "Lobby AP", Band: "5", Channel: 36}}, Neighbors: []inventory.Neighbor{{BSSID: "aa:bb", Band: "5", Channel: 40}}},
	}
}

func TestPromptsCarryEveryNetworkSection(t *testing.T) {
	p := BuildPicture(Inputs{Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: snapshotEverything()}},
		DNS: []DNSServer{{ID: 7, Name: "ns1", Kind: "powerdns", Zones: []string{"corp.lan."}}}})
	plan := &Plan{Goal: "tidy up"}
	prompt, err := Prompt(p, Baseline(p), "tidy up")
	if err != nil {
		t.Fatal(err)
	}
	chat, err := ChatPrompt(p, plan, "what rules are there?")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Core switch", "USW-24", "7.1.2", // devices
		`"stp":"forwarding"`, `"tagged_networks":["iot"]`, // ports and VLANs
		`"medium":"wired"`, "uplink", // links
		"Ports 3 and 4 are cabled together",                           // loops
		"Allow all", "NAS", "policy list refused", `"key":"internal"`, // firewall
		`"dhcp_start":"10.0.0.100"`, `"domain":"corp.lan"`, "10.0.0.53", // DHCP/DNS
		"Office", "wpa2", "Lobby AP", "aa:bb", // wifi
		"10.0.0.50", `"switch_port":7`, `"ap_id":"ap1"`, // clients
		"corp.lan.", "powerdns", // DNS servers
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("plan prompt is missing %q", want)
		}
		if !strings.Contains(chat, want) {
			t.Errorf("chat prompt is missing %q", want)
		}
	}
}

func TestPictureNeverSendsSecrets(t *testing.T) {
	p := BuildPicture(Inputs{Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: snapshotEverything()}}})
	raw, _ := json.Marshal(p)
	for _, secret := range []string{"SERIAL-SECRET-123", "passphrase\":\"", "password", "taken_at"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("picture leaks %q", secret)
		}
	}
}

func TestPictureLeavesOutClientLinks(t *testing.T) {
	p := BuildPicture(Inputs{Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: snapshotEverything()}}})
	if ls := p.Routers[0].Links; len(ls) != 1 || ls[0].Source != "uplink" {
		t.Fatalf("links: %+v", ls)
	}
}

func TestPictureCapsSayWhatWasCut(t *testing.T) {
	snap := &inventory.Snapshot{WiFi: &inventory.WiFi{}, Firewall: &inventory.Firewall{}}
	for i := 0; i < maxDevices+5; i++ {
		snap.Devices = append(snap.Devices, inventory.Device{ID: fmt.Sprint("d", i)})
	}
	for i := 0; i < maxLinks+7; i++ {
		snap.Links = append(snap.Links, inventory.Link{A: "a", B: fmt.Sprint(i), Source: "uplink"})
	}
	for i := 0; i < maxLoops+3; i++ {
		snap.Loops = append(snap.Loops, inventory.Loop{ID: fmt.Sprint(i)})
	}
	for i := 0; i < maxNeighbors+9; i++ {
		snap.WiFi.Neighbors = append(snap.WiFi.Neighbors, inventory.Neighbor{BSSID: fmt.Sprint(i)})
	}
	for i := 0; i < maxFirewallRules+11; i++ {
		snap.Firewall.Rules = append(snap.Firewall.Rules, inventory.FirewallRule{Name: fmt.Sprint(i)})
	}
	r := BuildPicture(Inputs{Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: snap}}}).Routers[0]
	if len(r.Devices) != maxDevices || r.DevicesOmitted != 5 ||
		len(r.Links) != maxLinks || r.LinksOmitted != 7 ||
		len(r.Loops) != maxLoops ||
		len(r.WiFi.Neighbors) != maxNeighbors || r.WiFi.NeighborsOmitted != 9 ||
		len(r.Firewall.Rules) != maxFirewallRules || r.Firewall.RulesOmitted != 11 {
		t.Fatalf("caps: dev %d/%d links %d/%d loops %d nbrs %d/%d rules %d/%d", len(r.Devices), r.DevicesOmitted, len(r.Links), r.LinksOmitted,
			len(r.Loops), len(r.WiFi.Neighbors), r.WiFi.NeighborsOmitted, len(r.Firewall.Rules), r.Firewall.RulesOmitted)
	}
}

func TestPictureHandlesMissingData(t *testing.T) {
	// a router that was never read, one whose driver reports nothing, and no routers at all
	for name, in := range map[string]Inputs{
		"empty":      {},
		"no read":    {Routers: []RouterInput{{ID: 1, Name: "r"}}},
		"bare read":  {Routers: []RouterInput{{ID: 1, Name: "r", Snapshot: &inventory.Snapshot{}}}},
		"dns failed": {DNS: []DNSServer{{ID: 1, Name: "ns", Error: "refused"}}},
	} {
		p := BuildPicture(in)
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(raw), `"routers":null`) || strings.Contains(string(raw), `"dns_servers":null`) {
			t.Errorf("%s: null lists confuse the model: %s", name, raw)
		}
		if _, err := Prompt(p, Baseline(p), ""); err != nil {
			t.Errorf("%s: prompt: %v", name, err)
		}
	}
}

func TestPictureIsDeterministic(t *testing.T) {
	in := office()
	a, _ := json.Marshal(BuildPicture(in))
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(BuildPicture(in))
		if string(a) != string(b) {
			t.Fatal("the picture changes between builds of the same input")
		}
	}
}

func TestPictureIoTAndForwardsStillMerge(t *testing.T) {
	p := BuildPicture(office())
	var nas, cam *Client
	for i := range p.Routers[0].Clients {
		switch c := &p.Routers[0].Clients[i]; c.Name {
		case "nas":
			nas = c
		case "lobby-cam":
			cam = c
		}
	}
	if nas == nil || len(nas.Forwards) != 1 || nas.Forwards[0] != "tcp 5001" {
		t.Fatalf("nas: %+v", nas)
	}
	if cam == nil || cam.IoTType == "" || cam.SwitchPort != 3 {
		t.Fatalf("cam: %+v", cam)
	}
	if got := p.Domain; got != "corp.lan." {
		t.Fatalf("domain %q", got)
	}
	if !strings.Contains(p.Size(), "devices") {
		t.Fatal(p.Size())
	}
}

func TestGuessDomain(t *testing.T) {
	for _, tc := range []struct {
		zones []string
		want  string
	}{
		{nil, "lan."},
		{[]string{"1.168.192.in-addr.arpa."}, "lan."},
		{[]string{"example.com.", "home.lan."}, "home.lan."}, // internal names win a tie,
		{[]string{"a.b.lan.", "lan."}, "lan."},
	} {
		if got := guessDomain([]DNSServer{{Zones: tc.zones}}); got != tc.want {
			t.Errorf("%v: got %q want %q", tc.zones, got, tc.want)
		}
	}
}

func TestPictureViewHelpers(t *testing.T) {
	if got := nonNil[int](nil); got == nil || len(got) != 0 {
		t.Error("nonNil(nil) must be an empty slice")
	}
	if got := nonNil([]int{1}); len(got) != 1 {
		t.Error("nonNil keeps values")
	}
	if buildWiFiView(nil) != nil || buildFirewallView(nil) != nil {
		t.Error("nil in, nil out")
	}
	w := &inventory.WiFi{Neighbors: make([]inventory.Neighbor, maxNeighbors+5)}
	v := buildWiFiView(w)
	if len(v.Neighbors) != maxNeighbors || v.NeighborsOmitted != 5 || v.SSIDs == nil || v.Radios == nil {
		t.Errorf("wifi view = %+v", v)
	}
	ds, omitted := buildDevices(make([]inventory.Device, maxDevices+3))
	if len(ds) != maxDevices || omitted != 3 {
		t.Errorf("devices %d omitted %d", len(ds), omitted)
	}
	if ds, omitted := buildDevices(nil); len(ds) != 0 || omitted != 0 {
		t.Error("no devices")
	}
}

func TestFWEndAndInternalTLD(t *testing.T) {
	if got := fwEnd(inventory.FirewallEndpoint{Zone: "IoT", Match: "Any", Port: "443"}); got != "IoT Any port 443" {
		t.Errorf("fwEnd = %q", got)
	}
	if got := fwEnd(inventory.FirewallEndpoint{Zone: "LAN", Match: "10.0.0.5", Negate: true}); got != "not LAN 10.0.0.5" {
		t.Errorf("fwEnd negated = %q", got)
	}
	for z, want := range map[string]bool{"home.lan.": true, "lan.": true, "x.home.arpa.": true, "corp.": true, "example.com.": false, "mylan.": false} {
		if got := internalTLD(z); got != want {
			t.Errorf("internalTLD(%q) = %v, want %v", z, got, want)
		}
	}
}
