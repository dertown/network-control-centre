package assistant

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestFreeSubnetAndPrefixOf(t *testing.T) {
	existing := []inventory.Network{{Subnet: "192.168.30.0/24"}, {Subnet: "10.0.0.0/8"}, {Subnet: "bad"}}
	if got := freeSubnet(existing, 40); got != "192.168.40.1/24" {
		t.Errorf("free = %q", got)
	}
	if freeSubnet(existing, 30) != "" || freeSubnet(existing, 0) != "" || freeSubnet(existing, 255) != "" {
		t.Error("taken or out-of-range subnets give an empty answer")
	}
	if prefixOf("192.168.30.1/24") != "192.168.30.0/24" || prefixOf("nope") != "" {
		t.Error("prefixOf")
	}
}

func TestWordingHelpers(t *testing.T) {
	if isAre(1) != "is" || isAre(2) != "are" || isAre(0) != "are" {
		t.Error("isAre")
	}
	if plural(1) != "" || plural(2) != "s" {
		t.Error("plural")
	}
	if typeNoun("camera", 1) != "camera" || typeNoun("camera", 2) != "cameras" || typeNoun("gizmo", 1) != "gizmo" || typeNoun("gizmo", 3) != "gizmos" {
		t.Error("typeNoun")
	}
	got := countTypes(map[string]int{"camera": 3, "printer": 1, "gizmo": 3})
	if !strings.HasPrefix(got, "3 cameras, 3 gizmos") || !strings.Contains(got, "1 printer") {
		t.Errorf("countTypes = %q", got)
	}
}

func TestZoneHelpers(t *testing.T) {
	for z, ok := range map[string]bool{"home.lan": true, "a.b.c.": true, "lan": false, "bad name.lan": false, "-x.lan": false, strings.Repeat("a.", 130) + "lan": false} {
		if got := validZone(z) == nil; got != ok {
			t.Errorf("validZone(%q) valid = %v, want %v", z, got, ok)
		}
	}
	fw := &inventory.Firewall{Zones: []inventory.FirewallZone{{ID: "z1", Name: "IoT"}}}
	if zoneName(fw, "z1") != "IoT" || zoneName(fw, "zz") != "zz" {
		t.Error("zoneName")
	}
	if got := parentZone([]string{"lan.", "home.lan", "other.net."}, "pc.home.lan."); got != "home.lan." {
		t.Errorf("parentZone = %q", got)
	}
	if parentZone([]string{"home.lan."}, "home.lan.") != "" {
		t.Error("a zone is not its own parent")
	}
	p := &Picture{DNS: []DNSServer{{Zones: []string{"home.lan"}}}}
	if !zoneKnown(p, "home.lan.") || zoneKnown(p, "x.lan.") {
		t.Error("zoneKnown")
	}
}
