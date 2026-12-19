package assistant

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestFindNamed(t *testing.T) {
	items := []string{"Alpha", "beta", "BETA"}
	id := func(s string) string { return s }
	if got, err := findNamed(items, " alpha ", id); err != nil || *got != "Alpha" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := findNamed(items, "beta", id); err == nil {
		t.Fatal("ambiguous names must fail")
	}
	if _, err := findNamed(items, "gamma", id); err == nil {
		t.Fatal("unknown names must fail")
	}
}

func TestZoneAndGroupByName(t *testing.T) {
	fw := &inventory.Firewall{
		Zones:  []inventory.FirewallZone{{ID: "z1", Name: "Internal"}},
		Groups: []inventory.FirewallGroup{{ID: "g1", Name: "Web", Type: "port"}},
	}
	if id, err := zoneByName(fw, "internal "); err != nil || id != "z1" {
		t.Fatal("zoneByName")
	}
	if _, err := zoneByName(fw, "dmz"); err == nil {
		t.Fatal("unknown zone")
	}
	if id, err := groupByName(fw, "web", "port"); err != nil || id != "g1" {
		t.Fatal("groupByName")
	}
	if _, err := groupByName(fw, "web", "address"); err == nil {
		t.Fatal("wrong type must fail")
	}
	if *strp("x") != "x" {
		t.Fatal("strp")
	}
}

func TestCapabilityFor(t *testing.T) {
	r := &Router{CanForward: true}
	if ok, what := capabilityFor(r, "port_forward_add"); !ok || what != "port forwards" {
		t.Fatal("forward")
	}
	if ok, what := capabilityFor(r, "object_add"); ok || what != "address and port objects" {
		t.Fatal("object")
	}
	if _, what := capabilityFor(r, "route_add"); what != "static routes" {
		t.Fatal("route")
	}
	if _, what := capabilityFor(r, "rule_add"); what != "firewall rules" {
		t.Fatal("rule")
	}
}

func TestPictureLookups(t *testing.T) {
	p := &Picture{DNS: []DNSServer{{ID: 4, Name: "pdns"}}}
	if p.dnsServer(4) == nil || p.dnsServer(9) != nil {
		t.Fatal("dnsServer")
	}
	r := &Router{Clients: []Client{{MAC: "aa"}}}
	if r.client("aa") == nil || r.client("bb") != nil {
		t.Fatal("client")
	}
}
