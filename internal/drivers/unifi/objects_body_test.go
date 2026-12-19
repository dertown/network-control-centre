package unifi

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/drivers"
)

func TestGroupBody(t *testing.T) {
	o := groupBody(map[string]any{"_id": "x"}, drivers.FirewallGroupSpec{Name: "g", Type: "port", Members: []string{"80"}})
	if o["name"] != "g" || o["group_type"] != "port-group" || o["_id"] != "x" {
		t.Fatalf("%v", o)
	}
	if groupBody(map[string]any{}, drivers.FirewallGroupSpec{Type: "address"})["group_type"] != "address-group" {
		t.Fatal("address type")
	}
}

func TestRouteBody(t *testing.T) {
	o := routeBody(map[string]any{"static-route_nexthop": "old"}, drivers.StaticRouteSpec{Name: "r", Enabled: true, Network: "10.9.0.0/24", Type: "blackhole", Distance: 5})
	if o["static-route_type"] != "blackhole" || o["static-route_distance"] != 5 || o["type"] != "static-route" {
		t.Fatalf("%v", o)
	}
	if _, ok := o["static-route_nexthop"]; ok {
		t.Fatal("blackhole must drop the next hop")
	}
	o = routeBody(map[string]any{}, drivers.StaticRouteSpec{Type: "nexthop", NextHop: "10.0.0.1"})
	if o["static-route_type"] != "nexthop-route" || o["static-route_nexthop"] != "10.0.0.1" {
		t.Fatalf("%v", o)
	}
}
