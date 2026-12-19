package fwplan

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestTextHelpers(t *testing.T) {
	if joinAddr("", "80") != "" || joinAddr("10.0.0.1", "80") != "10.0.0.1:80" {
		t.Fatal("joinAddr")
	}
	if onOffIf(false, true) != "" || onOffIf(true, true) != "on" || onOffIf(true, false) != "off" {
		t.Fatal("onOffIf")
	}
	if orAny("") != "any" || orAny("x") != "x" {
		t.Fatal("orAny")
	}
	if routeText(inventory.StaticRoute{Network: "10.9.0.0/24", Type: "blackhole"}) != "10.9.0.0/24 blackhole (drop)" ||
		routeText(inventory.StaticRoute{Network: "10.9.0.0/24", NextHop: "10.0.0.1"}) != "10.9.0.0/24 via 10.0.0.1" {
		t.Fatal("routeText")
	}
}
