package api

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dhcp"
)

func TestInPoolsAndIPLess(t *testing.T) {
	sc := dhcp.Scope{Pools: []dhcp.Range{{Start: "10.0.0.100", End: "10.0.0.200"}}}
	if !inPools(sc, "10.0.0.150") || !inPools(sc, "10.0.0.100") || inPools(sc, "10.0.0.201") || inPools(sc, "junk") {
		t.Fatal("inPools")
	}
	if !ipLess("10.0.0.2", "10.0.0.10") || ipLess("10.0.0.10", "10.0.0.2") || !ipLess("a", "b") {
		t.Fatal("ipLess")
	}
}

func TestFlowHelpers(t *testing.T) {
	if normAddr("10.0.0.1/24") != "10.0.0.1" || normAddr("::ffff:10.0.0.1") != "10.0.0.1" || normAddr("nope") != "" {
		t.Fatal("normAddr")
	}
	if firstLabel(" NAS.lan. ") != "nas" || firstLabel("single") != "single" {
		t.Fatal("firstLabel")
	}
	if !contains([]string{"a", "b"}, "b") || contains(nil, "a") {
		t.Fatal("contains")
	}
	if identityName(core.Node{}) != "" {
		t.Fatal("identityName")
	}
}
