package dhcp

import (
	"reflect"
	"testing"
	"time"
)

func TestFree(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	sc := Scope{ID: "s", Subnet: "10.0.0.0/24", Gateway: "10.0.0.10", Pools: []Range{{"10.0.0.10", "10.0.0.20"}},
		Exclusions: []Range{{"10.0.0.15", "10.0.0.16"}}}
	leases := []Lease{
		{IP: "10.0.0.11", Scope: "s"},
		{IP: "10.0.0.12", Scope: "s", Reservation: true},
		{IP: "10.0.0.13", Scope: "s", Expires: &past}, // expired: free again
		{IP: "10.0.0.14", Scope: "other"},             // another scope's lease
	}
	free, u := Free(sc, leases, map[string]bool{"10.0.0.17": true}, 3)
	if !reflect.DeepEqual(free, []string{"10.0.0.13", "10.0.0.14", "10.0.0.18"}) {
		t.Fatalf("free %v", free)
	}
	// 11 addresses, less the gateway and two excluded = 8: 1 leased, 1 reserved, 1 seen, 5 free
	if u != (Usage{Size: 8, Leased: 1, Reserved: 1, Seen: 1, Free: 5}) {
		t.Fatalf("usage %+v", u)
	}
}

func TestPoolRange(t *testing.T) {
	for in, want := range map[string]Range{
		"10.0.0.10 - 10.0.0.200": {"10.0.0.10", "10.0.0.200"},
		"10.0.0.0/25":            {"10.0.0.0", "10.0.0.127"},
	} {
		if got, err := PoolRange(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := PoolRange("10.0.0.20 - 10.0.0.1"); err == nil {
		t.Error("backwards range accepted")
	}
	if r, ok := SubnetRange("192.168.1.0/24"); !ok || r != (Range{"192.168.1.1", "192.168.1.254"}) {
		t.Errorf("subnet range %v", r)
	}
}

func TestPlan(t *testing.T) {
	inv := &Inventory{Leases: []Lease{{IP: "10.0.0.11", MAC: "aa"}, {IP: "10.0.0.12", MAC: "bb", Reservation: true}}}
	if ls, err := Plan(inv, []string{"10.0.0.11", "10.0.0.11"}); err != nil || len(ls) != 1 {
		t.Fatalf("plan %v %v", ls, err)
	}
	if _, err := Plan(inv, []string{"10.0.0.12"}); err == nil {
		t.Fatal("reservation released")
	}
	if _, err := Plan(inv, []string{"10.0.0.99"}); err == nil {
		t.Fatal("unknown lease released")
	}
	if NormMAC("AA-BB-CC-DD-EE-FF") != "aa:bb:cc:dd:ee:ff" || NormMAC("aabbccddeeff") != "aa:bb:cc:dd:ee:ff" {
		t.Fatal("NormMAC")
	}
}
