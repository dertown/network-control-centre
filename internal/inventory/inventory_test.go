package inventory_test

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestAppUsageTotal(t *testing.T) {
	if got := (inventory.AppUsage{DownBytes: 7, UpBytes: 5}).Total(); got != 12 {
		t.Errorf("Total = %d, want 12", got)
	}
}

func TestNormMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA-BB-CC-DD-EE-FF": "aa:bb:cc:dd:ee:ff",
		"aabb.ccdd.eeff":    "aa:bb:cc:dd:ee:ff",
		" AABBCCDDEEFF ":    "aa:bb:cc:dd:ee:ff",
	} {
		if got := inventory.NormMAC(in); got != want {
			t.Errorf("NormMAC(%q) = %q, want %q", in, got, want)
		}
	}
}
