package unifi

import (
	"testing"

	inv "github.com/dertown/network-control-centre/internal/inventory"
)

func TestDPIUsageAndSort(t *testing.T) {
	app := 7
	u := usage(rawDPIEntry{App: &app, Cat: 4, TxBytes: 100, RxBytes: 5})
	if u.App != 7 || u.DownBytes != 100 || u.UpBytes != 5 {
		t.Fatalf("usage: %+v", u)
	}
	c := usage(rawDPIEntry{Cat: 4, TxBytes: 1})
	if c.App != -1 || c.Name != c.Category {
		t.Fatalf("category row: %+v", c)
	}
	us := []inv.AppUsage{{Name: "a", DownBytes: 1}, {Name: "b", DownBytes: 5}, {Name: "c", DownBytes: 1}}
	sortUsage(us)
	if us[0].Name != "b" || us[1].Name != "a" || us[2].Name != "c" {
		t.Fatalf("order: %+v", us)
	}
}

func TestFirstNonZeroAndRows(t *testing.T) {
	if firstNonZero(0, 0, 3, 4) != 3 || firstNonZero() != 0 || firstNonZeroF(0, 2.5) != 2.5 {
		t.Fatal("firstNonZero")
	}
	r := rawClient{WiredRxBytes: 9, WiredTxRate: 8, RxRate: 7}
	if r.up() != 9 || r.downRate() != 8 || r.upRate() != 7 {
		t.Fatalf("raw client: %d %d %d", r.up(), r.downRate(), r.upRate())
	}
	if hasRows(nil) || hasRows([]rawStaDPI{{ByApp: []rawDPIEntry{{}}}}) {
		t.Fatal("hasRows should be false")
	}
	if !hasRows([]rawStaDPI{{ByApp: []rawDPIEntry{{RxBytes: 1}}}}) {
		t.Fatal("hasRows should be true")
	}
}
