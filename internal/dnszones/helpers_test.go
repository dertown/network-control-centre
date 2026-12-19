package dnszones

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestIsGuest(t *testing.T) {
	if !isGuest(inventory.Network{Purpose: "guest"}) || !isGuest(inventory.Network{Zone: "hotspot"}) || isGuest(inventory.Network{Purpose: "corporate"}) {
		t.Fatal("isGuest")
	}
}

func TestFinish(t *testing.T) {
	r := &Row{}
	finish(r)
	if r.Status != StatusPass {
		t.Fatalf("no issues should pass, got %s", r.Status)
	}
	r = &Row{Issues: []Issue{{Severity: StatusWarn}, {Severity: StatusFail}, {Severity: StatusUnknown}}}
	finish(r)
	if r.Status != StatusFail {
		t.Fatalf("worst severity should win, got %s", r.Status)
	}
	r = &Row{Status: StatusSkip, Issues: []Issue{{Severity: StatusFail}}}
	finish(r)
	if r.Status != StatusSkip {
		t.Fatal("an existing status is kept")
	}
}

func TestSummaryEmptyStates(t *testing.T) {
	if s := summary(Report{}, nil); s == "" {
		t.Fatal("no routers message expected")
	}
	if s := summary(Report{Rows: []Row{{}}}, nil); s == "" {
		t.Fatal("no DNS servers message expected")
	}
}
