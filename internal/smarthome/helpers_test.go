package smarthome

import "testing"

func TestNumAndHasEntities(t *testing.T) {
	if num(1.50) != "1.5" || num(4) != "4" {
		t.Fatal("num")
	}
	inv := &Inventory{Entities: []Entity{{Device: "d1"}}}
	if !hasEntities(inv, "d1") || hasEntities(inv, "d2") {
		t.Fatal("hasEntities")
	}
}
