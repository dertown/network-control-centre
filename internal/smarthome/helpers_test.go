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

func TestShownAndSourceLabel(t *testing.T) {
	if !Shown("light") || Shown("automation") || !ShownSensor("temperature") || ShownSensor("signal_strength") {
		t.Fatal("what is shown")
	}
	if SourceLabel("nest") != "Google Nest" || SourceLabel("my_new_thing") != "My new thing" || SourceLabel("") != "" {
		t.Fatal("SourceLabel")
	}
}

func TestInventoryApply(t *testing.T) {
	inv := &Inventory{Entities: []Entity{{ID: "light.a", Domain: "light", State: "off"}, {ID: "climate.b", Domain: "climate", State: "heat"}}}
	b := 40
	tt := 21.5
	inv.Apply([]Entity{{ID: "light.a", State: "on", Brightness: &b}, {ID: "climate.b", State: "cool", TargetTemp: &tt, HVACAction: "cooling"}, {ID: "ghost", State: "on"}})
	a := inv.Entity("light.a")
	if a.State != "on" || a.Brightness == nil || *a.Brightness != 40 {
		t.Fatalf("%+v", a)
	}
	c := inv.Entity("climate.b")
	if c.State != "cool" || *c.TargetTemp != 21.5 || c.HVACAction != "cooling" {
		t.Fatalf("%+v", c)
	}
	if inv.Entity("ghost") != nil {
		t.Fatal("unknown entities are ignored")
	}
}
