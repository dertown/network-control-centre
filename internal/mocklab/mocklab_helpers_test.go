package mocklab

import "testing"

func TestClientBuilders(t *testing.T) {
	if itoa(42) != "42" {
		t.Fatal("itoa")
	}
	w := officeClient("m", "h", "o", "10.0.0.5", "net", 3, "ap:mac")
	if w["is_wired"] != false || w["ap_mac"] != "ap:mac" || w["essid"] != "Office" {
		t.Fatalf("wireless: %v", w)
	}
	e := officeClient("m", "h", "o", "10.0.0.5", "net", 3, "")
	if e["is_wired"] != true || e["sw_port"] != 3 {
		t.Fatalf("wired: %v", e)
	}
	l := labClient("m", "h", "", "10.0.0.6", "sw", 7)
	if _, has := l["oui"]; has || l["sw_mac"] != "sw" || l["sw_port"] != 7 {
		t.Fatalf("lab: %v", l)
	}
	if labClient("m", "h", "Acme", "i", "sw", 1)["oui"] != "Acme" {
		t.Fatal("oui")
	}
}
