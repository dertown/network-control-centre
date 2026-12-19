package core

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestConfidenceBands(t *testing.T) {
	for score, want := range map[int]string{100: "high", 80: "high", 79: "medium", 50: "medium", 49: "low", 0: "low"} {
		if got := confidence(score); got != want {
			t.Errorf("confidence(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestVirtualOUIAndNormIP(t *testing.T) {
	if virtualOUI("bc:24:11:aa:bb:cc") != "Proxmox VE" || virtualOUI("00:0c:29:01:02:03") != "VMware" || virtualOUI("00:11:22:33:44:55") != "" {
		t.Error("virtualOUI")
	}
	for in, want := range map[string]string{"10.0.0.5": "10.0.0.5", " 10.0.0.5/24 ": "10.0.0.5", "::ffff:10.0.0.5": "10.0.0.5", "nope": "", "": ""} {
		if got := normIP(in); got != want {
			t.Errorf("normIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSmallStringHelpers(t *testing.T) {
	if s := set("a", "", "b"); len(s) != 2 || !s["a"] || !s["b"] {
		t.Errorf("set = %v", s)
	}
	if got := nonEmpty("", "x", "", "y"); len(got) != 2 || got[0] != "x" || got[1] != "y" {
		t.Errorf("nonEmpty = %v", got)
	}
	if firstNonEmptyStr("", "a", "b") != "a" || firstNonEmptyStr() != "" {
		t.Error("firstNonEmptyStr")
	}
}

func TestSwitchHint(t *testing.T) {
	if got := switchHint(inventory.Client{Name: "usw-garage", Vendor: "Ubiquiti Inc"}); got != "its name 'usw-garage' and its maker Ubiquiti Inc" {
		t.Errorf("hint = %q", got)
	}
	if got := switchHint(inventory.Client{Name: "laptop", Vendor: "Dell"}); got != "" {
		t.Errorf("hint for a laptop = %q", got)
	}
	if got := switchHint(inventory.Client{Name: "Switch-2"}); got == "" {
		t.Error("a name containing switch is a hint")
	}
}

func TestLLDPDetailAndRelatedEmpty(t *testing.T) {
	snaps := []inventory.Snapshot{{Devices: []inventory.Device{{ID: "d1", Detail: "PoE switch", Model: "US-8"}}}}
	if lldpDetail(snaps, "d1") != "PoE switch US-8" || lldpDetail(snaps, "zz") != "" {
		t.Error("lldpDetail")
	}
	if !(&Related{}).empty() || (&Related{VM: &RelVM{}}).empty() {
		t.Error("Related.empty")
	}
}
