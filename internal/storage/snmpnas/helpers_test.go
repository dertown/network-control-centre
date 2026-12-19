package snmpnas

import (
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestStrAndNum(t *testing.T) {
	cases := []struct {
		pdu gosnmp.SnmpPDU
		str string
		num float64
	}{
		{gosnmp.SnmpPDU{Value: []byte(" Model X\x00\x00")}, "Model X", 0},
		{gosnmp.SnmpPDU{Value: "  41 C "}, "41 C", 41},
		{gosnmp.SnmpPDU{Value: []byte("12.5%")}, "12.5%", 12.5},
		{gosnmp.SnmpPDU{Value: 7}, "7", 7},
		{gosnmp.SnmpPDU{Value: uint(9)}, "9", 9},
		{gosnmp.SnmpPDU{Value: nil}, "", 0},
	}
	for i, c := range cases {
		if got := str(c.pdu); got != c.str {
			t.Errorf("case %d: str = %q, want %q", i, got, c.str)
		}
		if got := num(c.pdu); got != c.num {
			t.Errorf("case %d: num = %v, want %v", i, got, c.num)
		}
	}
	if oidStr(gosnmp.SnmpPDU{Value: ".1.3.6"}) != ".1.3.6" || oidStr(gosnmp.SnmpPDU{Value: 5}) != "5" {
		t.Error("oidStr")
	}
}

func TestLeadingFloat(t *testing.T) {
	for in, want := range map[string]float64{"3.5 GB": 3.5, "-2": -2, "  17": 17, "abc": 0, "": 0} {
		if got := leadingFloat(in); got != want {
			t.Errorf("leadingFloat(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	if firstLine("a\nb") != "a" || firstLine("  only ") != "only" {
		t.Error("firstLine")
	}
	if firstNonEmpty("", "  ", " x ", "y") != "x" || firstNonEmpty("") != "" {
		t.Error("firstNonEmpty")
	}
	for in, want := range map[string]string{
		"Linux TrueNAS-13": "TrueNAS", "Unraid 6.12": "Unraid", "Hardware: Windows Server": "Windows",
		"ASUSTOR ADM 4": "ASUSTOR", "Linux nas 5.10": "Linux", "Cisco IOS": "SNMP device",
	} {
		if got := vendorFromDescr(in); got != want {
			t.Errorf("vendorFromDescr(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[int]string{0: "Ready", -4: "Unknown", -6: "Invalid", -9: "Read/write error", -1: "Error -1", 3: ""} {
		if got := qnapDiskStatus(in); got != want {
			t.Errorf("qnapDiskStatus(%d) = %q, want %q", in, got, want)
		}
	}
	for _, d := range []string{"/proc", "/dev/shm", "tmpfs", "Physical memory", "Swap space", "/snap/core"} {
		if !skipMount(d) {
			t.Errorf("skipMount(%q) should be true", d)
		}
	}
	for _, d := range []string{"/", "/volume1", "/mnt/pool"} {
		if skipMount(d) {
			t.Errorf("skipMount(%q) should be false", d)
		}
	}
	for in, want := range map[string]string{"192.168.1.5": "192.168.1.5", "nas:161": "nas", "snmp://nas.lan:161": "nas.lan", " nas ": "nas"} {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}
