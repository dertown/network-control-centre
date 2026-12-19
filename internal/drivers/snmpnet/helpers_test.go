package snmpnet

import (
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestStrAndNum(t *testing.T) {
	if str(gosnmp.SnmpPDU{Value: []byte(" sw1\x00")}) != "sw1" || str(gosnmp.SnmpPDU{Value: " x "}) != "x" || str(gosnmp.SnmpPDU{}) != "" || str(gosnmp.SnmpPDU{Value: 12}) != "12" {
		t.Error("str")
	}
	if num(gosnmp.SnmpPDU{Value: 7}) != 7 || num(gosnmp.SnmpPDU{Value: uint(9)}) != 9 || num(gosnmp.SnmpPDU{}) != 0 || num(gosnmp.SnmpPDU{Value: []byte("5")}) != 0 {
		t.Error("num")
	}
}

func TestMakerFromOIDTable(t *testing.T) {
	for in, want := range map[string]string{".1.3.6.1.4.1.9.1.1208": "Cisco", "1.3.6.1.4.1.14988.1": "MikroTik", "1.3.6.1.4.1.99999.1": "", "1.3.6.1.2.1.1": ""} {
		if got := makerFromOID(in); got != want {
			t.Errorf("makerFromOID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	if speedOf(nil) != 0 {
		t.Error("speedOf(nil)")
	}
	if firstNonEmpty(" ", "a", "b") != "a" || firstNonEmpty() != "" {
		t.Error("firstNonEmpty")
	}
	for in, want := range map[string]string{"192.168.1.2": "192.168.1.2", "192.168.1.2:161": "192.168.1.2", "snmp://sw.lan:161": "sw.lan", " sw ": "sw", "[fe80::1]:161": "[fe80::1]:161"} {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q, want %q", in, got, want)
		}
	}
	if len(vendors) == 0 {
		t.Fatal("no vendors")
	}
	if v, ok := entryFor(vendors[0].id); !ok || v.id != vendors[0].id {
		t.Error("entryFor known")
	}
	if _, ok := entryFor("nope"); ok {
		t.Error("entryFor unknown")
	}
}
