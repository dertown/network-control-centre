package core

import (
	"errors"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/siem"
)

func TestWiFiTextHelpers(t *testing.T) {
	nets := []inventory.Network{{ID: "a", Name: "Main"}, {ID: "b", Name: "IoT", VLAN: 20}}
	if netByID(nets, "b").Name != "IoT" || netByID(nets, "z") != nil {
		t.Fatal("netByID")
	}
	if orNet("") != "your network" || orNet("x") != "x" {
		t.Fatal("orNet")
	}
	if joinAnd(nil) != "" || joinAnd([]string{"a"}) != "a" || joinAnd([]string{"a", "b"}) != "a and b" || joinAnd([]string{"a", "b", "c"}) != "a, b and c" {
		t.Fatal("joinAnd")
	}
	if netLabel(nil) != "unknown" || netLabel(&nets[0]) != "Main (untagged)" || netLabel(&nets[1]) != "IoT (VLAN 20)" {
		t.Fatal("netLabel")
	}
	if onOff(true) != "on" || onOff(false) != "off" {
		t.Fatal("onOff")
	}
	if bandList(nil) != "none" || bandList([]string{"2.4", "5"}) != "2.4, 5 GHz" {
		t.Fatal("bandList")
	}
}

func TestAuditMessage(t *testing.T) {
	cases := map[string]siem.Event{
		"Failed NCC sign-in as someone": {Type: "login.failed"},
		"derek: target.add on udr7":     {Actor: "derek", Type: "target.add", Target: "udr7"},
		"derek: vault.unseal":           {Actor: "derek", Type: "vault.unseal", Target: "ncc"},
	}
	for want, e := range cases {
		if got := auditMessage(e); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestSIEMBackoff(t *testing.T) {
	f := &SIEMForwarder{}
	if !f.due(1) {
		t.Fatal("new target is due")
	}
	f.result(1, errors.New("down"))
	if f.due(1) {
		t.Fatal("should back off after a failure")
	}
	if !f.due(2) {
		t.Fatal("other targets unaffected")
	}
	if d := time.Until(f.backoff[1].until); d < 5*time.Second || d > 11*time.Second {
		t.Fatalf("first backoff %v", d)
	}
	for i := 0; i < 10; i++ {
		f.result(1, errors.New("down"))
	}
	if d := time.Until(f.backoff[1].until); d > 5*time.Minute+time.Second {
		t.Fatalf("backoff should cap at 5 minutes, got %v", d)
	}
	f.result(1, nil)
	if !f.due(1) {
		t.Fatal("success clears the backoff")
	}
}
