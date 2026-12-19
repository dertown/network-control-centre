package unifi

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/dertown/network-control-centre/internal/drivers"
)

func TestRawChannelAndFlexInt(t *testing.T) {
	var c struct{ A, B, C rawChannel }
	if err := json.Unmarshal([]byte(`{"A":36,"B":"auto","C":"11"}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.A.N != 36 || !c.B.Auto || c.C.N != 11 {
		t.Fatalf("%+v", c)
	}
	var f struct{ A, B, C, D flexInt }
	if err := json.Unmarshal([]byte(`{"A":5,"B":"7","C":"","D":"junk"}`), &f); err != nil {
		t.Fatal(err)
	}
	if f.A != 5 || f.B != 7 || f.C != 0 || f.D != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestV2Path(t *testing.T) {
	c := &client{site: "default"}
	if c.v2Path("x") != "/proxy/network/v2/api/site/default/x" {
		t.Fatal(c.v2Path("x"))
	}
	c.classic = true
	if c.v2Path("x") != "/v2/api/site/default/x" {
		t.Fatal(c.v2Path("x"))
	}
}

func TestApplyRuleChange(t *testing.T) {
	r := map[string]any{"name": "old", "keep": 1}
	name, proto, act, on := "new", "TCP", "BLOCK", true
	applyRuleChange(r, drivers.FirewallRuleChange{Name: &name, Protocol: &proto, Action: &act, Enabled: &on})
	want := map[string]any{"name": "new", "keep": 1, "protocol": "tcp", "action": "drop", "enabled": true}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("%v", r)
	}
}

func TestFirstLine(t *testing.T) {
	if firstLine("  one\r\ntwo ") != "one" || len(firstLine(string(make([]byte, 200))+"x")) > 80 {
		t.Fatal("firstLine")
	}
}
