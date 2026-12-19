package iot

import (
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	rules := []rule{{typ: "camera", words: []string{"cam", "doorbell"}}, {typ: "printer", words: []string{"print"}}}
	if match(rules, "") != "" || match(rules, "doorbell-front") != "camera" || match(rules, "printer-1") != "printer" || match(rules, "laptop") != "" {
		t.Fatal("match")
	}
}

func TestPatchSets(t *testing.T) {
	long := strings.Repeat("x", 500)
	label, owner := "  Hall cam ", long
	yes := true
	cols := map[string]any{}
	for _, s := range (Patch{Label: &label, Owner: &owner, Ignored: &yes}).sets() {
		cols[s.col] = s.val
	}
	if cols["label"] != "Hall cam" || len(cols["owner"].(string)) != 120 || cols["ignored"] != true {
		t.Fatalf("%v", cols)
	}
	if _, ok := cols["site"]; ok {
		t.Fatal("unset fields must not be changed")
	}
	if len((Patch{}).sets()) != 0 {
		t.Fatal("empty patch")
	}
}
