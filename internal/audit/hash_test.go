package audit

import (
	"testing"
	"time"
)

func TestHashOfChains(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := hashOf("", ts, "derek", "login", "ncc", "{}")
	if len(a) != 64 || a != hashOf("", ts, "derek", "login", "ncc", "{}") {
		t.Fatal("hash should be 64 hex digits and repeatable")
	}
	if a == hashOf(a, ts, "derek", "login", "ncc", "{}") {
		t.Fatal("previous hash must change the result")
	}
	if hashOf("", ts, "ab", "c", "", "") == hashOf("", ts, "a", "bc", "", "") {
		t.Fatal("length prefixes must stop fields running together")
	}
}
