package storage

import "testing"

func TestHealthRankAndWorse(t *testing.T) {
	if !(rank(HealthCritical) > rank(HealthWarning) && rank(HealthWarning) > rank(HealthUnknown) && rank(HealthUnknown) > rank(HealthGood)) {
		t.Fatal("rank order")
	}
	if worse(HealthGood, HealthWarning) != HealthWarning || worse(HealthCritical, HealthWarning) != HealthCritical {
		t.Fatal("worse")
	}
	if worse(HealthGood, HealthUnknown) != HealthGood {
		t.Fatal("unknown must not replace a known value")
	}
}

func TestFirstAndDigit(t *testing.T) {
	if first("", "  ", "x", "y") != "x" || first() != "" {
		t.Fatal("first")
	}
	if !isDigit('7') || isDigit('a') {
		t.Fatal("isDigit")
	}
}
