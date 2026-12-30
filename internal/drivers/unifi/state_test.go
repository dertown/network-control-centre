package unifi

import "testing"

func TestStateName(t *testing.T) {
	for n, want := range map[int]string{1: "", 0: "disconnected", 11: "isolated", 99: "state 99"} {
		if got := stateName(n); got != want {
			t.Errorf("stateName(%d) = %q, want %q", n, got, want)
		}
	}
	if integrationState("ONLINE") != "" || integrationState("GETTING_READY") != "getting ready" {
		t.Error("integrationState")
	}
}
