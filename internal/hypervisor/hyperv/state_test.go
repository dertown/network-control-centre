package hyperv

import (
	"testing"

	hv "github.com/dertown/network-control-centre/internal/hypervisor"
)

func TestState(t *testing.T) {
	for in, want := range map[string]string{"Running": hv.StateRunning, "Off": hv.StateStopped, "Saved": hv.StateSuspended, "Paused": hv.StateSuspended, "Weird": hv.StateUnknown} {
		if state(in) != want {
			t.Errorf("state(%q) != %q", in, want)
		}
	}
}
