package hyperv

import (
	"errors"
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

func TestColonsAndExplain(t *testing.T) {
	if colons("00155D0A0B0C") != "00:15:5D:0A:0B:0C" || colons("00:15:5D:0A:0B:0C") != "00:15:5D:0A:0B:0C" || colons("short") != "short" {
		t.Fatal("colons")
	}
	if explain(nil) != nil {
		t.Fatal("nil stays nil")
	}
	other := errors.New("access denied")
	if explain(other) != other {
		t.Fatal("other errors pass through")
	}
	if explain(errors.New("The term 'Get-VMHost' is not recognized as a cmdlet")) != errNotHyperV {
		t.Fatal("missing module should be explained")
	}
}
