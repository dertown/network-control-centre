package proxmox

import (
	"encoding/json"
	"errors"
	"testing"

	hv "github.com/dertown/network-control-centre/internal/hypervisor"
)

func TestStateMapping(t *testing.T) {
	for in, want := range map[string]string{"running": hv.StateRunning, "stopped": hv.StateStopped, "paused": hv.StateSuspended,
		"suspended": hv.StateSuspended, "weird": hv.StateUnknown, "": hv.StateUnknown} {
		if got := state(in); got != want {
			t.Errorf("state(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOSName(t *testing.T) {
	for _, tc := range []struct{ typ, os, want string }{
		{"lxc", "", "Linux container"}, {"lxc", "debian", "Debian container"},
		{"qemu", "l26", "Linux"}, {"qemu", "win11", "Windows 11 / Server 2022+"}, {"qemu", "mystery", "mystery"},
	} {
		if got := osName(tc.typ, tc.os); got != tc.want {
			t.Errorf("osName(%q,%q) = %q, want %q", tc.typ, tc.os, got, tc.want)
		}
	}
}

func TestAgentEnabled(t *testing.T) {
	for in, want := range map[string]bool{"1": true, "enabled=1": true, "enabled=true,fstrim_cloned_disks=1": true, "0": false, "": false, "enabled=0": false} {
		if got := agentEnabled(in); got != want {
			t.Errorf("agentEnabled(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHTTPErrorAnd403(t *testing.T) {
	e := &httpError{path: "/nodes", code: 403, msg: "Permission check failed"}
	if e.Error() != "proxmox: /nodes: HTTP 403: Permission check failed" || (&httpError{path: "/x", code: 500}).Error() != "proxmox: /x: HTTP 500" {
		t.Errorf("Error() = %q", e.Error())
	}
	if !is403(e) || is403(&httpError{code: 500}) || is403(errors.New("x")) {
		t.Error("is403")
	}
}

func TestNumUnmarshal(t *testing.T) {
	var v struct {
		A, B, C, D num
	}
	if err := json.Unmarshal([]byte(`{"A": 5, "B": "2.5", "C": null, "D": "junk"}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.A != 5 || v.B != 2.5 || v.C != 0 || v.D != 0 {
		t.Errorf("num = %+v", v)
	}
}
