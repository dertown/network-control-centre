package smb

import (
	"context"
	"errors"
	"testing"

	"github.com/dertown/network-control-centre/internal/storage"
)

func TestHostPort(t *testing.T) {
	for in, want := range map[string]string{"smb://nas": "nas:445", `\\fileserver\share`: "fileserver:445", "192.168.1.9": "192.168.1.9:445",
		"nas:4445": "nas:4445", "smb://nas:1445/share": "nas:1445"} {
		got, err := HostPort(in)
		if err != nil || got != want {
			t.Errorf("HostPort(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := HostPort(""); err == nil {
		t.Error("empty address accepted")
	}
}

func TestPluralAndShortErr(t *testing.T) {
	if plural(1) != "" || plural(0) != "s" || plural(2) != "s" {
		t.Error("plural")
	}
	if got := shortErr(errors.New("dial tcp: connect: connection refused")); got != "connection refused" {
		t.Errorf("shortErr = %q", got)
	}
	if got := shortErr(errors.New("plain")); got != "plain" {
		t.Errorf("shortErr plain = %q", got)
	}
}

func TestHostPortErrors(t *testing.T) {
	for _, in := range []string{"", "   ", "smb://"} {
		if _, err := HostPort(in); err == nil {
			t.Errorf("HostPort(%q) should fail", in)
		}
	}
}

// TestUnsupportedControls: an SMB server can only list shares and make folders.
func TestUnsupportedControls(t *testing.T) {
	var p Provider
	ctx := context.Background()
	if p.Power(ctx, storage.Target{}, nil, "x") == nil || p.CreateShare(ctx, storage.Target{}, nil, storage.ShareSpec{}) == nil ||
		p.CreateSnapshot(ctx, storage.Target{}, nil, "a", "b") == nil || p.DeleteSnapshot(ctx, storage.Target{}, nil, "a", "b") == nil {
		t.Error("unsupported operations must return an error")
	}
}
