package hypervisor_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/hypervisor"
)

type fake struct{ kind string }

func (f fake) Kind() string { return f.kind }
func (f fake) Collect(context.Context, hypervisor.Target, map[string]string) (*hypervisor.Result, error) {
	return &hypervisor.Result{}, nil
}

func TestRegistry(t *testing.T) {
	hypervisor.Register(fake{"b-fake"})
	hypervisor.Register(fake{"a-fake"})
	if p, err := hypervisor.Get("a-fake"); err != nil || p.Kind() != "a-fake" {
		t.Fatalf("Get = %v %v", p, err)
	}
	if _, err := hypervisor.Get("nope"); err == nil {
		t.Error("unknown kind must fail")
	}
	k := hypervisor.Kinds()
	if !slices.IsSorted(k) || !slices.Contains(k, "a-fake") {
		t.Errorf("Kinds = %v", k)
	}
}

func TestValidAction(t *testing.T) {
	for _, a := range []string{"start", "shutdown", "stop", "reboot"} {
		if !hypervisor.ValidAction(a) {
			t.Errorf("%s should be valid", a)
		}
	}
	for _, a := range []string{"", "Start", "pause"} {
		if hypervisor.ValidAction(a) {
			t.Errorf("%q should be invalid", a)
		}
	}
}

func ip(v int) *int       { return &v }
func sp(v string) *string { return &v }

func TestSettingsValidate(t *testing.T) {
	long := strings.Repeat("x", 8193)
	for name, tc := range map[string]struct {
		s    hypervisor.Settings
		want string // "" = valid
	}{
		"ok name":    {hypervisor.Settings{Name: sp("web")}, ""},
		"ok all":     {hypervisor.Settings{Name: sp("a"), CPUs: ip(4), MemoryMB: ip(2048), Notes: sp("n")}, ""},
		"empty name": {hypervisor.Settings{Name: sp("")}, "name must be"},
		"long name":  {hypervisor.Settings{Name: sp(strings.Repeat("x", 81))}, "name must be"},
		"zero cpus":  {hypervisor.Settings{CPUs: ip(0)}, "vCPUs"},
		"many cpus":  {hypervisor.Settings{CPUs: ip(513)}, "vCPUs"},
		"low mem":    {hypervisor.Settings{MemoryMB: ip(8)}, "memory"},
		"long notes": {hypervisor.Settings{Notes: sp(long)}, "notes"},
		"empty":      {hypervisor.Settings{}, "nothing to change"},
	} {
		err := tc.s.Validate()
		if tc.want == "" && err != nil {
			t.Errorf("%s: unexpected %v", name, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestInventorySort(t *testing.T) {
	inv := &hypervisor.Inventory{
		VMs:   []hypervisor.VM{{Name: "b", Host: "h2"}, {Name: "z", Host: "h1"}, {Name: "a", Host: "h1"}},
		Hosts: []hypervisor.Host{{Name: "h2"}, {Name: "h1"}},
	}
	inv.Sort()
	got := inv.VMs[0].Name + inv.VMs[1].Name + inv.VMs[2].Name
	if got != "azb" || inv.Hosts[0].Name != "h1" {
		t.Errorf("VMs %s hosts %v", got, inv.Hosts)
	}
}
