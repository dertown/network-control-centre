package dhcp

import (
	"context"
	"slices"
	"testing"
)

// stubProvider only knows its kind.
type stubProvider struct{ kind string }

func (s stubProvider) Kind() string { return s.kind }
func (stubProvider) Read(context.Context, Server, map[string]string) (*Inventory, error) {
	return &Inventory{}, nil
}

func TestRegistry(t *testing.T) {
	Register(stubProvider{"zz-dhcp"})
	Register(stubProvider{"aa-dhcp"})
	if p, err := Get("zz-dhcp"); err != nil || p.Kind() != "zz-dhcp" {
		t.Fatalf("Get = %v %v", p, err)
	}
	if _, err := Get("nope"); err == nil {
		t.Error("unknown kind must fail")
	}
	if k := Kinds(); !slices.IsSorted(k) || !slices.Contains(k, "aa-dhcp") {
		t.Errorf("Kinds = %v", k)
	}
}
