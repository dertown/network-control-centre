package drivers_test

import (
	"context"
	"slices"
	"testing"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/vault"
)

// fake is a driver that only knows its kind.
type fake struct{ kind string }

func (f fake) Kind() string { return f.kind }
func (f fake) Collect(context.Context, drivers.Target, vault.Secret) (*drivers.Result, error) {
	return &drivers.Result{}, nil
}
func (f fake) Test(context.Context, drivers.Target, vault.Secret) (*drivers.Result, error) {
	return &drivers.Result{}, nil
}

func TestRegistry(t *testing.T) {
	drivers.Register(fake{"zz-fake"})
	drivers.Register(fake{"aa-fake"})
	d, err := drivers.Get("zz-fake")
	if err != nil || d.Kind() != "zz-fake" {
		t.Fatalf("Get = %v, %v", d, err)
	}
	if _, err := drivers.Get("missing"); err == nil {
		t.Error("unknown kind must fail")
	}
	kinds := drivers.Kinds()
	if !slices.IsSorted(kinds) || !slices.Contains(kinds, "aa-fake") || !slices.Contains(kinds, "zz-fake") {
		t.Errorf("Kinds = %v, want sorted and containing both fakes", kinds)
	}
}
