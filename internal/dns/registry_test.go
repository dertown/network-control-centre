package dns

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// stub is a provider with a configurable ListZones and no extra capabilities.
type stub struct {
	kind string
	err  error
}

func (s stub) Kind() string { return s.kind }
func (s stub) ListZones(context.Context, Server, map[string]string) ([]Zone, error) {
	return nil, s.err
}
func (stub) ListRecords(context.Context, Server, map[string]string, string) ([]RRSet, error) {
	return nil, nil
}
func (stub) Apply(context.Context, Server, map[string]string, string, []Change) error { return nil }

// checking adds a Checker that records that it was used.
type checking struct {
	stub
	called *bool
}

func (c checking) Check(context.Context, Server, map[string]string) error {
	*c.called = true
	return nil
}

func TestRegistry(t *testing.T) {
	Register(stub{kind: "zz-stub"})
	Register(stub{kind: "aa-stub"})
	if p, err := Get("zz-stub"); err != nil || p.Kind() != "zz-stub" {
		t.Fatalf("Get = %v %v", p, err)
	}
	if _, err := Get("nope"); err == nil {
		t.Error("unknown kind must fail")
	}
	if k := Kinds(); !slices.IsSorted(k) || !slices.Contains(k, "aa-stub") {
		t.Errorf("Kinds = %v", k)
	}
}

// TestCheck covers both paths of Check: a provider's own Checker, and the ListZones fallback.
func TestCheck(t *testing.T) {
	called := false
	if err := Check(context.Background(), checking{stub{kind: "c"}, &called}, Server{}, nil); err != nil || !called {
		t.Errorf("Checker not used: called=%v err=%v", called, err)
	}
	boom := errors.New("boom")
	if err := Check(context.Background(), stub{kind: "s", err: boom}, Server{}, nil); !errors.Is(err, boom) {
		t.Errorf("fallback should list zones and return its error, got %v", err)
	}
	if err := Check(context.Background(), stub{kind: "s"}, Server{}, nil); err != nil {
		t.Error(err)
	}
}
