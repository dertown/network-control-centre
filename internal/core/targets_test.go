package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/store"
)

func newTargets(t *testing.T) (*Targets, *store.Store) {
	t.Helper()
	st, err := store.OpenPath(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Targets{DB: st.DB}, st
}

func TestTargetsCreateValidation(t *testing.T) {
	tg, _ := newTargets(t)
	ctx := context.Background()
	if err := tg.Create(ctx, &Target{Kind: "unifi", Category: CategoryDevice, Name: "bad name!"}); err == nil {
		t.Error("names with spaces or punctuation must be refused")
	}
	if err := tg.Create(ctx, &Target{Kind: "x", Category: "nonsense", Name: "ok"}); err == nil || !strings.Contains(err.Error(), "unknown category") {
		t.Errorf("unknown category: %v", err)
	}
	a := &Target{Kind: "unifi", Category: CategoryDevice, Name: "dup", Address: "x", Enabled: true}
	if err := tg.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	if a.SecretPath != "targets/device/dup" || a.ID == 0 {
		t.Errorf("created target = %+v", a)
	}
	if err := tg.Create(ctx, &Target{Kind: "unifi", Category: CategoryDevice, Name: "dup", Address: "y"}); err == nil {
		t.Error("names must be unique")
	}
}

func TestTargetsGetListUpdateDelete(t *testing.T) {
	tg, _ := newTargets(t)
	ctx := context.Background()
	for _, x := range []*Target{
		{Kind: "powerdns", Category: CategoryDNS, Name: "zdns", Address: "http://a", Enabled: true, Options: map[string]string{"k": "v"}},
		{Kind: "unifi", Category: CategoryDevice, Name: "adev", Address: "https://b", Enabled: true},
	} {
		if err := tg.Create(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	all, err := tg.List(ctx, "")
	if err != nil || len(all) != 2 || all[0].Name != "adev" {
		t.Fatalf("List sorted by name: %+v %v", all, err)
	}
	if dns, _ := tg.List(ctx, CategoryDNS); len(dns) != 1 || dns[0].Name != "zdns" {
		t.Errorf("List(dns) = %+v", dns)
	}
	if none, _ := tg.List(ctx, CategorySIEM); len(none) != 0 {
		t.Errorf("List(siem) = %+v", none)
	}

	got, err := tg.Get(ctx, all[1].ID)
	if err != nil || got.Options["k"] != "v" || got.LastPoll != nil {
		t.Fatalf("Get = %+v %v", got, err)
	}
	if _, err := tg.Get(ctx, 999); !errors.Is(err, ErrNoTarget) {
		t.Errorf("Get(unknown) = %v", err)
	}

	got.Address, got.Enabled = "http://new", false
	if err := tg.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if again, _ := tg.Get(ctx, got.ID); again.Address != "http://new" || again.Enabled {
		t.Errorf("after update = %+v", again)
	}

	// MergeOptions adds and overwrites keys but keeps the others
	if err := tg.MergeOptions(ctx, got.ID, map[string]string{"k": "v2", "n": "1"}); err != nil {
		t.Fatal(err)
	}
	if again, _ := tg.Get(ctx, got.ID); again.Options["k"] != "v2" || again.Options["n"] != "1" {
		t.Errorf("merged options = %v", again.Options)
	}
	if err := tg.MergeOptions(ctx, 999, nil); !errors.Is(err, ErrNoTarget) {
		t.Errorf("MergeOptions(unknown) = %v", err)
	}

	if err := tg.Delete(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Get(ctx, got.ID); !errors.Is(err, ErrNoTarget) {
		t.Error("deleted target still there")
	}
}

func TestTargetsRecordPoll(t *testing.T) {
	tg, _ := newTargets(t)
	ctx := context.Background()
	x := &Target{Kind: "unifi", Category: CategoryDevice, Name: "r", Enabled: true}
	_ = tg.Create(ctx, x)
	if err := tg.RecordPoll(ctx, x.ID, errors.New("timeout")); err != nil {
		t.Fatal(err)
	}
	got, _ := tg.Get(ctx, x.ID)
	if got.LastError != "timeout" || got.LastPoll == nil || time.Since(*got.LastPoll) > time.Minute {
		t.Errorf("after failed poll = %+v", got)
	}
	_ = tg.RecordPoll(ctx, x.ID, nil)
	if got, _ := tg.Get(ctx, x.ID); got.LastError != "" {
		t.Errorf("error should clear after a good poll: %q", got.LastError)
	}
}

func TestHub(t *testing.T) {
	h := NewHub()
	a, cancelA := h.Subscribe()
	b, cancelB := h.Subscribe()
	h.Publish("dns", map[string]int{"zones": 2})
	for _, ch := range []<-chan []byte{a, b} {
		select {
		case msg := <-ch:
			if !strings.Contains(string(msg), `"type":"dns"`) || !strings.Contains(string(msg), `"zones":2`) {
				t.Errorf("message = %s", msg)
			}
		case <-time.After(time.Second):
			t.Fatal("subscriber got nothing")
		}
	}
	cancelB()
	if _, open := <-b; open {
		t.Error("cancelled channel should be closed")
	}
	cancelB() // cancelling twice is harmless
	h.Publish("x", 1)
	if msg := <-a; !strings.Contains(string(msg), `"type":"x"`) {
		t.Errorf("remaining subscriber got %s", msg)
	}
	cancelA()

	// a slow subscriber drops events instead of blocking the publisher
	slow, cancelSlow := h.Subscribe()
	defer cancelSlow()
	for i := 0; i < 100; i++ {
		h.Publish("spam", i)
	}
	if len(slow) != 16 {
		t.Errorf("slow subscriber buffered %d events, want 16", len(slow))
	}
	// unmarshalable data is ignored
	h.Publish("bad", make(chan int))
}
