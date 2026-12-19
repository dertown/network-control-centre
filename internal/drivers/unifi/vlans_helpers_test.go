package unifi

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPermError(t *testing.T) {
	e := &permError{err: &authError{method: "PUT", path: "/rest/networkconf", code: 403}}
	if !errors.Is(e, ErrReadOnly) || !errors.Is(e, ErrUnauthorized) {
		t.Fatal("permError should match ErrReadOnly and ErrUnauthorized")
	}
	if !strings.Contains(e.Error(), "PUT /rest/networkconf (HTTP 403)") || !strings.Contains(e.Error(), "Site Admin") {
		t.Fatalf("message: %s", e.Error())
	}
	var ae *authError
	if !errors.As(e, &ae) || ae.code != 403 {
		t.Fatal("Unwrap should expose the auth error")
	}
	if !strings.Contains((&permError{err: errors.New("boom")}).Error(), "refused boom") {
		t.Fatal("plain error text missing")
	}
	if !strings.Contains((&permError{}).Error(), "refused the change") {
		t.Fatal("empty error text")
	}
}

func TestSmallMapHelpers(t *testing.T) {
	if !reflect.DeepEqual(withoutID([]string{"a", "b", "a", "c"}, "a"), []string{"b", "c"}) {
		t.Fatal("withoutID")
	}
	for _, v := range []any{float64(4), 4, json.Number("4")} {
		if portIdxOf(map[string]any{"port_idx": v}) != 4 {
			t.Fatalf("portIdxOf(%T)", v)
		}
	}
	if portIdxOf(map[string]any{}) != 0 || portIdxOf(map[string]any{"port_idx": "x"}) != 0 {
		t.Fatal("portIdxOf default")
	}
	src := map[string]any{"a": 1}
	cp := cloneMap(src)
	cp["a"] = 2
	if src["a"] != 1 {
		t.Fatal("cloneMap must copy")
	}
}

func TestWait(t *testing.T) {
	wait(context.Background(), 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	wait(ctx, time.Hour)
	if time.Since(start) > time.Second {
		t.Fatal("wait should return when cancelled")
	}
	wait(context.Background(), time.Millisecond)
}
