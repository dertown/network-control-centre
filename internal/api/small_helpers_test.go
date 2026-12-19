package api

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	hv "github.com/dertown/network-control-centre/internal/hypervisor"
)

func TestVMHelpers(t *testing.T) {
	if vmLabel("x", nil) != "vm/x" || vmLabel("x", &hv.VM{Target: "pve", Name: "web"}) != "vm/pve/web" {
		t.Fatal("vmLabel")
	}
	if errText(nil) != "ok" || errText(errors.New("boom")) != "failed: boom" {
		t.Fatal("errText")
	}
	tg := &core.Target{ID: 3, Name: "n", Kind: "k", Address: "a", Options: map[string]string{"o": "1"}}
	if h := hvTarget(tg); h.ID != 3 || h.Name != "n" || h.Options["o"] != "1" {
		t.Fatalf("%+v", h)
	}
	if d := devTarget(tg); d.Kind != "k" || d.Address != "a" {
		t.Fatalf("%+v", d)
	}
}

func TestVMFail(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.vmFail(rec, 409, errors.New("busy"))
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "busy") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestFixState(t *testing.T) {
	var f fixState
	id := f.put(&pendingFix{target: 1, created: time.Now()})
	if len(id) != 24 {
		t.Fatalf("id %q", id)
	}
	if p := f.take(id); p == nil || p.target != 1 {
		t.Fatal("take should return the plan")
	}
	if f.take(id) != nil {
		t.Fatal("a plan can be taken once")
	}
	old := f.put(&pendingFix{created: time.Now().Add(-time.Hour)})
	if f.take(old) != nil {
		t.Fatal("stale plans expire")
	}
	f.put(&pendingFix{created: time.Now().Add(-time.Hour)})
	f.put(&pendingFix{created: time.Now()})
	if len(f.plans) != 1 {
		t.Fatalf("stale plans should be pruned on put, have %d", len(f.plans))
	}
}

func TestFixKeys(t *testing.T) {
	k := fixKeys(map[string]string{"recursor_api_key": "r", "api_key": "a"})
	if len(k) != 2 || k[0] != "r" || k[1] != "a" {
		t.Fatalf("%v", k)
	}
}
