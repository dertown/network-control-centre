package audit

import (
	"context"
	"testing"

	"github.com/dertown/network-control-centre/internal/store"
)

func TestChainDetectsTampering(t *testing.T) {
	st, _ := store.OpenPath(":memory:")
	l := New(st.DB)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := l.Record(ctx, "derek", "dns.apply", "dns/pdns/home.lan.", map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if bad, _ := l.Verify(ctx); bad != 0 {
		t.Fatalf("fresh chain broken at %d", bad)
	}
	_, _ = st.DB.Exec(`UPDATE audit_log SET actor = 'mallory' WHERE id = 2`)
	if bad, _ := l.Verify(ctx); bad != 2 {
		t.Fatalf("tampering not detected, got %d", bad)
	}
}

func TestListNewestFirstAndLimit(t *testing.T) {
	st, _ := store.OpenPath(":memory:")
	l := New(st.DB)
	ctx := context.Background()
	for _, a := range []string{"one", "two", "three"} {
		if err := l.Record(ctx, "derek", a, "x", nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.List(ctx, 2)
	if err != nil || len(got) != 2 || got[0].Action != "three" || got[1].Action != "two" {
		t.Fatalf("%v %v", got, err)
	}
	if all, _ := l.List(ctx, 0); len(all) != 3 {
		t.Fatalf("a zero limit means the default: %d", len(all))
	}
	if got[0].PrevHash != got[1].Hash {
		t.Fatal("each entry must carry the hash of the one before it")
	}
}
