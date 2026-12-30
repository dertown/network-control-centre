package api

import (
	"testing"
	"time"
)

func TestAccountLocks(t *testing.T) {
	now := time.Now()
	a := newAccountLocks()
	a.now = func() time.Time { return now }
	for i := 0; i < lockAfter; i++ {
		if a.locked("Derek") {
			t.Fatalf("locked after %d failures", i)
		}
		if just := a.fail("derek"); just != (i == lockAfter-1) {
			t.Fatalf("attempt %d: just locked = %v", i, just)
		}
	}
	if !a.locked("DEREK") {
		t.Fatal("not locked after threshold (name is case-insensitive)")
	}
	if a.locked("other") {
		t.Fatal("another name was locked")
	}
	now = now.Add(lockWindow + time.Second)
	if a.locked("derek") {
		t.Fatal("still locked after the window")
	}
	a.fail("derek")
	a.ok("derek")
	if len(a.fails) != 0 {
		t.Fatal("success did not clear failures")
	}
}
