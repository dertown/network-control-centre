package dhcp

import (
	"net/netip"
	"testing"
	"time"
)

func TestParseRangeAndInAny(t *testing.T) {
	r, ok := parseRange(Range{Start: " 10.0.0.10 ", End: "10.0.0.20"})
	if !ok {
		t.Fatal("valid range rejected")
	}
	if !inAny(netip.MustParseAddr("10.0.0.15"), []rng{r}) || inAny(netip.MustParseAddr("10.0.0.21"), []rng{r}) || inAny(netip.MustParseAddr("10.0.0.15"), nil) {
		t.Fatal("inAny")
	}
	for _, bad := range []Range{{Start: "10.0.0.20", End: "10.0.0.10"}, {Start: "x", End: "10.0.0.1"}, {Start: "::1", End: "::2"}} {
		if _, ok := parseRange(bad); ok {
			t.Errorf("%+v should be rejected", bad)
		}
	}
}

func TestExpired(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	if !expired(Lease{Expires: &past}) || expired(Lease{Expires: &future}) || expired(Lease{}) {
		t.Fatal("expired")
	}
}
