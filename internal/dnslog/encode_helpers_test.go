package dnslog

import (
	"net/netip"
	"testing"
)

func TestAppendFields(t *testing.T) {
	b := appendVarintField(nil, 1, 300)
	if string(b) != string([]byte{0x08, 0xac, 0x02}) {
		t.Fatalf("varint %x", b)
	}
	b = appendBytesField(nil, 2, []byte("hi"))
	if string(b) != string([]byte{0x12, 0x02, 'h', 'i'}) {
		t.Fatalf("bytes %x", b)
	}
}

func TestCollectorAllowed(t *testing.T) {
	c := &Collector{}
	if !c.allowed(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("empty allow list accepts everyone")
	}
	c.Allow = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	if !c.allowed(netip.MustParseAddr("10.0.0.9")) || c.allowed(netip.MustParseAddr("10.0.1.9")) || !c.allowed(netip.MustParseAddr("::ffff:10.0.0.9")) {
		t.Fatal("allow list")
	}
}
