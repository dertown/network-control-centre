package ca

import (
	"crypto/x509"
	"testing"
)

func TestSuggestHelpers(t *testing.T) {
	if !isReverseZone("1.0.10.in-addr.arpa.") || !isReverseZone("8.b.d.0.1.0.0.2.ip6.arpa") || isReverseZone("corp.example") {
		t.Fatal("isReverseZone")
	}
	c := &x509.Certificate{DNSNames: []string{"NAS.lan"}}
	if !hasName(c, "nas.lan") || hasName(c, "other") {
		t.Fatal("hasName")
	}
}
