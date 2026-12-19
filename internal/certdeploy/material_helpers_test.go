package certdeploy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestParseKeyFormats(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := x509.MarshalECPrivateKey(k)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	for typ, der := range map[string][]byte{"EC PRIVATE KEY": ec, "PRIVATE KEY": p8} {
		if _, err := parseKey(string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if _, err := parseKey("junk"); err == nil {
		t.Fatal("non-PEM must fail")
	}
	if _, err := parseKey(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ec}))); err == nil {
		t.Fatal("wrong block type must fail")
	}
}

func TestEncodeCerts(t *testing.T) {
	if encodeCerts(nil) != "" {
		t.Fatal("nothing to encode")
	}
	out := encodeCerts([]*x509.Certificate{{Raw: []byte{1, 2, 3}}, {Raw: []byte{4}}})
	if strings.Count(out, "BEGIN CERTIFICATE") != 2 {
		t.Fatal(out)
	}
}
