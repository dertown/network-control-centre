package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestStatus(t *testing.T) {
	for days, want := range map[int]string{-1: "expired", 0: "critical", CriticalDays: "critical", CriticalDays + 1: "expiring", WarnDays: "expiring", WarnDays + 1: "ok"} {
		if got := status(days); got != want {
			t.Errorf("status(%d) = %s want %s", days, got, want)
		}
	}
}

func selfSigned(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func TestCertHelpers(t *testing.T) {
	c, k := selfSigned(t, "lab")
	if !isSelfSigned(c) || displayName(c) != "lab" {
		t.Fatal("self-signed cert")
	}
	nameless, _ := selfSigned(t, "")
	if displayName(nameless) == "" && nameless.Subject.String() != "" {
		t.Fatal("falls back to the subject")
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	good := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err := checkKeyMatches(c, good); err != nil {
		t.Fatal(err)
	}
	_, other := selfSigned(t, "other")
	der2, _ := x509.MarshalPKCS8PrivateKey(other)
	if err := checkKeyMatches(c, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der2}))); err == nil {
		t.Fatal("mismatched key must fail")
	}
	if checkKeyMatches(c, "not pem") == nil || checkKeyMatches(c, string(pem.EncodeToMemory(&pem.Block{Type: "WEIRD", Bytes: der}))) == nil {
		t.Fatal("bad key input must fail")
	}
}
