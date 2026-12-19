package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestKeyRoundTrip(t *testing.T) {
	k, err := generateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	p, err := encodeKey(k)
	if err != nil || !strings.HasPrefix(p, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("encodeKey = %q %v", p, err)
	}
	back, err := decodeKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Public().(*ecdsa.PublicKey).Equal(k.Public()) {
		t.Error("decoded key differs")
	}
	if _, err := decodeKey("not pem"); err == nil {
		t.Error("non-PEM must fail")
	}
	if _, err := decodeKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"); err == nil {
		t.Error("garbage PKCS#8 must fail")
	}
	if _, err := generateKey("des"); err == nil {
		t.Error("unknown key type must fail")
	}
}

func TestSerialsAndKeyIDs(t *testing.T) {
	a, _ := newSerial()
	b, _ := newSerial()
	if a.Sign() <= 0 || a.BitLen() > 127 || a.Cmp(b) == 0 {
		t.Errorf("serials %v %v", a, b)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if id := subjectKeyID(&k.PublicKey); len(id) != 20 {
		t.Errorf("key id has %d bytes", len(id))
	}
	if subjectKeyID("not a key") != nil {
		t.Error("unmarshalable key gives nil")
	}
	if !strings.Contains(certPEM([]byte{1, 2, 3}), "BEGIN CERTIFICATE") {
		t.Error("certPEM")
	}
}

func TestCleanDomains(t *testing.T) {
	got, err := cleanDomains([]string{" *.Home.Arpa ", ".lan", "lan", "", "HOME.arpa"})
	if err != nil || strings.Join(got, ",") != "home.arpa,lan" {
		t.Errorf("cleanDomains = %v %v", got, err)
	}
	if _, err := cleanDomains([]string{"bad_name!"}); err == nil {
		t.Error("invalid name must fail")
	}
}

func TestCleanCRLURL(t *testing.T) {
	if u, err := cleanCRLURL("  "); err != nil || u != "" {
		t.Error("empty is fine")
	}
	if u, err := cleanCRLURL("https://ncc.lan/crl"); err != nil || u != "https://ncc.lan/crl" {
		t.Error("https is fine")
	}
	for _, bad := range []string{"ftp://x/y", "ncc.lan/crl", "http://"} {
		if _, err := cleanCRLURL(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestPickIssuing(t *testing.T) {
	now := time.Now()
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	root := &CA{ID: 1, Root: true, NotAfter: future}
	oldSub := &CA{ID: 2, NotAfter: future}
	newSub := &CA{ID: 3, NotAfter: future}
	expired := &CA{ID: 4, NotAfter: past}
	if got := pickIssuing([]*CA{root, oldSub, newSub, expired}, now); got != newSub {
		t.Errorf("got CA %d, want the newest unexpired intermediate", got.ID)
	}
	if got := pickIssuing([]*CA{root, expired}, now); got != root {
		t.Error("only the root is usable")
	}
	if pickIssuing([]*CA{expired}, now) != nil || pickIssuing(nil, now) != nil {
		t.Error("nothing usable gives nil")
	}
}

func TestNamesAndSubjects(t *testing.T) {
	if got := keyPathFor("Home Root (2026)/x"); got != SecretPrefix+"Home_Root_2026_x" {
		t.Errorf("keyPathFor = %q", got)
	}
	if n := subject("CA", " Home "); n.CommonName != "CA" || len(n.Organization) != 1 || n.Organization[0] != "Home" {
		t.Errorf("subject = %+v", n)
	}
	if n := subject("CA", " "); len(n.Organization) != 0 {
		t.Error("blank organisation is omitted")
	}
	s := &Service{}
	if s.now().IsZero() {
		t.Error("default clock")
	}
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return fixed }
	if !s.now().Equal(fixed) {
		t.Error("custom clock")
	}
}
