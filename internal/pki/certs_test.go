package pki_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/pki"
	"github.com/dertown/network-control-centre/internal/store"
	"github.com/dertown/network-control-centre/internal/vault"
)

// issued is a certificate with its key and PEM encodings.
type issued struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM string
	keyPEM  string
}

// mk issues a certificate for cn signed by parent (self-signed when parent is nil).
func mk(t *testing.T, cn string, ca bool, parent *issued, notAfter time.Time, dns ...string) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		BasicConstraintsValid: true, IsCA: ca, DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("10.0.0.1")},
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kb, _ := x509.MarshalECPrivateKey(key)
	return &issued{c, key,
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))}
}

// newInv builds an inventory over an in-memory database and an unsealed local vault.
func newInv(t *testing.T) *pki.Inventory {
	t.Helper()
	st, err := store.OpenPath(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	v := vault.NewLocal(st.DB)
	if err := v.Initialize(context.Background(), "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	return &pki.Inventory{DB: st.DB, Vault: v}
}

func TestParseChain(t *testing.T) {
	root := mk(t, "Root", true, nil, time.Now().Add(24*time.Hour))
	leaf := mk(t, "leaf", false, root, time.Now().Add(24*time.Hour))
	got, err := pki.ParseChain(leaf.certPEM + root.certPEM)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d certs, err %v", len(got), err)
	}
	if got[0].Subject.CommonName != "leaf" {
		t.Errorf("leaf must come first, got %s", got[0].Subject.CommonName)
	}
	if _, err := pki.ParseChain("not pem"); err == nil {
		t.Error("expected error for input with no certificates")
	}
	if _, err := pki.ParseChain("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"); err == nil {
		t.Error("expected error for a corrupt certificate")
	}
	// blocks of other types (e.g. a key) are skipped
	if got, err := pki.ParseChain(leaf.keyPEM + leaf.certPEM); err != nil || len(got) != 1 {
		t.Errorf("key block should be skipped: %d, %v", len(got), err)
	}
}

func TestBuildChainOrdersAndDrops(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour)
	root := mk(t, "Root", true, nil, exp)
	inter := mk(t, "Inter", true, root, exp)
	leaf := mk(t, "leaf", false, inter, exp)
	other := mk(t, "Unrelated", true, nil, exp)

	// bundle in the wrong order with an unrelated and a duplicated certificate
	bundle := root.certPEM + other.certPEM + inter.certPEM + other.certPEM
	out, dropped, err := pki.BuildChain(leaf.certPEM, bundle)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := pki.ParseChain(out)
	var names []string
	for _, c := range chain {
		names = append(names, c.Subject.CommonName)
	}
	if strings.Join(names, ",") != "leaf,Inter,Root" {
		t.Errorf("chain order = %v", names)
	}
	if len(dropped) != 1 || dropped[0] != "Unrelated" {
		t.Errorf("dropped = %v, want [Unrelated] once", dropped)
	}
	if _, _, err := pki.BuildChain(leaf.certPEM, "garbage-but-nonblank"); err == nil || !strings.Contains(err.Error(), "CA bundle") {
		t.Errorf("bad bundle error = %v", err)
	}
	if _, _, err := pki.BuildChain("", ""); err == nil {
		t.Error("empty cert must fail")
	}
}

func TestImportListGetDelete(t *testing.T) {
	inv := newInv(t)
	ctx := context.Background()
	exp := time.Now().Add(100 * 24 * time.Hour)
	root := mk(t, "Root", true, nil, exp)
	leaf := mk(t, "web.example", false, root, exp, "web.example", "www.example")

	c, err := inv.Import(ctx, "", leaf.certPEM, leaf.keyPEM, root.certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "web.example" {
		t.Errorf("name defaults to the CN, got %q", c.Name)
	}
	if !c.HasKey || c.Status != "ok" || !c.ChainComplete || c.ChainLength != 2 || len(c.Chain) != 1 || c.Chain[0] != "Root" {
		t.Errorf("unexpected cert %+v", c)
	}
	if len(c.SANs) != 3 || c.SANs[2] != "10.0.0.1" {
		t.Errorf("SANs = %v", c.SANs)
	}
	if c.Fingerprint != pki.Fingerprint(leaf.cert) {
		t.Error("fingerprint mismatch")
	}

	certPEM, keyPEM, err := inv.Material(ctx, c.ID)
	if err != nil || keyPEM != leaf.keyPEM || !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("material: err=%v keyOK=%v", err, keyPEM == leaf.keyPEM)
	}
	if p, err := inv.PEM(ctx, c.ID); err != nil || p != certPEM {
		t.Errorf("PEM mismatch: %v", err)
	}

	// re-import without a key keeps the stored key (upsert by name)
	if c2, err := inv.Import(ctx, "web.example", leaf.certPEM, "", ""); err != nil || !c2.HasKey || c2.ID != c.ID {
		t.Errorf("re-import: %+v %v", c2, err)
	}
	if list, _ := inv.List(ctx); len(list) != 1 {
		t.Errorf("list len = %d", len(list))
	}
	if g, err := inv.Get(ctx, c.ID); err != nil || g.Name != "web.example" {
		t.Errorf("get: %v", err)
	}
	if _, err := inv.Get(ctx, 9999); err == nil {
		t.Error("get of unknown id must fail")
	}

	if err := inv.Delete(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Vault.Get(ctx, "certs/web.example"); err == nil {
		t.Error("key should be deleted from the vault")
	}
	if err := inv.Delete(ctx, c.ID); err == nil {
		t.Error("deleting twice must fail")
	}
}

func TestImportErrors(t *testing.T) {
	inv := newInv(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	a := mk(t, "a", false, nil, exp)
	b := mk(t, "b", false, nil, exp)
	if _, err := inv.Import(ctx, "x", a.certPEM, b.keyPEM, ""); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched key error = %v", err)
	}
	if _, err := inv.Import(ctx, "x", a.certPEM, "not pem", ""); err == nil {
		t.Error("non-PEM key must fail")
	}
	if _, err := inv.Import(ctx, "x", a.certPEM, "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n", ""); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("unsupported key type error = %v", err)
	}
	// no CN and no SAN and no name: needs a name
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), NotBefore: time.Now(), NotAfter: exp}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	anon := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := inv.Import(ctx, "", anon, "", ""); err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("anonymous cert error = %v", err)
	}
}

func TestStatusByExpiry(t *testing.T) {
	inv := newInv(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		in   time.Duration
		want string
	}{
		"ok":       {90 * 24 * time.Hour, "ok"},
		"expiring": {20*24*time.Hour + time.Hour, "expiring"},
		"critical": {3*24*time.Hour + time.Hour, "critical"},
		"expired":  {-time.Hour, "expired"},
	} {
		c := mk(t, name, false, nil, time.Now().Add(tc.in))
		got, err := inv.Import(ctx, name, c.certPEM, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != tc.want {
			t.Errorf("%s: status %s, want %s (days %d)", name, got.Status, tc.want, got.DaysLeft)
		}
	}
}

func TestSetChain(t *testing.T) {
	inv := newInv(t)
	ctx := context.Background()
	exp := time.Now().Add(24 * time.Hour)
	root := mk(t, "Root", true, nil, exp)
	leaf := mk(t, "leaf", false, root, exp)
	c, err := inv.Import(ctx, "leaf", leaf.certPEM, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.ChainComplete {
		t.Error("leaf alone is not a complete chain")
	}
	c, err = inv.SetChain(ctx, c.ID, root.certPEM)
	if err != nil || !c.ChainComplete || c.ChainLength != 2 {
		t.Fatalf("after SetChain: %+v %v", c, err)
	}
	c, err = inv.SetChain(ctx, c.ID, "")
	if err != nil || c.ChainLength != 1 {
		t.Fatalf("empty bundle should leave only the leaf: %+v %v", c, err)
	}
	if _, err := inv.SetChain(ctx, 12345, ""); err == nil {
		t.Error("unknown id must fail")
	}
}

func TestMaterialWithoutKey(t *testing.T) {
	inv := newInv(t)
	ctx := context.Background()
	c := mk(t, "nokey", false, nil, time.Now().Add(time.Hour))
	got, _ := inv.Import(ctx, "nokey", c.certPEM, "", "")
	if _, k, err := inv.Material(ctx, got.ID); err != nil || k != "" {
		t.Errorf("key=%q err=%v", k, err)
	}
	if _, _, err := inv.Material(ctx, 777); err == nil {
		t.Error("unknown id must fail")
	}
}
