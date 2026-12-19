package winps_test

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/winps"
)

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":  "'plain'",
		"it's":   "'it''s'",
		"":       "''",
		"a';x;'": "'a'';x;'''",
	} {
		if got := winps.Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestFields(t *testing.T) {
	fs := winps.Fields("DOMAIN\\admin")
	byKey := map[string]catalog.Field{}
	for _, f := range fs {
		byKey[f.Key] = f
	}
	if f := byKey["username"]; f.Placeholder != "DOMAIN\\admin" || f.Store != catalog.StoreSecret || !f.Required {
		t.Errorf("username = %+v", f)
	}
	if f := byKey["password"]; f.Type != catalog.Password || f.Store != catalog.StoreSecret {
		t.Errorf("password = %+v", f)
	}
	if byKey[winps.OptPort].Default != "5986" || byKey[winps.OptAuth].Default != "ntlm" || byKey[winps.OptTLS].Default != "verify" {
		t.Error("defaults changed")
	}
	// the fingerprint is only asked for when the certificate is pinned
	if byKey[winps.OptFingerprint].ShowIf[winps.OptTLS] != "pin" {
		t.Errorf("fingerprint ShowIf = %v", byKey[winps.OptFingerprint].ShowIf)
	}
	if winps.Help == "" {
		t.Error("help text missing")
	}
}
