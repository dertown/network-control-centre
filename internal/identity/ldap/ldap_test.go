package ldap

import (
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/dertown/network-control-centre/internal/identity"
)

func entry(attrs map[string]string) *goldap.Entry {
	e := &goldap.Entry{DN: "CN=Ann,OU=Staff,DC=x,DC=com"}
	for k, v := range attrs {
		e.Attributes = append(e.Attributes, &goldap.EntryAttribute{Name: k, Values: []string{v}})
	}
	return e
}

func TestEnabledPerDirectory(t *testing.T) {
	for _, c := range []struct {
		attrs map[string]string
		want  bool
	}{
		{map[string]string{"userAccountControl": "512"}, true},
		{map[string]string{"userAccountControl": "514"}, false}, // AD: ACCOUNTDISABLE
		{map[string]string{"nsAccountLock": "TRUE"}, false},     // FreeIPA
		{map[string]string{"pwdAccountLockedTime": "20240101000000Z"}, false},
		{nil, true},
	} {
		if got := enabled(entry(c.attrs)); got != c.want {
			t.Errorf("%v: %v", c.attrs, got)
		}
	}
}

func TestRDNValue(t *testing.T) {
	if got := rdnValue("CN=Domain Admins,CN=Users,DC=x,DC=com"); got != "Domain Admins" {
		t.Fatal(got)
	}
	if got := rdnValue("not a dn"); got != "not a dn" {
		t.Fatal(got)
	}
}

func TestConfigDefaults(t *testing.T) {
	creds := map[string]string{SecretUser: "u", SecretPassword: "p"}
	c, err := newConfig(identity.Target{Address: "dc1.corp.example.com", Options: map[string]string{"vendor": "ad", OptBaseDN: "DC=corp"}}, creds)
	if err != nil {
		t.Fatal(err)
	}
	if c.host != "dc1.corp.example.com:636" || c.userBase != "DC=corp" || c.fl.loginAttr != "sAMAccountName" || c.security != "ldaps" {
		t.Fatalf("%+v", c)
	}
	c, err = newConfig(identity.Target{Address: "ldap://ipa.example.com", Options: map[string]string{OptFlavor: "freeipa", OptBaseDN: "dc=e"}}, creds)
	if err != nil || c.host != "ipa.example.com:389" || c.security != "none" {
		t.Fatalf("%v %+v", err, c)
	}
	if _, err := newConfig(identity.Target{Address: "h", Options: map[string]string{}}, creds); err == nil {
		t.Fatal("missing base DN accepted")
	}
}
