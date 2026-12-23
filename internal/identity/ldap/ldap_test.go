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

func TestDomainToDN(t *testing.T) {
	for in, want := range map[string]string{"izanami.org": "dc=izanami,dc=org", "dc=a,dc=b": "dc=a,dc=b", "": "", "ou=x,dc=a": "ou=x,dc=a"} {
		if got := DomainToDN(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestExpandBind(t *testing.T) {
	base := "dc=izanami,dc=org"
	for _, c := range [][3]string{
		{"freeipa", "svc_ncc", "uid=svc_ncc,cn=users,cn=accounts,dc=izanami,dc=org"},
		{"freeipa", "uid=x,cn=sysaccounts,cn=etc," + base, "uid=x,cn=sysaccounts,cn=etc," + base},
		{"ad", "svc", "svc@izanami.org"},
		{"ad", "svc@corp.com", "svc@corp.com"},
		{"ad", `CORP\svc`, `CORP\svc`},
		{"openldap", "admin", "admin"},
	} {
		if got := ExpandBind(c[0], c[1], base); got != c[2] {
			t.Errorf("%v: %q", c, got)
		}
	}
}

func TestCheckHost(t *testing.T) {
	if err := checkHost("192.1686.1.79:636"); err == nil {
		t.Fatal("typo accepted")
	}
	for _, ok := range []string{"192.168.1.79:636", "ipa.example.com", "[::1]:636"} {
		if err := checkHost(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func TestFreeIPASearchesAccountsContainers(t *testing.T) {
	c, err := newConfig(identity.Target{Address: "ipa", Options: map[string]string{"vendor": "freeipa", OptBaseDN: "izanami.org"}}, map[string]string{SecretUser: "u", SecretPassword: "p"})
	if err != nil || c.userBase != "cn=users,cn=accounts,dc=izanami,dc=org" || c.groupBase != "cn=groups,cn=accounts,dc=izanami,dc=org" {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestSearchErrIsNotAnEmptyDirectory(t *testing.T) {
	d := &identity.Directory{}
	if err := searchErr("users", "dc=x", goldap.NewError(goldap.LDAPResultInsufficientAccessRights, nil), d); err == nil {
		t.Fatal("access denied was swallowed")
	}
	if err := searchErr("users", "dc=x", goldap.NewError(goldap.LDAPResultSizeLimitExceeded, nil), d); err != nil || !d.Truncated {
		t.Fatal("size limit should truncate, not fail")
	}
	if searchErr("users", "dc=x", nil, d) != nil {
		t.Fatal()
	}
}
