// Package ldap reads users and groups from LDAP directories: Microsoft Active Directory,
// FreeIPA, OpenLDAP, JumpCloud's LDAP service and any other LDAP v3 server. The vendors differ
// only in their default filters, attributes and how an account is marked disabled, so one
// provider serves them all and each wizard entry presets its flavour.
package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/netutil"
	"github.com/dertown/network-control-centre/internal/sso"
)

// Options and secrets.
const (
	OptFlavor      = "flavor" // ad | freeipa | openldap | jumpcloud | generic (preset by the wizard entry)
	OptSecurity    = "security"
	OptBaseDN      = "base_dn"
	OptUserBase    = "user_base"
	OptGroupBase   = "group_base"
	OptUserFilter  = "user_filter"
	OptGroupFilter = "group_filter"
	SecretUser     = "username" // bind DN or user principal name
	SecretPassword = "password"
)

// flavour holds the defaults of one kind of directory.
type flavour struct {
	product, loginAttr, userFilter, groupFilter string
	port                                        string
	// userSub and groupSub are the containers searched when none is set: FreeIPA keeps accounts
	// under cn=accounts and mirrors them into cn=compat, which a search from the top would list twice.
	userSub, groupSub string
}

var flavours = map[string]flavour{
	"ad": {product: "Active Directory", loginAttr: "sAMAccountName", port: "636",
		userFilter: "(&(objectCategory=person)(objectClass=user))", groupFilter: "(objectClass=group)"},
	"freeipa": {product: "FreeIPA", loginAttr: "uid", port: "636", userSub: "cn=users,cn=accounts", groupSub: "cn=groups,cn=accounts",
		userFilter: "(objectClass=posixaccount)", groupFilter: "(objectClass=ipausergroup)"},
	"openldap": {product: "OpenLDAP", loginAttr: "uid", port: "636",
		userFilter: "(objectClass=inetOrgPerson)", groupFilter: "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))"},
	"jumpcloud": {product: "JumpCloud", loginAttr: "uid", port: "636",
		userFilter: "(objectClass=inetOrgPerson)", groupFilter: "(objectClass=groupOfNames)"},
	"generic": {product: "LDAP directory", loginAttr: "uid", port: "636",
		userFilter: "(objectClass=person)", groupFilter: "(|(objectClass=groupOfNames)(objectClass=group))"},
}

func init() {
	prov := Provider{}
	entry := func(id, label string, order int, summary, help, name, addr, baseHint, bindHint string) catalog.Vendor {
		fl := flavours[id]
		fields := []catalog.Field{
			{Key: OptSecurity, Label: "Connection security", Type: catalog.Select, Store: catalog.StoreOption, Default: "ldaps", Choices: []catalog.Choice{
				{Value: "ldaps", Label: "LDAPS (TLS, port 636)"}, {Value: "starttls", Label: "StartTLS (port 389)"}, {Value: "none", Label: "None (plain LDAP, not recommended)"}}},
			catalog.TLSField(""),
			{Key: OptBaseDN, Label: "Base DN", Type: catalog.Text, Store: catalog.StoreOption, Required: true, Placeholder: baseHint,
				Section: "Where to look", Help: "The top of the tree to search."},
			{Key: OptUserBase, Label: "Users container (optional)", Type: catalog.Text, Store: catalog.StoreOption, Placeholder: "defaults to the base DN"},
			{Key: OptGroupBase, Label: "Groups container (optional)", Type: catalog.Text, Store: catalog.StoreOption, Placeholder: "defaults to the base DN"},
			{Key: OptUserFilter, Label: "User filter", Type: catalog.Text, Store: catalog.StoreOption, Default: fl.userFilter},
			{Key: OptGroupFilter, Label: "Group filter", Type: catalog.Text, Store: catalog.StoreOption, Default: fl.groupFilter},
			{Key: SecretUser, Label: "Bind account", Type: catalog.Text, Store: catalog.StoreSecret, Required: true, Placeholder: bindHint,
				Section: "Read-only service account", Help: "A read-only account. NCC only searches; it never changes the directory."},
			{Key: SecretPassword, Label: "Password", Type: catalog.Password, Store: catalog.StoreSecret, Required: true},
		}
		fields = append(fields, sso.Fields(false, false)...)
		return catalog.Vendor{ID: id, Label: label, Order: order, Summary: summary, Help: help, NameDefault: name,
			AddressKind: catalog.AddressHost, AddressLabel: "Server (host or host:port)", AddressPlaceholder: addr,
			Preset: map[string]string{OptFlavor: id}, Fields: fields}
	}
	vs := []catalog.Vendor{
		entry("ad", "Microsoft Active Directory", 10, "Domain users and groups from a domain controller over LDAPS.",
			"Create a read-only account in the domain (a normal domain user is enough) and give NCC a domain controller's name. Sign in with the user principal name (svc-ncc@corp.example.com), the full DN, or just the user name (NCC adds the domain). The base DN can be the plain domain, corp.example.com. LDAPS needs a certificate on the domain controller; pin it on first use if it is from your own CA.",
			"active-directory", "dc1.corp.example.com", "DC=corp,DC=example,DC=com", "svc-ncc@corp.example.com"),
		entry("freeipa", "FreeIPA / Red Hat IdM", 20, "FreeIPA users and groups over LDAPS.",
			"Create a read-only system account in FreeIPA (a service entry under cn=sysaccounts,cn=etc) and give NCC the IPA server's name. The base DN is your domain: example.com (NCC writes it as dc=example,dc=com). The bind account can be just the user name, which NCC expands to uid=<name>,cn=users,cn=accounts,<base DN>, or a full DN such as a system account under cn=sysaccounts,cn=etc.",
			"freeipa", "ipa.example.com", "dc=example,dc=com", "uid=ncc,cn=sysaccounts,cn=etc,dc=example,dc=com"),
		entry("openldap", "OpenLDAP / other LDAP", 30, "OpenLDAP, 389 Directory Server, Samba AD and any LDAP v3 server.",
			"Give NCC a read-only bind account. If your directory uses other object classes than inetOrgPerson and groupOfNames, change the filters.",
			"ldap", "ldap.example.com", "dc=example,dc=com", "cn=readonly,dc=example,dc=com"),
		entry("jumpcloud", "JumpCloud (LDAP)", 40, "JumpCloud users and groups through its LDAP-as-a-Service.",
			"In JumpCloud enable LDAP for a read-only service user (Directory → Users → the user → Directories → LDAP) and use its DN as the bind account. Your org id is in Settings → Organization Profile.",
			"jumpcloud", "ldap.jumpcloud.com", "ou=Users,o=YOUR_ORG_ID,dc=jumpcloud,dc=com", "uid=svc-ncc,ou=Users,o=YOUR_ORG_ID,dc=jumpcloud,dc=com"),
	}
	vs[3].AddressDefault = "ldap.jumpcloud.com"
	identity.Register(prov, vs...)
}

// Provider implements identity.Provider for LDAP directories.
type Provider struct{}

// Kind implements identity.Provider.
func (Provider) Kind() string { return "ldap" }

// config is a connection's settings with the flavour's defaults filled in.
type config struct {
	fl                          flavour
	flavor                      string
	host, security              string
	baseDN, userBase, groupBase string
	userFilter, groupFilter     string
	bindUser, bindPass          string
	tlsMode, pin                string
}

func newConfig(t identity.Target, creds map[string]string) (*config, error) {
	o := t.Options
	flavor := o[OptFlavor]
	if flavor == "" {
		flavor = o["vendor"]
	}
	fl, ok := flavours[flavor]
	if !ok {
		flavor, fl = "generic", flavours["generic"]
	}
	c := &config{fl: fl, flavor: flavor, security: o[OptSecurity], baseDN: strings.TrimSpace(o[OptBaseDN]),
		userBase: strings.TrimSpace(o[OptUserBase]), groupBase: strings.TrimSpace(o[OptGroupBase]),
		userFilter: strings.TrimSpace(o[OptUserFilter]), groupFilter: strings.TrimSpace(o[OptGroupFilter]),
		bindUser: strings.TrimSpace(creds[SecretUser]), bindPass: creds[SecretPassword],
		tlsMode: o[identity.OptTLS], pin: o[identity.OptFingerprint]}
	if c.security == "" {
		c.security = "ldaps"
	}
	if c.tlsMode == "" {
		c.tlsMode = "pin"
	}
	if c.userFilter == "" {
		c.userFilter = fl.userFilter
	}
	if c.groupFilter == "" {
		c.groupFilter = fl.groupFilter
	}
	addr := strings.TrimSpace(t.Address)
	for _, p := range []string{"ldaps://", "ldap://"} {
		if strings.HasPrefix(addr, p) {
			addr = strings.TrimPrefix(addr, p)
			if p == "ldap://" && o[OptSecurity] == "" {
				c.security = "none"
			}
		}
	}
	addr = strings.TrimRight(addr, "/")
	if addr == "" {
		return nil, errors.New("ldap: give the server's name or address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "389"
		if c.security == "ldaps" {
			port = fl.port
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), port)
	}
	if err := checkHost(addr); err != nil {
		return nil, err
	}
	c.host = addr
	if c.baseDN == "" {
		return nil, errors.New("ldap: set the base DN")
	}
	c.baseDN, c.userBase, c.groupBase = DomainToDN(c.baseDN), DomainToDN(c.userBase), DomainToDN(c.groupBase)
	if c.userBase == "" {
		c.userBase = withSub(fl.userSub, c.baseDN)
	}
	if c.groupBase == "" {
		c.groupBase = withSub(fl.groupSub, c.baseDN)
	}
	if c.bindUser == "" || c.bindPass == "" {
		return nil, errors.New("ldap: the bind account and password are not saved")
	}
	c.bindUser = ExpandBind(flavor, c.bindUser, c.baseDN)
	return c, nil
}

// connect opens and binds a connection. The returned pinner reports a certificate seen on first use.
func (c *config) connect() (*goldap.Conn, *netutil.Pinner, error) {
	cfg, pinner := netutil.TLSConfig(c.tlsMode, c.pin)
	host, _, _ := net.SplitHostPort(c.host)
	cfg.ServerName = host
	d := &net.Dialer{Timeout: 10 * time.Second}
	var l *goldap.Conn
	var err error
	switch c.security {
	case "ldaps":
		l, err = goldap.DialURL("ldaps://"+c.host, goldap.DialWithDialer(d), goldap.DialWithTLSConfig(cfg))
	default:
		l, err = goldap.DialURL("ldap://"+c.host, goldap.DialWithDialer(d))
		if err == nil && c.security == "starttls" {
			if err = l.StartTLS(cfg); err != nil {
				l.Close()
			}
		}
	}
	if err != nil {
		return nil, pinner, fmt.Errorf("ldap: can't connect to %s: %w", c.host, err)
	}
	l.SetTimeout(30 * time.Second)
	if err := l.Bind(c.bindUser, c.bindPass); err != nil {
		l.Close()
		if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
			return nil, pinner, fmt.Errorf("ldap: the directory refused the bind account %q or its password%s", c.bindUser, bindHelp(c.flavor))
		}
		return nil, pinner, fmt.Errorf("ldap: sign-in failed: %w", err)
	}
	return l, pinner, nil
}

func pin(res *identity.Result, p *netutil.Pinner, c *config) {
	if c.tlsMode != "pin" || c.pin != "" || p == nil || c.security == "none" {
		return
	}
	if seen := p.Seen(); seen != "" {
		if res.OptionUpdates == nil {
			res.OptionUpdates = map[string]string{}
		}
		res.OptionUpdates[identity.OptFingerprint] = seen
	}
}

// Test binds and checks the base DN is readable.
func (Provider) Test(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	c, err := newConfig(t, creds)
	if err != nil {
		return nil, err
	}
	res := &identity.Result{}
	l, p, err := c.connect()
	pin(res, p, c)
	if err != nil {
		return res, err
	}
	defer l.Close()
	req := goldap.NewSearchRequest(c.baseDN, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"dn"}, nil)
	if _, err := l.Search(req); err != nil {
		return res, fmt.Errorf("ldap: signed in, but the base DN %q can't be read: %w", c.baseDN, err)
	}
	res.Info = c.fl.product + " · signed in as " + c.bindUser
	return res, nil
}

// Read lists users and groups with paged searches.
func (Provider) Read(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	c, err := newConfig(t, creds)
	if err != nil {
		return nil, err
	}
	res := &identity.Result{}
	l, p, err := c.connect()
	pin(res, p, c)
	if err != nil {
		return res, err
	}
	defer l.Close()
	d := &identity.Directory{TakenAt: time.Now().UTC(), Product: c.fl.product}

	userAttrs := []string{"dn", c.fl.loginAttr, "uid", "cn", "displayName", "mail", "memberOf", "userAccountControl", "nsAccountLock", "pwdAccountLockedTime", "krbPrincipalExpiration"}
	ur := goldap.NewSearchRequest(c.userBase, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, c.userFilter, userAttrs, nil)
	users, err := l.SearchWithPaging(ur, 500)
	if err := searchErr("users", c.userBase, err, d); err != nil {
		return res, err
	}
	for _, e := range users.Entries {
		u := identity.User{ID: e.DN, Name: first(e, c.fl.loginAttr, "uid", "cn"), DisplayName: first(e, "displayName", "cn"),
			Email: e.GetAttributeValue("mail"), Enabled: enabled(e)}
		for _, g := range e.GetAttributeValues("memberOf") {
			u.Groups = append(u.Groups, rdnValue(g))
		}
		if !d.AddUser(u) {
			break
		}
	}
	gr := goldap.NewSearchRequest(c.groupBase, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, c.groupFilter,
		[]string{"dn", "cn", "description", "member", "uniqueMember", "memberUid"}, nil)
	groups, err := l.SearchWithPaging(gr, 500)
	if err := searchErr("groups", c.groupBase, err, d); err != nil {
		return res, err
	}
	for _, e := range groups.Entries {
		n := len(e.GetAttributeValues("member")) + len(e.GetAttributeValues("uniqueMember")) + len(e.GetAttributeValues("memberUid"))
		if !d.AddGroup(identity.Group{ID: e.DN, Name: first(e, "cn"), Description: e.GetAttributeValue("description"), Members: n}) {
			break
		}
	}
	d.Sort()
	res.Directory = d
	res.Info = identity.Summary(d)
	return res, nil
}

// first returns the first non-empty value among attrs, or the entry's first RDN value.
func first(e *goldap.Entry, attrs ...string) string {
	for _, a := range attrs {
		if v := e.GetAttributeValue(a); v != "" {
			return v
		}
	}
	return rdnValue(e.DN)
}

// rdnValue returns the value of the first RDN of a DN ("CN=Admins,OU=x" → "Admins").
func rdnValue(dn string) string {
	if p, err := goldap.ParseDN(dn); err == nil && len(p.RDNs) > 0 && len(p.RDNs[0].Attributes) > 0 {
		return p.RDNs[0].Attributes[0].Value
	}
	return dn
}

// enabled reads the disabled marker of each directory: userAccountControl bit 2 (Active
// Directory), nsAccountLock (FreeIPA, 389 DS) or pwdAccountLockedTime (OpenLDAP ppolicy).
func enabled(e *goldap.Entry) bool {
	if v := e.GetAttributeValue("userAccountControl"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n&2 != 0 {
			return false
		}
	}
	if strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
		return false
	}
	return e.GetAttributeValue("pwdAccountLockedTime") == ""
}

// DomainToDN turns a plain domain such as izanami.org into dc=izanami,dc=org. Anything that
// already looks like a DN (it has an "=") is returned as typed.
func DomainToDN(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "=") || !strings.Contains(s, ".") {
		return s
	}
	var parts []string
	for _, p := range strings.Split(strings.Trim(s, "."), ".") {
		parts = append(parts, "dc="+p)
	}
	return strings.Join(parts, ",")
}

// domainOf returns the DNS domain of a base DN's dc= parts ("dc=a,dc=b" → "a.b").
func domainOf(baseDN string) string {
	var parts []string
	for _, p := range strings.Split(baseDN, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(k, "dc") {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ".")
}

// ExpandBind completes a bare user name into what the directory expects: FreeIPA wants
// uid=name,cn=users,cn=accounts,<base DN>, Active Directory accepts name@domain. A DN, a
// user principal name or a DOMAIN\name is left alone, and so is a bare name for the other
// directories, whose layout NCC can't guess.
func ExpandBind(flavor, user, baseDN string) string {
	if strings.ContainsAny(user, "=@\\") {
		return user
	}
	switch flavor {
	case "freeipa":
		return "uid=" + user + ",cn=users,cn=accounts," + baseDN
	case "ad":
		if d := domainOf(baseDN); d != "" {
			return user + "@" + d
		}
	}
	return user
}

// bindHelp says what a refused bind usually means for each directory.
func bindHelp(flavor string) string {
	switch flavor {
	case "freeipa":
		return " (FreeIPA: use uid=<user>,cn=users,cn=accounts,<base DN>, or just the user name; the account's password must not be a one-time password that still needs changing)"
	case "ad":
		return " (Active Directory: use user@domain or the full DN)"
	}
	return " (use the account's full DN)"
}

// checkHost rejects an address that looks like an IP address but isn't one (192.1686.1.79),
// which would otherwise be looked up as a host name.
func checkHost(hostport string) error {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	if host == "" {
		return errors.New("ldap: give the server's name or address")
	}
	numeric := true
	for _, r := range host {
		if !(r >= '0' && r <= '9') && r != '.' {
			numeric = false
		}
	}
	if numeric && net.ParseIP(host) == nil {
		return fmt.Errorf("ldap: %q looks like an IP address but isn't a valid one; check for a typo", host)
	}
	return nil
}

// withSub puts a container in front of the base DN ("cn=users,cn=accounts" + "dc=a" → ...), or
// returns the base DN when the directory has no such container.
func withSub(sub, base string) string {
	if sub == "" {
		return base
	}
	return sub + "," + base
}

// searchErr turns a failed search into an error that says where NCC looked. SearchWithPaging
// always returns a result, even with an error, so the error must be checked on its own: a
// refused search (access denied, no such container) otherwise looks like an empty directory.
// A size limit cut-off keeps what arrived and marks the read as truncated.
func searchErr(what, base string, err error, d *identity.Directory) error {
	if err == nil {
		return nil
	}
	if goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
		d.Truncated = true
		return nil
	}
	hint := ""
	switch {
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights):
		hint = ": this account may not read " + what + " there; give it read access, or use a different account"
	case goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject):
		hint = ": that container doesn't exist; set the " + what + " container in the connection"
	}
	return fmt.Errorf("ldap: reading %s under %q failed%s (%w)", what, base, hint, err)
}
