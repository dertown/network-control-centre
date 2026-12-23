package ldap

import (
	"context"
	"errors"
	"fmt"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/dertown/network-control-centre/internal/identity"
)

var _ identity.Authenticator = Provider{}

// Authenticate checks a person's password for signing in to NCC. The read-only service account
// finds the person's entry and groups; the password is then checked by binding as that entry, so
// the directory's own rules (lockout, expiry, disabled accounts) apply.
func (Provider) Authenticate(ctx context.Context, t identity.Target, creds map[string]string, username, password string) (*identity.Account, error) {
	username = strings.TrimSpace(username)
	// an empty password makes many servers accept an unauthenticated bind, so never let one through
	if username == "" || password == "" {
		return nil, identity.ErrRejected
	}
	c, err := newConfig(t, creds)
	if err != nil {
		return nil, err
	}
	l, _, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer l.Close()

	esc := goldap.EscapeFilter(username)
	match := "(" + c.fl.loginAttr + "=" + esc + ")"
	if c.flavor == "ad" {
		match = "(|" + match + "(userPrincipalName=" + esc + ")(mail=" + esc + "))"
	}
	attrs := []string{"dn", c.fl.loginAttr, "uid", "cn", "displayName", "mail", "memberOf", "userAccountControl", "nsAccountLock", "pwdAccountLockedTime"}
	req := goldap.NewSearchRequest(c.userBase, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 2, 15, false,
		"(&"+c.userFilter+match+")", attrs, nil)
	res, err := l.Search(req)
	if err != nil && !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
		return nil, searchErr("users", c.userBase, err, &identity.Directory{})
	}
	if len(res.Entries) != 1 { // none, or ambiguous: either way nobody signs in
		return nil, identity.ErrRejected
	}
	e := res.Entries[0]
	if !enabled(e) {
		return nil, identity.ErrRejected
	}
	acct := &identity.Account{Name: first(e, c.fl.loginAttr, "uid", "cn"), DisplayName: first(e, "displayName", "cn"), Email: e.GetAttributeValue("mail")}
	for _, g := range e.GetAttributeValues("memberOf") {
		acct.Groups = append(acct.Groups, rdnValue(g), g)
	}
	if len(acct.Groups) == 0 { // directories without memberOf list the members on the group
		dn := goldap.EscapeFilter(e.DN)
		gr := goldap.NewSearchRequest(c.groupBase, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 500, 15, false,
			"(&"+c.groupFilter+"(|(member="+dn+")(uniqueMember="+dn+")(memberUid="+goldap.EscapeFilter(acct.Name)+")))", []string{"dn", "cn"}, nil)
		if gres, err := l.Search(gr); err == nil || goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			for _, g := range gres.Entries {
				acct.Groups = append(acct.Groups, first(g, "cn"), g.DN)
			}
		}
	}
	if err := l.Bind(e.DN, password); err != nil {
		if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
			return nil, identity.ErrRejected
		}
		return nil, fmt.Errorf("ldap: checking the password failed: %w", err)
	}
	if acct.Name == "" {
		return nil, errors.New("ldap: the entry has no sign-in name")
	}
	return acct, nil
}
