// Package sso lets people sign in to NCC with an account from a connected directory: LDAP
// directories (Active Directory, FreeIPA, OpenLDAP, JumpCloud) check the password directly, and
// OpenID Connect providers (Entra ID, Okta, Keycloak, Google Workspace) sign the person in on
// their own page. Directory groups are mapped to NCC roles per connection.
package sso

import (
	"strings"

	"github.com/dertown/network-control-centre/internal/auth"
	"github.com/dertown/network-control-centre/internal/catalog"
)

// Option and secret keys of a connection's "Sign in to NCC" settings.
const (
	OptEnabled      = "sso_enabled" // "on" lets the directory's people sign in
	OptAdminGroups  = "sso_admin_groups"
	OptOperGroups   = "sso_operator_groups"
	OptViewerGroups = "sso_viewer_groups"
	OptDefaultRole  = "sso_default_role" // role for everyone else: viewer, operator or none
	OptClientID     = "sso_client_id"    // OIDC only
	OptGroupsClaim  = "sso_groups_claim" // OIDC only
	OptDomain       = "sso_domain"       // Google only
	SecretClient    = "sso_client_secret"
)

// Enabled reports whether a connection's options let its people sign in to NCC.
func Enabled(opts map[string]string) bool { return opts[OptEnabled] == "on" }

// Mapping turns a person's directory groups into an NCC role.
type Mapping struct {
	Admin, Operator, Viewer []string
	Default                 string // "" means no role: people in no listed group cannot sign in
}

// MappingFrom reads a connection's group mapping.
func MappingFrom(opts map[string]string) Mapping {
	m := Mapping{Admin: split(opts[OptAdminGroups]), Operator: split(opts[OptOperGroups]), Viewer: split(opts[OptViewerGroups])}
	if d := opts[OptDefaultRole]; auth.ValidRole(d) && d != auth.RoleAdmin {
		m.Default = d
	}
	return m
}

// Role is the highest role any of the groups maps to, or the default; "" means the person may not sign in.
// Groups match by name or by id (an Entra object id), ignoring case.
func (m Mapping) Role(groups []string) string {
	have := map[string]bool{}
	for _, g := range groups {
		have[strings.ToLower(strings.TrimSpace(g))] = true
	}
	any := func(want []string) bool {
		for _, w := range want {
			if have[strings.ToLower(w)] {
				return true
			}
		}
		return false
	}
	switch {
	case any(m.Admin):
		return auth.RoleAdmin
	case any(m.Operator):
		return auth.RoleOperator
	case any(m.Viewer):
		return auth.RoleViewer
	}
	return m.Default
}

// split reads a list typed as comma- or line-separated names.
func split(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Fields are the "Sign in to NCC" settings every identity connection offers. oidc adds the
// client the provider needs to sign people in, google adds the Workspace domain.
func Fields(oidc, google bool) []catalog.Field {
	on := map[string]string{OptEnabled: "on"}
	fs := []catalog.Field{
		{Key: OptEnabled, Label: "Let this directory's people sign in to NCC", Type: catalog.Select, Store: catalog.StoreOption, Default: "off",
			Section: "Sign in to NCC", Choices: []catalog.Choice{{Value: "off", Label: "Off"}, {Value: "on", Label: "On"}},
			Help: "NCC's own accounts, including the first admin, keep working either way."},
	}
	if oidc {
		fs = append(fs,
			catalog.Field{Key: OptClientID, Label: "Sign-in client id", Type: catalog.Text, Store: catalog.StoreOption, Required: true, ShowIf: on,
				Help: "A web application registered with the provider for people to sign in with, with the redirect address shown on the Identity page."},
			catalog.Field{Key: SecretClient, Label: "Sign-in client secret", Type: catalog.Password, Store: catalog.StoreSecret, Required: true, ShowIf: on},
			catalog.Field{Key: OptGroupsClaim, Label: "Groups claim", Type: catalog.Text, Store: catalog.StoreOption, Default: "groups", ShowIf: on,
				Help: "The claim of the sign-in token that lists the person's groups."})
	}
	if google {
		fs = append(fs, catalog.Field{Key: OptDomain, Label: "Workspace domain", Type: catalog.Text, Store: catalog.StoreOption, Required: true, ShowIf: on,
			Placeholder: "example.com", Help: "Only accounts of this Workspace domain can sign in. Google does not send groups, so everyone gets the role below."})
	}
	grp := "Comma-separated group names"
	fs = append(fs,
		catalog.Field{Key: OptAdminGroups, Label: "Admin groups", Type: catalog.Text, Store: catalog.StoreOption, ShowIf: on, Placeholder: grp},
		catalog.Field{Key: OptOperGroups, Label: "Operator groups", Type: catalog.Text, Store: catalog.StoreOption, ShowIf: on, Placeholder: grp},
		catalog.Field{Key: OptViewerGroups, Label: "Viewer groups", Type: catalog.Text, Store: catalog.StoreOption, ShowIf: on, Placeholder: grp},
		catalog.Field{Key: OptDefaultRole, Label: "Everyone else", Type: catalog.Select, Store: catalog.StoreOption, Default: "none", ShowIf: on,
			Choices: []catalog.Choice{{Value: "none", Label: "Cannot sign in"}, {Value: "viewer", Label: "Viewer"}, {Value: "operator", Label: "Operator"}},
			Help:    "The highest role of any matching group applies. Roles follow the groups at every sign-in."})
	return fs
}
