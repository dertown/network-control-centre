// Package okta reads users and groups from an Okta org with an API token.
package okta

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// SecretToken is the API token's key in the vault.
const SecretToken = "api_token"

func init() {
	identity.Register(Provider{}, catalog.Vendor{
		Label: "Okta", Order: 25, Summary: "Okta users and groups through the Okta API.",
		Help: "In the Okta admin console open Security → API → Tokens and create a token for a read-only administrator " +
			"(the Read-only Administrator role is enough). The address is your Okta URL, for example https://example.okta.com.",
		NameDefault: "okta", AddressLabel: "Okta URL", AddressPlaceholder: "https://example.okta.com",
		Fields: append([]catalog.Field{{Key: SecretToken, Label: "API token", Type: catalog.Token, Store: catalog.StoreSecret, Required: true}}, sso.Fields(true, false)...),
	})
}

// Provider implements identity.Provider for Okta.
type Provider struct{}

// Kind implements identity.Provider.
func (Provider) Kind() string { return "okta" }

var nextRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func setup(t identity.Target, creds map[string]string) (*identity.HTTP, string, map[string]string, error) {
	base, err := identity.BaseURL("Okta", t.Address)
	if err != nil {
		return nil, "", nil, err
	}
	tok := strings.TrimSpace(creds[SecretToken])
	if tok == "" {
		return nil, "", nil, errors.New("okta: no API token is saved")
	}
	return identity.NewHTTP(t, "verify", 30*time.Second), base, map[string]string{"Authorization": "SSWS " + tok}, nil
}

// Test reads one user, which proves the token and the address.
func (Provider) Test(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	h, base, hdr, err := setup(t, creds)
	if err != nil {
		return nil, err
	}
	var us []map[string]any
	if _, err := h.GetJSON(ctx, "Okta", base+"/api/v1/users?limit=1", hdr, &us); err != nil {
		return nil, err
	}
	return &identity.Result{Info: "Okta · " + strings.TrimPrefix(base, "https://")}, nil
}

// Read lists users and groups, following Okta's Link headers.
func (Provider) Read(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	h, base, hdr, err := setup(t, creds)
	if err != nil {
		return nil, err
	}
	d := &identity.Directory{TakenAt: time.Now().UTC(), Product: "Okta"}
	next := base + "/api/v1/users?limit=200"
	for next != "" && !d.Truncated {
		var us []struct {
			ID, Status string
			Profile    struct {
				Login, Email, FirstName, LastName, DisplayName string
			}
		}
		h2, err := h.GetJSON(ctx, "Okta", next, hdr, &us)
		if err != nil {
			return nil, err
		}
		for _, u := range us {
			name := u.Profile.DisplayName
			if name == "" {
				name = strings.TrimSpace(u.Profile.FirstName + " " + u.Profile.LastName)
			}
			d.AddUser(identity.User{ID: u.ID, Name: u.Profile.Login, DisplayName: name, Email: u.Profile.Email,
				Enabled: u.Status == "ACTIVE" || u.Status == "PASSWORD_EXPIRED" || u.Status == "RECOVERY", Status: u.Status})
		}
		next = linkNext(h2.Values("Link"))
	}
	usersCut := d.Truncated
	next = base + "/api/v1/groups?limit=200"
	for next != "" && len(d.Groups) < identity.MaxGroups {
		var gs []struct {
			ID      string
			Profile struct{ Name, Description string }
		}
		h2, err := h.GetJSON(ctx, "Okta", next, hdr, &gs)
		if err != nil {
			return nil, err
		}
		for _, g := range gs {
			d.AddGroup(identity.Group{ID: g.ID, Name: g.Profile.Name, Description: g.Profile.Description, Members: -1})
		}
		next = linkNext(h2.Values("Link"))
	}
	d.Truncated = d.Truncated || usersCut
	d.Sort()
	return &identity.Result{Directory: d, Info: identity.Summary(d)}, nil
}

func linkNext(links []string) string {
	for _, l := range links {
		if m := nextRe.FindStringSubmatch(l); m != nil {
			return m[1]
		}
	}
	return ""
}
