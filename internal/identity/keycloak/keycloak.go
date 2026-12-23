// Package keycloak reads users and groups from a Keycloak realm through its Admin REST API,
// signed in with a service-account client (client credentials).
package keycloak

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// Options and secrets.
const (
	OptRealm     = "realm"
	OptClient    = "client_id"
	SecretClient = "client_secret"
)

func init() {
	identity.Register(Provider{}, catalog.Vendor{
		Label: "Keycloak", Order: 35, Summary: "Keycloak realm users and groups through the Admin API.",
		Help: "In the realm create a confidential client, turn on Service accounts roles and, on the service account's Role mapping tab, " +
			"assign realm-management roles view-users and query-groups (or view-realm). Enter the client id and its secret. Older Keycloak versions " +
			"serve under /auth: include it in the address.",
		NameDefault: "keycloak", AddressLabel: "Keycloak URL", AddressPlaceholder: "https://keycloak.example.com",
		Fields: append([]catalog.Field{
			catalog.TLSField("verify"),
			{Key: OptRealm, Label: "Realm", Type: catalog.Text, Store: catalog.StoreOption, Required: true, Default: "master"},
			{Key: OptClient, Label: "Client id", Type: catalog.Text, Store: catalog.StoreOption, Required: true},
			{Key: SecretClient, Label: "Client secret", Type: catalog.Password, Store: catalog.StoreSecret, Required: true},
		}, sso.Fields(true, false)...),
	})
}

// Provider implements identity.Provider for Keycloak.
type Provider struct{}

// Kind implements identity.Provider.
func (Provider) Kind() string { return "keycloak" }

type session struct {
	h     *identity.HTTP
	admin string // .../admin/realms/{realm}
	hdr   map[string]string
}

func login(ctx context.Context, t identity.Target, creds map[string]string) (*session, *identity.Result, error) {
	base, err := identity.BaseURL("Keycloak", t.Address)
	if err != nil {
		return nil, nil, err
	}
	realm, id, secret := strings.TrimSpace(t.Options[OptRealm]), strings.TrimSpace(t.Options[OptClient]), creds[SecretClient]
	if realm == "" || id == "" || secret == "" {
		return nil, nil, errors.New("keycloak: set the realm, client id and client secret")
	}
	h := identity.NewHTTP(t, "", 30*time.Second)
	res := &identity.Result{}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	err = h.PostForm(ctx, "Keycloak", base+"/realms/"+url.PathEscape(realm)+"/protocol/openid-connect/token",
		url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}, &tok)
	h.Pin(res)
	if err != nil {
		return nil, res, err
	}
	return &session{h: h, admin: base + "/admin/realms/" + url.PathEscape(realm), hdr: map[string]string{"Authorization": "Bearer " + tok.AccessToken}}, res, nil
}

// Test signs in and reads the user count.
func (Provider) Test(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	s, res, err := login(ctx, t, creds)
	if err != nil {
		return res, err
	}
	var n int
	if _, err := s.h.GetJSON(ctx, "Keycloak", s.admin+"/users/count", s.hdr, &n); err != nil {
		return res, err
	}
	res.Info = "Keycloak realm " + t.Options[OptRealm] + " · " + strconv.Itoa(n) + " users"
	return res, nil
}

type kcGroup struct {
	ID, Name  string
	Path      string
	SubGroups []kcGroup `json:"subGroups"`
}

// Read lists users and groups (sub-groups are flattened and named by their path).
func (Provider) Read(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	s, res, err := login(ctx, t, creds)
	if err != nil {
		return res, err
	}
	d := &identity.Directory{TakenAt: time.Now().UTC(), Product: "Keycloak"}
	const size = 500
	for first := 0; !d.Truncated; first += size {
		var us []struct {
			ID, Username, FirstName, LastName, Email string
			Enabled                                  bool
		}
		if _, err := s.h.GetJSON(ctx, "Keycloak", s.admin+"/users?briefRepresentation=true&first="+strconv.Itoa(first)+"&max="+strconv.Itoa(size), s.hdr, &us); err != nil {
			return res, err
		}
		for _, u := range us {
			d.AddUser(identity.User{ID: u.ID, Name: u.Username, DisplayName: strings.TrimSpace(u.FirstName + " " + u.LastName), Email: u.Email, Enabled: u.Enabled})
		}
		if len(us) < size {
			break
		}
	}
	usersCut := d.Truncated
	var gs []kcGroup
	if _, err := s.h.GetJSON(ctx, "Keycloak", s.admin+"/groups?briefRepresentation=true&max=1000", s.hdr, &gs); err != nil {
		return res, err
	}
	var walk func(gs []kcGroup)
	walk = func(gs []kcGroup) {
		for _, g := range gs {
			d.AddGroup(identity.Group{ID: g.ID, Name: strings.TrimPrefix(g.Path, "/"), Members: -1})
			walk(g.SubGroups)
		}
	}
	walk(gs)
	d.Truncated = d.Truncated || usersCut
	d.Sort()
	res.Directory, res.Info = d, identity.Summary(d)
	return res, nil
}
