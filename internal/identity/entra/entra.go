// Package entra reads users and groups from Microsoft Entra ID (Azure AD) through Microsoft
// Graph, signed in with an app registration (client credentials).
package entra

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// Options and secrets.
const (
	OptTenant    = "tenant"
	OptClient    = "client_id"
	OptAuthority = "authority"
	SecretClient = "client_secret"
)

func init() {
	identity.Register(Provider{}, catalog.Vendor{
		Label: "Microsoft Entra ID", Order: 15, Summary: "Entra ID (Azure AD) users and groups through Microsoft Graph.",
		Help: "In the Entra admin center create an app registration, add a client secret and grant it the Microsoft Graph application permissions " +
			"User.Read.All and Group.Read.All (then Grant admin consent). Enter the tenant id, the application (client) id and the secret. Sovereign clouds: change the Graph address and the sign-in endpoint.",
		NameDefault: "entra-id", AddressLabel: "Microsoft Graph address", AddressDefault: "https://graph.microsoft.com",
		Fields: append([]catalog.Field{
			{Key: OptTenant, Label: "Tenant id", Type: catalog.Text, Store: catalog.StoreOption, Required: true, Placeholder: "contoso.onmicrosoft.com or a GUID"},
			{Key: OptClient, Label: "Application (client) id", Type: catalog.Text, Store: catalog.StoreOption, Required: true},
			{Key: SecretClient, Label: "Client secret", Type: catalog.Password, Store: catalog.StoreSecret, Required: true},
			{Key: OptAuthority, Label: "Sign-in endpoint", Type: catalog.Text, Store: catalog.StoreOption, Default: "https://login.microsoftonline.com"},
		}, sso.Fields(true, false)...),
	})
}

// Provider implements identity.Provider for Entra ID.
type Provider struct{}

// Kind implements identity.Provider.
func (Provider) Kind() string { return "entra" }

type client struct {
	h     *identity.HTTP
	graph string
	hdr   map[string]string
}

func login(ctx context.Context, t identity.Target, creds map[string]string) (*client, error) {
	o := t.Options
	graph, err := identity.BaseURL("Entra ID", orDefault(t.Address, "https://graph.microsoft.com"))
	if err != nil {
		return nil, err
	}
	tenant, id, secret := strings.TrimSpace(o[OptTenant]), strings.TrimSpace(o[OptClient]), creds[SecretClient]
	if tenant == "" || id == "" || secret == "" {
		return nil, errors.New("entra: set the tenant id, client id and client secret")
	}
	auth, err := identity.BaseURL("Entra ID", orDefault(o[OptAuthority], "https://login.microsoftonline.com"))
	if err != nil {
		return nil, err
	}
	h := identity.NewHTTP(t, "verify", 30*time.Second)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	err = h.PostForm(ctx, "Entra ID", auth+"/"+url.PathEscape(tenant)+"/oauth2/v2.0/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}, "scope": {graph + "/.default"}}, &tok)
	if err != nil {
		return nil, err
	}
	return &client{h: h, graph: graph, hdr: map[string]string{"Authorization": "Bearer " + tok.AccessToken}}, nil
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

type page struct {
	Next  string `json:"@odata.nextLink"`
	Value []struct {
		ID, DisplayName, Description string
		UPN                          string `json:"userPrincipalName"`
		Mail                         string `json:"mail"`
		Enabled                      *bool  `json:"accountEnabled"`
	} `json:"value"`
}

// Test gets the organisation record, which proves the token works and names the tenant.
func (Provider) Test(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	c, err := login(ctx, t, creds)
	if err != nil {
		return nil, err
	}
	var org struct {
		Value []struct {
			DisplayName string `json:"displayName"`
		} `json:"value"`
	}
	if _, err := c.h.GetJSON(ctx, "Entra ID", c.graph+"/v1.0/organization?$select=displayName", c.hdr, &org); err != nil {
		return nil, err
	}
	info := "Entra ID"
	if len(org.Value) > 0 {
		info += " · " + org.Value[0].DisplayName
	}
	return &identity.Result{Info: info}, nil
}

// Read lists users and groups, following Graph's paging.
func (Provider) Read(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	c, err := login(ctx, t, creds)
	if err != nil {
		return nil, err
	}
	d := &identity.Directory{TakenAt: time.Now().UTC(), Product: "Entra ID"}
	next := c.graph + "/v1.0/users?$top=999&$select=id,userPrincipalName,displayName,mail,accountEnabled"
	for next != "" && !d.Truncated {
		var p page
		if _, err := c.h.GetJSON(ctx, "Entra ID", next, c.hdr, &p); err != nil {
			return nil, err
		}
		for _, u := range p.Value {
			d.AddUser(identity.User{ID: u.ID, Name: u.UPN, DisplayName: u.DisplayName, Email: u.Mail, Enabled: u.Enabled == nil || *u.Enabled})
		}
		next = p.Next
	}
	usersCut := d.Truncated
	next = c.graph + "/v1.0/groups?$top=999&$select=id,displayName,description"
	for next != "" && len(d.Groups) < identity.MaxGroups {
		var p page
		if _, err := c.h.GetJSON(ctx, "Entra ID", next, c.hdr, &p); err != nil {
			return nil, err
		}
		for _, g := range p.Value {
			d.AddGroup(identity.Group{ID: g.ID, Name: g.DisplayName, Description: g.Description, Members: -1})
		}
		next = p.Next
	}
	d.Truncated = d.Truncated || usersCut
	d.Sort()
	return &identity.Result{Directory: d, Info: identity.Summary(d)}, nil
}
