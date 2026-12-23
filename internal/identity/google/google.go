// Package google reads users and groups from Google Workspace through the Admin SDK Directory
// API, signed in with a service account that has domain-wide delegation.
package google

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	OptAdmin  = "admin_email"
	SecretKey = "service_account_key"
	scopes    = "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly"
)

func init() {
	identity.Register(Provider{}, catalog.Vendor{
		Label: "Google Workspace", Order: 45, Summary: "Google Workspace users and groups through the Admin SDK.",
		Help: "In Google Cloud create a service account in a project with the Admin SDK API enabled and download its JSON key. " +
			"In the Workspace Admin console (Security → API controls → Domain-wide delegation) authorise the service account's client id for the scopes " +
			"admin.directory.user.readonly and admin.directory.group.readonly. Enter an administrator's address NCC may act as, and paste the JSON key.",
		NameDefault: "google-workspace", AddressLabel: "Admin SDK address", AddressDefault: "https://admin.googleapis.com",
		Fields: append([]catalog.Field{
			{Key: OptAdmin, Label: "Administrator to act as", Type: catalog.Text, Store: catalog.StoreOption, Required: true, Placeholder: "admin@example.com"},
			{Key: SecretKey, Label: "Service account JSON key", Type: catalog.Password, Store: catalog.StoreSecret, Required: true},
		}, sso.Fields(true, true)...),
	})
}

// Provider implements identity.Provider for Google Workspace.
type Provider struct{}

// Kind implements identity.Provider.
func (Provider) Kind() string { return "google" }

type saKey struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// assertion builds the signed JWT that is exchanged for an access token.
func assertion(k saKey, subject string, now time.Time) (string, error) {
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return "", errors.New("google: the service account key has no private key")
	}
	pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", errors.New("google: can't read the service account's private key")
	}
	rk, ok := pk.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("google: the service account's key is not an RSA key")
	}
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{"iss": k.ClientEmail, "sub": subject, "scope": scopes, "aud": k.TokenURI,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return in + "." + enc.EncodeToString(sig), nil
}

func login(ctx context.Context, t identity.Target, creds map[string]string) (*identity.HTTP, string, map[string]string, error) {
	base := "https://admin.googleapis.com"
	if strings.TrimSpace(t.Address) != "" {
		var err error
		if base, err = identity.BaseURL("Google Workspace", t.Address); err != nil {
			return nil, "", nil, err
		}
	}
	admin := strings.TrimSpace(t.Options[OptAdmin])
	var k saKey
	if admin == "" || json.Unmarshal([]byte(creds[SecretKey]), &k) != nil || k.ClientEmail == "" {
		return nil, "", nil, errors.New("google: set the administrator's address and paste the service account's JSON key")
	}
	if k.TokenURI == "" {
		k.TokenURI = "https://oauth2.googleapis.com/token"
	}
	jwt, err := assertion(k, admin, time.Now())
	if err != nil {
		return nil, "", nil, err
	}
	h := identity.NewHTTP(t, "verify", 30*time.Second)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := h.PostForm(ctx, "Google Workspace", k.TokenURI, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}, &tok); err != nil {
		return nil, "", nil, err
	}
	return h, base, map[string]string{"Authorization": "Bearer " + tok.AccessToken}, nil
}

// Test reads one user.
func (Provider) Test(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	h, base, hdr, err := login(ctx, t, creds)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if _, err := h.GetJSON(ctx, "Google Workspace", base+"/admin/directory/v1/users?customer=my_customer&maxResults=1", hdr, &out); err != nil {
		return nil, err
	}
	return &identity.Result{Info: "Google Workspace · acting as " + t.Options[OptAdmin]}, nil
}

// Read lists users and groups, following page tokens.
func (Provider) Read(ctx context.Context, t identity.Target, creds map[string]string) (*identity.Result, error) {
	h, base, hdr, err := login(ctx, t, creds)
	if err != nil {
		return nil, err
	}
	d := &identity.Directory{TakenAt: time.Now().UTC(), Product: "Google Workspace"}
	tokenQ := ""
	for !d.Truncated {
		var out struct {
			Users []struct {
				ID, PrimaryEmail string
				Suspended        bool
				Name             struct{ FullName string }
			}
			NextPageToken string
		}
		if _, err := h.GetJSON(ctx, "Google Workspace", base+"/admin/directory/v1/users?customer=my_customer&maxResults=500"+tokenQ, hdr, &out); err != nil {
			return nil, err
		}
		for _, u := range out.Users {
			st := ""
			if u.Suspended {
				st = "SUSPENDED"
			}
			d.AddUser(identity.User{ID: u.ID, Name: u.PrimaryEmail, DisplayName: u.Name.FullName, Email: u.PrimaryEmail, Enabled: !u.Suspended, Status: st})
		}
		if out.NextPageToken == "" {
			break
		}
		tokenQ = "&pageToken=" + url.QueryEscape(out.NextPageToken)
	}
	usersCut := d.Truncated
	tokenQ = ""
	for len(d.Groups) < identity.MaxGroups {
		var out struct {
			Groups []struct {
				ID, Email, Name, Description string
				DirectMembersCount           string
			}
			NextPageToken string
		}
		if _, err := h.GetJSON(ctx, "Google Workspace", base+"/admin/directory/v1/groups?customer=my_customer&maxResults=200"+tokenQ, hdr, &out); err != nil {
			return nil, err
		}
		for _, g := range out.Groups {
			n, err := strconv.Atoi(g.DirectMembersCount)
			if err != nil {
				n = -1
			}
			d.AddGroup(identity.Group{ID: g.ID, Name: g.Email, Description: g.Name, Members: n})
		}
		if out.NextPageToken == "" {
			break
		}
		tokenQ = "&pageToken=" + url.QueryEscape(out.NextPageToken)
	}
	d.Truncated = d.Truncated || usersCut
	d.Sort()
	return &identity.Result{Directory: d, Info: identity.Summary(d)}, nil
}
