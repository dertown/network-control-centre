package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/dertown/network-control-centre/internal/auth"
	"github.com/dertown/network-control-centre/internal/identity"
)

func TestRoleMapping(t *testing.T) {
	opts := map[string]string{OptAdminGroups: "NCC-Admins", OptOperGroups: "netops\nhelpdesk", OptViewerGroups: "staff"}
	m := MappingFrom(opts)
	for _, c := range []struct {
		groups []string
		want   string
	}{
		{[]string{"staff", "ncc-admins"}, auth.RoleAdmin}, // highest wins, names ignore case
		{[]string{"HelpDesk"}, auth.RoleOperator},
		{[]string{"staff"}, auth.RoleViewer},
		{[]string{"strangers"}, ""},
		{nil, ""},
	} {
		if got := m.Role(c.groups); got != c.want {
			t.Errorf("%v: got %q want %q", c.groups, got, c.want)
		}
	}
	opts[OptDefaultRole] = "viewer"
	if got := MappingFrom(opts).Role([]string{"nobody"}); got != auth.RoleViewer {
		t.Errorf("default role: %q", got)
	}
	// an admin can never be the default: that would make every account an admin
	opts[OptDefaultRole] = "admin"
	if got := MappingFrom(opts).Role([]string{"nobody"}); got != "" {
		t.Errorf("admin default accepted: %q", got)
	}
}

func TestAccountClaims(t *testing.T) {
	tg := identity.Target{Kind: "okta", Options: map[string]string{}}
	a, err := Account(tg, map[string]any{"sub": "u1", "preferred_username": "ann@x.io", "email": "ann@x.io", "name": "Ann", "groups": []any{"a", "b"}})
	if err != nil || a.Name != "ann@x.io" || a.DisplayName != "Ann" || len(a.Groups) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	// an unverified address is not kept, and the name falls back to the subject
	a, _ = Account(tg, map[string]any{"sub": "u2", "email": "x@y.z", "email_verified": false})
	if a.Email != "" || a.Name != "u2" {
		t.Fatalf("%+v", a)
	}
	if _, err := Account(tg, map[string]any{}); err == nil {
		t.Fatal("a token naming nobody was accepted")
	}
	tg.Options[OptGroupsClaim] = "roles"
	a, _ = Account(tg, map[string]any{"sub": "u", "roles": "x, y"})
	if len(a.Groups) != 2 {
		t.Fatalf("string claim: %+v", a.Groups)
	}
	g := identity.Target{Kind: "google", Options: map[string]string{OptDomain: "Example.com"}}
	if _, err := Account(g, map[string]any{"sub": "1", "email": "a@gmail.com"}); err == nil {
		t.Fatal("a personal Google account got in")
	}
	if _, err := Account(g, map[string]any{"sub": "1", "email": "a@example.com", "hd": "example.com"}); err != nil {
		t.Fatal(err)
	}
}

func TestIssuer(t *testing.T) {
	for _, c := range []struct {
		tg   identity.Target
		want string
	}{
		{identity.Target{Kind: "entra", Options: map[string]string{"tenant": "t1"}}, "https://login.microsoftonline.com/t1/v2.0"},
		{identity.Target{Kind: "okta", Address: "https://x.okta.com/"}, "https://x.okta.com"},
		{identity.Target{Kind: "keycloak", Address: "https://kc/", Options: map[string]string{"realm": "lab"}}, "https://kc/realms/lab"},
		{identity.Target{Kind: "google"}, "https://accounts.google.com"},
	} {
		if got, err := Issuer(c.tg); err != nil || got != c.want {
			t.Errorf("%s: %q %v", c.tg.Kind, got, err)
		}
	}
	if _, err := Issuer(identity.Target{Kind: "ldap"}); err == nil {
		t.Error("ldap has no issuer")
	}
}

// fakeIdP is an OpenID Connect provider (a Keycloak realm) that signs the ID tokens it hands out.
type fakeIdP struct {
	*httptest.Server
	key       *rsa.PrivateKey
	challenge string
	nonce     string
	groups    []string
}

func newIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux)
	iss := f.URL + "/realms/lab"
	mux.HandleFunc("/realms/lab/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/realms/lab/certs", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/realms/lab/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		raw, _ := jwt.Signed(sig).Claims(jwt.Claims{Issuer: iss, Subject: "u1", Audience: jwt.Audience{"ncc-signin"},
			Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now())}).
			Claims(map[string]any{"nonce": f.nonce, "preferred_username": "derek", "email": "derek@izanami.org", "groups": f.groups}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})
	t.Cleanup(f.Close)
	return f
}

func TestOIDCFlow(t *testing.T) {
	idp := newIdP(t)
	tg := identity.Target{ID: 7, Kind: "keycloak", Address: idp.URL, Options: map[string]string{"realm": "lab", OptClientID: "ncc-signin", "tls": "pin"}}
	creds := map[string]string{SecretClient: "s3cret"}
	var f Flow
	begin := func() (state string) {
		next, err := f.Begin(context.Background(), tg, creds, "https://ncc.lan/api/sso/7/callback")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(next)
		q := u.Query()
		if !strings.HasPrefix(next, idp.URL+"/realms/lab/auth?") || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "ncc-signin" ||
			q.Get("redirect_uri") != "https://ncc.lan/api/sso/7/callback" || !strings.Contains(q.Get("scope"), "groups") {
			t.Fatalf("authorization URL: %s", next)
		}
		idp.challenge, idp.nonce = q.Get("code_challenge"), q.Get("nonce")
		return q.Get("state")
	}

	idp.groups = []string{"netops"}
	state := begin()
	acct, err := f.Finish(context.Background(), tg, creds, state, "good-code")
	if err != nil || acct.Name != "derek" || acct.Email != "derek@izanami.org" || len(acct.Groups) != 1 || acct.Groups[0] != "netops" {
		t.Fatalf("%+v %v", acct, err)
	}
	// a state works once
	if _, err := f.Finish(context.Background(), tg, creds, state, "good-code"); err == nil {
		t.Fatal("state reused")
	}
	// an unknown state, a wrong code and a different connection are refused
	if _, err := f.Finish(context.Background(), tg, creds, "forged", "good-code"); err == nil {
		t.Fatal("forged state accepted")
	}
	state = begin()
	if _, err := f.Finish(context.Background(), tg, creds, state, "bad-code"); err == nil {
		t.Fatal("bad code accepted")
	}
	state = begin()
	other := tg
	other.ID = 8
	if _, err := f.Finish(context.Background(), other, creds, state, "good-code"); err == nil {
		t.Fatal("state of another connection accepted")
	}
	// an ID token answering another sign-in (wrong nonce) is refused
	state = begin()
	idp.nonce = "someone-elses"
	if _, err := f.Finish(context.Background(), tg, creds, state, "good-code"); err == nil {
		t.Fatal("wrong nonce accepted")
	}
	// expired attempts are refused
	state = begin()
	f.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := f.Finish(context.Background(), tg, creds, state, "good-code"); err == nil {
		t.Fatal("expired attempt accepted")
	}
}
