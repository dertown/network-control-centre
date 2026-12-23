package sso

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/dertown/network-control-centre/internal/identity"
)

// IsOIDC reports whether a connection kind signs people in through OpenID Connect.
func IsOIDC(kind string) bool {
	switch kind {
	case "entra", "okta", "keycloak", "google":
		return true
	}
	return false
}

// Issuer is the OpenID Connect issuer address of a connection.
func Issuer(t identity.Target) (string, error) {
	o := t.Options
	switch t.Kind {
	case "entra":
		tenant := strings.TrimSpace(o["tenant"])
		if tenant == "" {
			return "", errors.New("entra: the tenant id is not set")
		}
		auth := strings.TrimRight(strings.TrimSpace(o["authority"]), "/")
		if auth == "" {
			auth = "https://login.microsoftonline.com"
		}
		return auth + "/" + tenant + "/v2.0", nil
	case "okta":
		return identity.BaseURL("Okta", t.Address)
	case "keycloak":
		base, err := identity.BaseURL("Keycloak", t.Address)
		if err != nil {
			return "", err
		}
		realm := strings.TrimSpace(o["realm"])
		if realm == "" {
			return "", errors.New("keycloak: the realm is not set")
		}
		return base + "/realms/" + realm, nil
	case "google":
		return "https://accounts.google.com", nil
	}
	return "", fmt.Errorf("%s does not sign people in through OpenID Connect", t.Kind)
}

// Flow runs sign-ins that are under way: the state each redirect carries, remembered until the
// person comes back.
type Flow struct {
	mu      sync.Mutex
	pending map[string]*attempt
	// Now is the clock; tests move it.
	Now func() time.Time
}

type attempt struct {
	target   int64
	nonce    string
	verifier string
	redirect string
	expires  time.Time
}

const attemptTTL = 10 * time.Minute

func (f *Flow) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func randString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// setup discovers the provider and builds the OAuth client for a connection.
func setup(ctx context.Context, t identity.Target, creds map[string]string, redirect string) (context.Context, *oidc.Provider, *oauth2.Config, error) {
	issuer, err := Issuer(t)
	if err != nil {
		return nil, nil, nil, err
	}
	id, secret := strings.TrimSpace(t.Options[OptClientID]), creds[SecretClient]
	if id == "" || secret == "" {
		return nil, nil, nil, errors.New("set the sign-in client id and secret of this connection")
	}
	mode := "verify" // cloud services have public certificates; Keycloak follows its own setting
	if t.Kind == "keycloak" {
		mode = ""
	}
	ctx = oidc.ClientContext(ctx, identity.NewHTTP(t, mode, 20*time.Second).C)
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("can't reach the sign-in service at %s: %w", issuer, err)
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	if t.Kind == "okta" || t.Kind == "keycloak" {
		scopes = append(scopes, "groups")
	}
	return ctx, p, &oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: redirect, Scopes: scopes}, nil
}

// Begin starts a sign-in and returns the provider's page to send the person to.
func (f *Flow) Begin(ctx context.Context, t identity.Target, creds map[string]string, redirect string) (string, error) {
	_, _, cfg, err := setup(ctx, t, creds, redirect)
	if err != nil {
		return "", err
	}
	state := randString()
	a := &attempt{target: t.ID, nonce: randString(), verifier: oauth2.GenerateVerifier(), redirect: redirect, expires: f.now().Add(attemptTTL)}
	f.mu.Lock()
	if f.pending == nil {
		f.pending = map[string]*attempt{}
	}
	for k, v := range f.pending { // forget attempts nobody came back for
		if f.now().After(v.expires) {
			delete(f.pending, k)
		}
	}
	if len(f.pending) > 1000 {
		f.mu.Unlock()
		return "", errors.New("too many sign-ins under way; try again in a few minutes")
	}
	f.pending[state] = a
	f.mu.Unlock()
	return cfg.AuthCodeURL(state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier)), nil
}

// Finish completes a sign-in the provider sent the person back from, and returns who they are.
func (f *Flow) Finish(ctx context.Context, t identity.Target, creds map[string]string, state, code string) (*identity.Account, error) {
	f.mu.Lock()
	a := f.pending[state]
	delete(f.pending, state) // a state works once
	f.mu.Unlock()
	if a == nil || a.target != t.ID || f.now().After(a.expires) {
		return nil, errors.New("this sign-in has expired or was not started here; start again")
	}
	if code == "" {
		return nil, errors.New("the provider sent no sign-in code")
	}
	ctx, p, cfg, err := setup(ctx, t, creds, a.redirect)
	if err != nil {
		return nil, err
	}
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(a.verifier))
	if err != nil {
		return nil, fmt.Errorf("the provider refused the sign-in code: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("the provider sent no ID token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("the ID token is not valid: %w", err)
	}
	if idt.Nonce != a.nonce {
		return nil, errors.New("the ID token answers a different sign-in")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	return Account(t, claims)
}

// Account reads who a verified ID token's claims describe, and checks the provider-specific rules.
func Account(t identity.Target, claims map[string]any) (*identity.Account, error) {
	str := func(k string) string { s, _ := claims[k].(string); return strings.TrimSpace(s) }
	email := str("email")
	if v, ok := claims["email_verified"].(bool); ok && !v {
		email = "" // an address the provider has not verified proves nothing
	}
	if t.Kind == "google" {
		dom := strings.ToLower(strings.TrimSpace(t.Options[OptDomain]))
		if dom == "" || strings.ToLower(str("hd")) != dom {
			return nil, fmt.Errorf("only accounts of %s can sign in", dom)
		}
	}
	name := str("preferred_username")
	if name == "" {
		name = email
	}
	if name == "" {
		name = str("sub")
	}
	if name == "" {
		return nil, errors.New("the ID token names nobody")
	}
	claim := strings.TrimSpace(t.Options[OptGroupsClaim])
	if claim == "" {
		claim = "groups"
	}
	acct := &identity.Account{Name: name, DisplayName: str("name"), Email: email}
	switch g := claims[claim].(type) {
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok {
				acct.Groups = append(acct.Groups, s)
			}
		}
	case string:
		acct.Groups = split(g)
	}
	return acct, nil
}
