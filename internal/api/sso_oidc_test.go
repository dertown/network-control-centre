package api_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/sso"

	_ "github.com/dertown/network-control-centre/internal/identity/keycloak"
)

// TestOIDCSignIn walks a person through a Keycloak realm: NCC sends them to the realm, the realm
// sends them back with a code, and NCC starts a session with the role their group maps to.
func TestOIDCSignIn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var challenge, nonce string
	groups := []string{"netops"}
	mux := http.NewServeMux()
	idp := httptest.NewTLSServer(mux)
	defer idp.Close()
	iss := idp.URL + "/realms/lab"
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
		if r.Form.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		raw, _ := jwt.Signed(sig).Claims(jwt.Claims{Issuer: iss, Subject: "u1", Audience: jwt.Audience{"ncc-signin"},
			Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now())}).
			Claims(map[string]any{"nonce": nonce, "preferred_username": "derek", "email": "derek@izanami.org", "groups": groups}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})

	c := adminClient(t)
	var tgt core.Target
	if code := c.do("POST", "/api/targets", map[string]any{"kind": "keycloak", "category": "identity", "name": "realm", "address": idp.URL,
		"credentials": map[string]string{"client_secret": "svc", sso.SecretClient: "s3cret"},
		"options": map[string]string{"realm": "lab", "client_id": "ncc-svc", "tls": "pin", sso.OptEnabled: "on", sso.OptClientID: "ncc-signin",
			sso.OptAdminGroups: "ncc-admins", sso.OptOperGroups: "netops"}}, &tgt); code != 201 {
		t.Fatalf("create: %d", code)
	}
	id := strconv.FormatInt(tgt.ID, 10)

	var setup struct {
		SSO []struct{ ID int64 } `json:"sso"`
	}
	c.do("GET", "/api/setup", nil, &setup)
	if len(setup.SSO) != 1 || setup.SSO[0].ID != tgt.ID {
		t.Fatalf("login page buttons: %+v", setup)
	}
	var idn struct {
		Sources []struct {
			SignIn      bool   `json:"signin"`
			RedirectURI string `json:"redirect_uri"`
		} `json:"sources"`
	}
	c.do("GET", "/api/identity", nil, &idn)
	if len(idn.Sources) != 1 || !idn.Sources[0].SignIn || !strings.HasSuffix(idn.Sources[0].RedirectURI, "/api/sso/"+id+"/callback") {
		t.Fatalf("identity page: %+v", idn)
	}

	jar, _ := cookiejar.New(nil)
	p := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) *http.Response {
		resp, err := p.Get(c.base + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	start := func() string {
		resp := get("/api/sso/" + id + "/start")
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 302 || !strings.HasPrefix(loc.String(), iss+"/auth?") {
			t.Fatalf("start: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		q := loc.Query()
		challenge, nonce = q.Get("code_challenge"), q.Get("nonce")
		return q.Get("state")
	}

	// a failed sign-in comes back to the login page with the reason, and nobody is signed in
	state := start()
	if resp := get("/api/sso/" + id + "/callback?code=bad&state=" + url.QueryEscape(state)); !strings.HasPrefix(resp.Header.Get("Location"), "/?sso_error=") {
		t.Fatalf("bad code: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp := get("/api/me"); resp.StatusCode != 401 {
		t.Fatalf("signed in after a failure: %d", resp.StatusCode)
	}

	// netops is an operator
	state = start()
	resp := get("/api/sso/" + id + "/callback?code=good-code&state=" + url.QueryEscape(state))
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	r, err := p.Get(c.base + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var me struct {
		User struct{ Username, Role, Source string } `json:"user"`
	}
	json.NewDecoder(r.Body).Decode(&me)
	if me.User.Username != "derek" || me.User.Role != "operator" || me.User.Source != "target:"+id {
		t.Fatalf("session: %+v", me)
	}

	// a person in no mapped group is turned away
	groups = []string{"interns"}
	state = start()
	if resp := get("/api/sso/" + id + "/callback?code=good-code&state=" + url.QueryEscape(state)); !strings.HasPrefix(resp.Header.Get("Location"), "/?sso_error=") {
		t.Fatalf("unmapped group: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
