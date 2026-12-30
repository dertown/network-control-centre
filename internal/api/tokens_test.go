package api_test

import (
	"net/http"
	"net/http/cookiejar"
	"testing"
)

func TestAPITokens(t *testing.T) {
	ncc, _ := newNCC(t)
	defer ncc.Close()
	setup := &client{t: t, base: ncc.URL, hc: http.DefaultClient}
	if code := setup.do("POST", "/api/setup", map[string]string{"username": "derek", "password": "first-password-1", "vault_passphrase": "vault passphrase 1"}, nil); code != 201 {
		t.Fatalf("setup: %d", code)
	}
	jar, _ := cookiejar.New(nil)
	admin := &client{t: t, base: ncc.URL, hc: &http.Client{Jar: jar}}
	var out struct {
		CSRF string `json:"csrf"`
	}
	admin.do("POST", "/api/login", map[string]string{"username": "derek", "password": "first-password-1"}, &out)
	admin.csrf = out.CSRF

	create := func(name, role string, days int) (int, string, int64) {
		var res struct {
			Secret string `json:"secret"`
			Token  struct {
				ID int64 `json:"id"`
			} `json:"token"`
		}
		code := admin.do("POST", "/api/tokens", map[string]any{"name": name, "role": role, "days": days}, &res)
		return code, res.Secret, res.Token.ID
	}
	if code, _, _ := create("", "viewer", 30); code != 400 {
		t.Fatalf("empty name: %d", code)
	}
	if code, _, _ := create("x", "viewer", 4000); code != 400 {
		t.Fatalf("too long: %d", code)
	}
	code, viewer, viewerID := create("ci-read", "viewer", 30)
	if code != 201 || len(viewer) < 20 {
		t.Fatalf("create: %d %q", code, viewer)
	}
	if code, _, _ := create("ci-read", "viewer", 30); code != 400 {
		t.Fatalf("duplicate name: %d", code)
	}
	_, adminTok, _ := create("ci-admin", "admin", 30)

	bearer := func(secret, method, path string) int {
		req, _ := http.NewRequest(method, ncc.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// a token works with no cookie and no CSRF header
	if c := bearer(viewer, "GET", "/api/audit"); c != 403 {
		t.Fatalf("viewer token reading the admin-only audit log: %d", c)
	}
	if c := bearer(adminTok, "GET", "/api/audit"); c != 200 {
		t.Fatalf("admin token: %d", c)
	}
	if c := bearer("ncc_bogus", "GET", "/api/audit"); c != 401 {
		t.Fatalf("bogus token: %d", c)
	}
	// tokens never manage accounts or tokens
	for _, p := range []string{"/api/users", "/api/tokens", "/api/me"} {
		if c := bearer(adminTok, "GET", p); c != 403 {
			t.Fatalf("token on %s: %d", p, c)
		}
	}
	// revoked tokens stop working
	if c := admin.do("DELETE", "/api/tokens/"+itoa(viewerID), nil, nil); c != 200 {
		t.Fatalf("revoke: %d", c)
	}
	if c := bearer(viewer, "GET", "/api/audit"); c != 401 {
		t.Fatalf("revoked token: %d", c)
	}
	var list []struct{ Name string }
	admin.do("GET", "/api/tokens", nil, &list)
	if len(list) != 1 || list[0].Name != "ci-admin" {
		t.Fatalf("list: %+v", list)
	}
}
