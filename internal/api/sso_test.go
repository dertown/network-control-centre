package api_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"sync"
	"testing"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// testDir is a directory that knows two people; the tests change their groups.
type testDir struct {
	mu     sync.Mutex
	groups map[string][]string
}

var dir = &testDir{groups: map[string][]string{}}

func (*testDir) Kind() string { return "testdir" }
func (*testDir) Test(context.Context, identity.Target, map[string]string) (*identity.Result, error) {
	return &identity.Result{Info: "test directory"}, nil
}
func (*testDir) Read(context.Context, identity.Target, map[string]string) (*identity.Result, error) {
	return &identity.Result{Info: "test directory"}, nil
}
func (d *testDir) Authenticate(_ context.Context, _ identity.Target, creds map[string]string, user, pw string) (*identity.Account, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.groups[user]
	if !ok || pw != "directory-password" || creds["password"] != "svc-pw" {
		return nil, identity.ErrRejected
	}
	return &identity.Account{Name: user, Email: user + "@izanami.org", Groups: g}, nil
}
func (d *testDir) set(user string, groups ...string) {
	d.mu.Lock()
	d.groups[user] = groups
	d.mu.Unlock()
}

func init() {
	identity.Register(dir, catalog.Vendor{Label: "Test directory", NameDefault: "testdir", AddressKind: catalog.AddressHost,
		Fields: append([]catalog.Field{{Key: "password", Label: "Password", Type: catalog.Password, Store: catalog.StoreSecret}}, sso.Fields(false, false)...)})
}

func TestDirectorySignIn(t *testing.T) {
	c := adminClient(t)
	dir.set("ann", "netops")
	dir.set("bob", "interns")
	dir.set("carol", "ncc-admins")
	dir.set("admin", "ncc-admins") // same name as the local admin

	var tgt core.Target
	if code := c.do("POST", "/api/targets", map[string]any{"kind": "testdir", "category": "identity", "name": "lab-dir", "address": "dir.lan",
		"credentials": map[string]string{"password": "svc-pw"}, "options": map[string]string{
			sso.OptAdminGroups: "ncc-admins", sso.OptOperGroups: "netops, helpdesk", sso.OptViewerGroups: "staff"}}, &tgt); code != 201 {
		t.Fatalf("create: %d", code)
	}

	fresh := func() *client {
		jar, _ := cookiejar.New(nil)
		return &client{t: t, base: c.base, hc: &http.Client{Jar: jar}}
	}
	signin := func(user, pw string) (int, *client, string) {
		x := fresh()
		var out struct {
			CSRF string `json:"csrf"`
		}
		code := x.do("POST", "/api/login", map[string]string{"username": user, "password": pw}, &out)
		x.csrf = out.CSRF
		return code, x, out.CSRF
	}

	// with sign-in off, the directory is never asked
	if code, _, _ := signin("ann", "directory-password"); code != 401 {
		t.Fatalf("sign-in off: %d", code)
	}
	var setup struct {
		SSO       []any `json:"sso"`
		Directory bool  `json:"directory_login"`
	}
	c.do("GET", "/api/setup", nil, &setup)
	if setup.Directory || len(setup.SSO) != 0 {
		t.Fatalf("login page offers directory sign-in while it is off: %+v", setup)
	}

	if code := c.do("PATCH", "/api/targets/"+strconv.FormatInt(tgt.ID, 10), map[string]any{"options": map[string]string{
		sso.OptEnabled: "on", sso.OptAdminGroups: "ncc-admins", sso.OptOperGroups: "netops, helpdesk", sso.OptViewerGroups: "staff"}}, nil); code != 200 {
		t.Fatalf("enable: %d", code)
	}
	c.do("GET", "/api/setup", nil, &setup)
	if !setup.Directory {
		t.Fatalf("login page does not offer directory sign-in: %+v", setup)
	}

	// an operator by group
	code, ann, _ := signin("ann", "directory-password")
	if code != 200 {
		t.Fatalf("ann: %d", code)
	}
	var me struct {
		User struct {
			Username, Role, Source, Email string
		} `json:"user"`
	}
	ann.do("GET", "/api/me", nil, &me)
	if me.User.Role != "operator" || me.User.Source != "target:"+strconv.FormatInt(tgt.ID, 10) || me.User.Email != "ann@izanami.org" {
		t.Fatalf("ann: %+v", me.User)
	}
	if code := ann.do("GET", "/api/users", nil, nil); code != 403 {
		t.Fatalf("an operator listed users: %d", code)
	}

	// wrong password, unknown person, nobody in a mapped group
	if code, _, _ := signin("ann", "nope"); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _, _ := signin("zed", "directory-password"); code != 401 {
		t.Fatalf("unknown: %d", code)
	}
	if code, _, _ := signin("bob", "directory-password"); code != 403 {
		t.Fatalf("no group: %d", code)
	}

	// a local account is never checked against a directory, whatever the directory says
	if code, _, _ := signin("admin", "directory-password"); code != 401 {
		t.Fatalf("directory password worked for the local admin: %d", code)
	}
	if code, _, _ := signin("admin", "a-long-password"); code != 200 {
		t.Fatalf("local admin: %d", code)
	}

	// roles follow the groups at the next sign-in
	dir.set("ann", "ncc-admins")
	code, ann, csrf := signin("ann", "directory-password")
	ann.csrf = csrf
	ann.do("GET", "/api/me", nil, &me)
	if code != 200 || me.User.Role != "admin" {
		t.Fatalf("promotion: %d %+v", code, me.User)
	}
	var users []struct {
		ID       int64
		Username string
		Source   string
	}
	ann.do("GET", "/api/users", nil, &users)
	var annID int64
	for _, u := range users {
		if u.Username == "ann" {
			annID = u.ID
		}
	}
	if annID == 0 {
		t.Fatalf("ann not listed: %+v", users)
	}
	// a directory password is managed in the directory
	if code := c.do("PUT", "/api/users/"+strconv.FormatInt(annID, 10)+"/password", map[string]string{"password": "another-long-password"}, nil); code != 400 {
		t.Fatalf("reset of a directory account: %d", code)
	}
	if code := ann.do("POST", "/api/me/password", map[string]string{"current_password": "directory-password", "new_password": "another-long-password"}, nil); code != 400 {
		t.Fatalf("change of a directory password: %d", code)
	}
	// directory admins don't count: the last local admin stays
	var adminID int64
	for _, u := range users {
		if u.Username == "admin" {
			adminID = u.ID
		}
	}
	if code := ann.do("DELETE", "/api/users/"+strconv.FormatInt(adminID, 10), nil, nil); code != 409 {
		t.Fatalf("deleted the last local admin: %d", code)
	}
	// turning sign-in off stops new sign-ins
	c.do("PATCH", "/api/targets/"+strconv.FormatInt(tgt.ID, 10), map[string]any{"options": map[string]string{sso.OptEnabled: "off"}}, nil)
	if code, _, _ := signin("carol", "directory-password"); code != 401 {
		t.Fatalf("sign-in after turning it off: %d", code)
	}
}

func TestSSOEndpointsRefuseUnknownConnections(t *testing.T) {
	c := adminClient(t)
	c.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, p := range []string{"/api/sso/99/start", "/api/sso/99/callback?code=x&state=y", "/api/sso/x/start"} {
		req, _ := http.NewRequest("GET", c.base+p, nil)
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 302 || resp.Header.Get("Location")[:len("/?sso_error=")] != "/?sso_error=" {
			t.Fatalf("%s: %d %s", p, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}
