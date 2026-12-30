package api_test

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

func TestConnectionWriters(t *testing.T) {
	ncc, _ := newNCC(t)
	defer ncc.Close()
	setup := &client{t: t, base: ncc.URL, hc: http.DefaultClient}
	if code := setup.do("POST", "/api/setup", map[string]string{"username": "derek", "password": "first-password-1", "vault_passphrase": "vault passphrase 1"}, nil); code != 201 {
		t.Fatalf("setup: %d", code)
	}
	login := func(user, pw string) *client {
		jar, _ := cookiejar.New(nil)
		c := &client{t: t, base: ncc.URL, hc: &http.Client{Jar: jar}}
		var out struct {
			CSRF string `json:"csrf"`
		}
		c.do("POST", "/api/login", map[string]string{"username": user, "password": pw}, &out)
		c.csrf = out.CSRF
		return c
	}
	admin := login("derek", "first-password-1")
	for _, n := range []string{"anna", "bob"} {
		admin.do("POST", "/api/users", map[string]string{"username": n, "password": n + "-password-12", "role": "operator"}, nil)
	}
	anna, bob := login("anna", "anna-password-12"), login("bob", "bob-password-12")

	fake := fakeUniFi(t)
	defer fake.Close()
	var tgt struct {
		ID int64 `json:"id"`
	}
	if code := admin.do("POST", "/api/targets", map[string]any{"kind": "unifi", "category": "device", "name": "router", "address": fake.URL, "credentials": map[string]string{"username": "ncc", "password": "demo-password"}}, &tgt); code != 201 {
		t.Fatalf("create target: %d", code)
	}
	path := "/api/targets/" + itoa(tgt.ID)

	// polling answers 502 while the first poll (started when the connection was added) runs
	poll := func(c *client) int {
		deadline := time.Now().Add(5 * time.Second)
		for {
			code := c.do("POST", path+"/poll", nil, nil)
			if code != 502 || time.Now().After(deadline) {
				return code
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	// only operators and up may poll; with no list both can
	if code := poll(bob); code != 200 {
		t.Fatalf("bob polls an unrestricted connection: %d", code)
	}
	if code := bob.do("PUT", path+"/writers", map[string][]string{"users": {"anna"}}, nil); code != 403 {
		t.Fatalf("non-admin sets writers: %d", code)
	}
	if code := admin.do("PUT", path+"/writers", map[string][]string{"users": {"Anna"}}, nil); code != 200 {
		t.Fatalf("set writers: %d", code)
	}
	var e struct {
		Error string `json:"error"`
	}
	if code := bob.do("POST", path+"/poll", nil, &e); code != 403 || !strings.Contains(e.Error, "people named") {
		t.Fatalf("bob polls a restricted connection: %d %q", code, e.Error)
	}
	if code := poll(anna); code != 200 {
		t.Fatalf("anna (listed, case-insensitive) polls: %d", code)
	}
	if code := poll(admin); code != 200 {
		t.Fatalf("admin is never restricted: %d", code)
	}
	// bob can still see it
	if code := bob.do("GET", "/api/targets", nil, &[]map[string]any{}); code != 200 {
		t.Fatalf("bob lists: %d", code)
	}
	// an options edit must not drop the list
	admin.do("PATCH", path, map[string]any{"options": map[string]string{}}, nil)
	if code := poll(bob); code != 403 {
		t.Fatalf("list lost after an edit: %d", code)
	}
	// clearing it opens the connection again
	admin.do("PUT", path+"/writers", map[string][]string{"users": {}}, nil)
	if code := poll(bob); code != 200 {
		t.Fatalf("bob after the list is cleared: %d", code)
	}
}
