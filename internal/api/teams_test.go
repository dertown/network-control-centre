package api_test

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

func TestTeams(t *testing.T) {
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
	admin.do("POST", "/api/targets", map[string]any{"kind": "unifi", "category": "device", "name": "router", "address": fake.URL, "credentials": map[string]string{"username": "ncc", "password": "demo-password"}}, &tgt)
	path := "/api/targets/" + itoa(tgt.ID)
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

	var team struct {
		ID int64 `json:"id"`
	}
	if code := anna.do("POST", "/api/teams", map[string]string{"name": "netops"}, nil); code != 403 {
		t.Fatalf("operator creates a team: %d", code)
	}
	if code := admin.do("POST", "/api/teams", map[string]string{"name": "netops"}, &team); code != 201 {
		t.Fatalf("create team: %d", code)
	}
	if code := admin.do("POST", "/api/teams", map[string]string{"name": "NetOps"}, nil); code != 409 {
		t.Fatalf("duplicate team (any case): %d", code)
	}
	tp := "/api/teams/" + itoa(team.ID)
	if code := admin.do("PUT", tp+"/members", map[string][]string{"users": {"anna"}}, nil); code != 200 {
		t.Fatalf("members: %d", code)
	}
	if code := admin.do("PUT", tp+"/grants", map[string]any{"grants": []map[string]any{{"target_id": tgt.ID, "role": "admin"}}}, nil); code != 400 {
		t.Fatalf("grant role admin: %d", code)
	}
	if code := admin.do("PUT", tp+"/grants", map[string]any{"grants": []map[string]any{{"target_id": 999, "role": "operator"}}}, nil); code != 400 {
		t.Fatalf("grant on a missing connection: %d", code)
	}
	if code := bob.do("POST", path+"/poll", nil, nil); code == 403 {
		t.Fatal("bob refused before any grant exists")
	}
	if code := admin.do("PUT", tp+"/grants", map[string]any{"grants": []map[string]any{{"target_id": tgt.ID, "role": "operator"}}}, nil); code != 200 {
		t.Fatalf("grants: %d", code)
	}
	if code := bob.do("POST", path+"/poll", nil, nil); code != 403 {
		t.Fatalf("bob (not in the team) after a grant exists: %d", code)
	}
	if c := poll(anna); c != 200 {
		t.Fatalf("anna (team member): %d", c)
	}
	// a viewer grant records intent but does not let anyone change
	admin.do("PUT", tp+"/grants", map[string]any{"grants": []map[string]any{{"target_id": tgt.ID, "role": "viewer"}}}, nil)
	if code := anna.do("POST", path+"/poll", nil, nil); code != 403 {
		t.Fatalf("anna with a viewer grant: %d", code)
	}
	// the list shows members and grants
	var list []struct {
		Name    string
		Members []string
		Grants  []struct{ Role string }
	}
	admin.do("GET", "/api/teams", nil, &list)
	if len(list) != 1 || len(list[0].Members) != 1 || list[0].Grants[0].Role != "viewer" || !strings.EqualFold(list[0].Name, "netops") {
		t.Fatalf("list: %+v", list)
	}
	// deleting the team lifts the limit
	if code := admin.do("DELETE", tp, nil, nil); code != 200 {
		t.Fatalf("delete team: %d", code)
	}
	if c := poll(bob); c != 200 {
		t.Fatalf("bob after the team is gone: %d", c)
	}
}
