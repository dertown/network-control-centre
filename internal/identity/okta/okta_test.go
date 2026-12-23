package okta

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dertown/network-control-centre/internal/identity"
)

func TestReadFollowsLinkHeader(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS tok" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/users":
			if r.URL.Query().Get("after") == "" {
				w.Header().Add("Link", fmt.Sprintf(`<%s/api/v1/users?limit=200&after=2>; rel="next"`, srv.URL))
				fmt.Fprint(w, `[{"id":"1","status":"ACTIVE","profile":{"login":"a@x.com","email":"a@x.com","firstName":"A","lastName":"One"}}]`)
				return
			}
			fmt.Fprint(w, `[{"id":"2","status":"SUSPENDED","profile":{"login":"b@x.com"}}]`)
		case "/api/v1/groups":
			fmt.Fprint(w, `[{"id":"g","profile":{"name":"Everyone","description":"all"}}]`)
		}
	}))
	defer srv.Close()
	tg := identity.Target{Address: srv.URL, Options: map[string]string{}}
	res, err := Provider{}.Read(context.Background(), tg, map[string]string{SecretToken: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	d := res.Directory
	if len(d.Users) != 2 || len(d.Groups) != 1 || d.Disabled() != 1 || d.Users[0].DisplayName != "A One" {
		t.Fatalf("%+v", d)
	}
	if _, err := (Provider{}).Test(context.Background(), tg, map[string]string{SecretToken: "bad"}); err == nil {
		t.Fatal("bad token accepted")
	}
}
