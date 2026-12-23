package entra

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dertown/network-control-centre/internal/identity"
)

func TestReadPagesAndSignsIn(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/contoso/oauth2/v2.0/token":
			r.ParseForm()
			if r.Form.Get("client_secret") != "s" || r.Form.Get("scope") != srv.URL+"/.default" {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, `{"access_token":"T"}`)
		case "/v1.0/users":
			if r.Header.Get("Authorization") != "Bearer T" {
				w.WriteHeader(401)
				return
			}
			if r.URL.Query().Get("page") == "" {
				fmt.Fprintf(w, `{"@odata.nextLink":"%s/v1.0/users?page=2","value":[{"id":"1","userPrincipalName":"a@c.com","displayName":"A","accountEnabled":true}]}`, srv.URL)
				return
			}
			fmt.Fprint(w, `{"value":[{"id":"2","userPrincipalName":"b@c.com","accountEnabled":false}]}`)
		case "/v1.0/groups":
			fmt.Fprint(w, `{"value":[{"id":"g1","displayName":"Admins"}]}`)
		}
	}))
	defer srv.Close()
	tg := identity.Target{Address: srv.URL, Options: map[string]string{OptTenant: "contoso", OptClient: "c", OptAuthority: srv.URL}}
	res, err := Provider{}.Read(context.Background(), tg, map[string]string{SecretClient: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Directory.Users) != 2 || res.Directory.Disabled() != 1 || res.Directory.Groups[0].Members != -1 {
		t.Fatalf("%+v", res.Directory)
	}
	if _, err := (Provider{}).Read(context.Background(), tg, map[string]string{SecretClient: "wrong"}); err == nil {
		t.Fatal("wrong secret accepted")
	}
}
