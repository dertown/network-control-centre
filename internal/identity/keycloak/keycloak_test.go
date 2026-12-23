package keycloak

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dertown/network-control-centre/internal/identity"
)

func TestReadFlattensGroups(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/r/protocol/openid-connect/token":
			fmt.Fprint(w, `{"access_token":"T"}`)
		case "/admin/realms/r/users":
			if r.Header.Get("Authorization") != "Bearer T" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `[{"id":"1","username":"ann","firstName":"Ann","lastName":"B","email":"a@x","enabled":true},{"id":"2","username":"bob","enabled":false}]`)
		case "/admin/realms/r/groups":
			fmt.Fprint(w, `[{"id":"g","name":"staff","path":"/staff","subGroups":[{"id":"h","name":"it","path":"/staff/it"}]}]`)
		}
	}))
	defer srv.Close()
	tg := identity.Target{Address: srv.URL, Options: map[string]string{OptRealm: "r", OptClient: "c", "tls": "verify"}}
	res, err := Provider{}.Read(context.Background(), tg, map[string]string{SecretClient: "s"})
	if err != nil {
		t.Fatal(err)
	}
	d := res.Directory
	if len(d.Users) != 2 || d.Disabled() != 1 || len(d.Groups) != 2 || d.Groups[1].Name != "staff/it" || d.Users[0].DisplayName != "Ann B" {
		t.Fatalf("%+v", d)
	}
}
