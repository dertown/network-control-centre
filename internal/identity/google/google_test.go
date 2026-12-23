package google

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/identity"
)

func TestReadWithDelegatedServiceAccount(t *testing.T) {
	pk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(pk)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			if len(strings.Split(r.Form.Get("assertion"), ".")) != 3 {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, `{"access_token":"T"}`)
		case "/admin/directory/v1/users":
			fmt.Fprint(w, `{"users":[{"id":"1","primaryEmail":"a@x.com","name":{"fullName":"A B"}},{"id":"2","primaryEmail":"c@x.com","suspended":true}]}`)
		case "/admin/directory/v1/groups":
			fmt.Fprint(w, `{"groups":[{"id":"g","email":"team@x.com","name":"Team","directMembersCount":"7"}]}`)
		}
	}))
	defer srv.Close()
	key, _ := json.Marshal(map[string]string{"client_email": "sa@p.iam", "private_key": pemKey, "token_uri": srv.URL + "/token"})
	tg := identity.Target{Address: srv.URL, Options: map[string]string{OptAdmin: "admin@x.com"}}
	res, err := Provider{}.Read(context.Background(), tg, map[string]string{SecretKey: string(key)})
	if err != nil {
		t.Fatal(err)
	}
	d := res.Directory
	if len(d.Users) != 2 || d.Disabled() != 1 || d.Groups[0].Members != 7 {
		t.Fatalf("%+v", d)
	}
	if _, err := (Provider{}).Read(context.Background(), tg, map[string]string{SecretKey: "{}"}); err == nil {
		t.Fatal("empty key accepted")
	}
}
