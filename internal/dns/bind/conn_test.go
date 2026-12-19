package bind

import (
	"testing"

	mdns "github.com/miekg/dns"
)

func TestSign(t *testing.T) {
	c := &conn{}
	m := new(mdns.Msg)
	c.sign(m)
	if m.IsTsig() != nil {
		t.Fatal("no key, no signature")
	}
	if len(c.client().TsigSecret) != 0 {
		t.Fatal("no secret expected")
	}
	c = &conn{keyName: "k.", alg: mdns.HmacSHA256, secret: "c2VjcmV0"}
	c.sign(m)
	if m.IsTsig() == nil || c.client().TsigSecret["k."] != "c2VjcmV0" {
		t.Fatal("signature expected")
	}
}
