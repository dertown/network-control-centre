package certdeploy

import (
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
)

func TestNewUUID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	a, b := newUUID(), newUUID()
	if !re.MatchString(a) || a == b {
		t.Fatalf("%s %s", a, b)
	}
}

func TestAttr(t *testing.T) {
	d := xml.NewDecoder(strings.NewReader(`<a x="1" y="2"/>`))
	tok, _ := d.Token()
	se := tok.(xml.StartElement)
	if attr(se, "y") != "2" || attr(se, "z") != "" {
		t.Fatal("attr")
	}
}

func TestErrTLSPinUnknown(t *testing.T) {
	e := &ErrTLSPinUnknown{Seen: "ab12"}
	if !strings.Contains(e.Error(), "ab12") {
		t.Fatal(e.Error())
	}
}

func TestEnvelope(t *testing.T) {
	c := &winrmConn{url: "https://h:5986/wsman?x=<1>"}
	env := c.envelope("act", "SHELL1", "", "<body/>")
	for _, want := range []string{"<a:Action", "act", "SHELL1", "<body/>", "&lt;1&gt;"} {
		if !strings.Contains(env, want) {
			t.Fatalf("envelope lacks %q", want)
		}
	}
	if err := xml.Unmarshal([]byte(env), new(struct{ XMLName xml.Name })); err != nil {
		t.Fatalf("envelope is not XML: %v", err)
	}
}

func TestErrHostKeyUnknown(t *testing.T) {
	if !strings.Contains((&ErrHostKeyUnknown{Seen: "SHA256:abc"}).Error(), "SHA256:abc") {
		t.Fatal("fingerprint missing")
	}
}
