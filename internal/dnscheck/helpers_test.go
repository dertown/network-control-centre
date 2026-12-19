package dnscheck

import (
	"reflect"
	"strings"
	"testing"
)

func TestSetNormalisesAndSorts(t *testing.T) {
	s := set{}
	s.add("10.0.0.10", " 10.0.0.2 ", "", "10.0.0.2")
	if !s.has("10.0.0.2") || s.has("10.0.0.3") {
		t.Fatal("has is wrong")
	}
	if got := s.list(); !reflect.DeepEqual(got, []string{"10.0.0.2", "10.0.0.10"}) {
		t.Fatalf("list = %v", got)
	}
}

func TestPluralNamesOrDefault(t *testing.T) {
	if plural(1, "server") != "1 server" || plural(3, "server") != "3 servers" {
		t.Fatal("plural")
	}
	if names([]Resolver{{Name: "a"}, {Name: "b"}}) != "a, b" || names(nil) != "" {
		t.Fatal("names")
	}
	if !reflect.DeepEqual(orDefault(nil, []string{"x"}), []string{"x"}) || !reflect.DeepEqual(orDefault([]string{"y"}, []string{"x"}), []string{"y"}) {
		t.Fatal("orDefault")
	}
}

func TestDHCPFix(t *testing.T) {
	text, url := dhcpFix(Router{Kind: "unifi", URL: "https://u"}, "LAN", []string{"10.0.0.2", "10.0.0.3"})
	if url != "https://u" || !strings.Contains(text, "Settings → Networks → LAN") || !strings.Contains(text, "10.0.0.2 and 10.0.0.3") {
		t.Fatalf("unifi: %q", text)
	}
	text, _ = dhcpFix(Router{Kind: "other", Name: "gw"}, "LAN", []string{"10.0.0.2"})
	if !strings.Contains(text, "gw's DHCP settings for LAN") {
		t.Fatalf("generic: %q", text)
	}
}
