package siem

import (
	"reflect"
	"testing"
)

func TestCEFEscaping(t *testing.T) {
	if got := cefHeader("a|b\\c\nd"); got != `a\|b\\c d` {
		t.Fatalf("header %q", got)
	}
	if got := cefExt("k=v\\x\r\n"); got != `k\=v\\x\r\n` {
		t.Fatalf("ext %q", got)
	}
}

func TestECSMapping(t *testing.T) {
	cases := []struct {
		e        Event
		cat, typ []string
	}{
		{Event{Type: "login.ok"}, []string{"authentication"}, []string{"start"}},
		{Event{Type: "user.delete"}, []string{"authentication"}, []string{"deletion"}},
		{Event{Source: SourceNetwork, Type: "flow"}, []string{"network"}, []string{"connection"}},
		{Event{Type: "target.add"}, []string{"configuration"}, []string{"creation"}},
		{Event{Type: "vault.unseal"}, []string{"configuration"}, []string{"change"}},
		{Event{Source: SourceTest, Type: "test"}, []string{"process"}, []string{"change"}},
	}
	for _, c := range cases {
		if got := ecsCategory(c.e); !reflect.DeepEqual(got, c.cat) {
			t.Errorf("%+v category %v", c.e, got)
		}
		if got := ecsType(c.e); !reflect.DeepEqual(got, c.typ) {
			t.Errorf("%+v type %v", c.e, got)
		}
	}
}

func TestClampSev(t *testing.T) {
	if clampSev(-3) != 0 || clampSev(5) != 5 || clampSev(99) != 10 {
		t.Fatal("clampSev")
	}
}
