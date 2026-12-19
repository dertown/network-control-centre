package assistant

import "testing"

func TestPlainTextAndGemini(t *testing.T) {
	if s, err := plainText([]byte("\x1b[1m hello \x1b[0m\n")); err != nil || s != "hello" {
		t.Fatalf("%q %v", s, err)
	}
	if _, err := plainText([]byte("  \n")); err == nil {
		t.Fatal("empty output must fail")
	}
	if s, err := geminiJSON([]byte("log line\n{\"response\":\"hi\"}")); err != nil || s != "hi" {
		t.Fatalf("%q %v", s, err)
	}
	if _, err := geminiJSON([]byte(`{"error":{"message":"quota"}}`)); err == nil || err.Error() != "quota" {
		t.Fatalf("%v", err)
	}
	if s, _ := geminiJSON([]byte("not json")); s != "not json" {
		t.Fatal("falls back to plain text")
	}
}

func TestRouterNetworkAndNonEmpty(t *testing.T) {
	r := &Router{Networks: []Net{{ID: "n1", Name: "IoT"}, {ID: "n2", Name: "Main"}}}
	if r.network("n2").Name != "Main" || r.network("iot").ID != "n1" || r.network("zzz") != nil {
		t.Fatal("network lookup")
	}
	if got := nonEmpty("a", " ", "", "b"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("%v", got)
	}
}
