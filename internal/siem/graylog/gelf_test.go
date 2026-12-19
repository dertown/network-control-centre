package graylog

import "testing"

func TestGelfURL(t *testing.T) {
	for in, want := range map[string]string{"https://g:12201": "https://g:12201/gelf", "https://g:12201/gelf": "https://g:12201/gelf"} {
		got, err := gelfURL(in)
		if err != nil || got != want {
			t.Errorf("gelfURL(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := gelfURL(""); err == nil {
		t.Fatal("empty address must fail")
	}
}
