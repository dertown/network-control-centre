package recursorfix

import (
	"errors"
	"testing"
)

func TestHostForURL(t *testing.T) {
	if hostForURL("10.0.0.1") != "10.0.0.1" || hostForURL("fe80::1") != "[fe80::1]" {
		t.Fatal("hostForURL")
	}
}

func TestShortErr(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp 10.0.0.1:8082: connect: connection refused": "connection refused",
		"Get x: context deadline exceeded":                    "no answer (timeout)",
		"dial tcp: no route to host":                          "no route to host",
		"Get \"http://x\": weird failure":                     "weird failure",
		"plain":                                               "plain",
	} {
		if got := shortErr(errors.New(in)); got != want {
			t.Errorf("shortErr(%q) = %q want %q", in, got, want)
		}
	}
}

func TestContains(t *testing.T) {
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a"}, "c") || contains(nil, "a") {
		t.Fatal("contains")
	}
}
