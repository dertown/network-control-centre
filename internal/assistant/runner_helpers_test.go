package assistant

import (
	"bytes"
	"testing"
)

func TestSafeRel(t *testing.T) {
	for p, want := range map[string]bool{"a/b": true, ".config/x": true, "": false, ".": false, "/etc/passwd": false, "../x": false, "a/../../x": false} {
		if safeRel(p) != want {
			t.Errorf("safeRel(%q) != %v", p, want)
		}
	}
}

func TestValidEnvName(t *testing.T) {
	for n, want := range map[string]bool{"HOME": true, "API_KEY_2": true, "": false, "lower": false, "A-B": false, "A B": false} {
		if validEnvName(n) != want {
			t.Errorf("validEnvName(%q) != %v", n, want)
		}
	}
}

func TestLimitWriter(t *testing.T) {
	var buf bytes.Buffer
	l := &limitWriter{w: &buf, n: 5}
	for _, s := range []string{"abc", "defgh", "ij"} {
		if n, err := l.Write([]byte(s)); err != nil || n != len(s) {
			t.Fatalf("write reported %d %v", n, err)
		}
	}
	if buf.String() != "abcde" {
		t.Fatalf("kept %q", buf.String())
	}
}
