package sentinel

import (
	"strings"
	"testing"
)

func TestExplain(t *testing.T) {
	for code, want := range map[int]string{403: "Monitoring Metrics Publisher", 404: "not found", 413: "too large"} {
		if err := explain(code, []byte("body")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v", code, err)
		}
	}
	if err := explain(500, []byte("oops")); err == nil {
		t.Fatal("generic status error expected")
	}
}
