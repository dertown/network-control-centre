package mocklab

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHAHelpers(t *testing.T) {
	if nilIfEmpty("") != nil || nilIfEmpty("x") != "x" {
		t.Fatal("nilIfEmpty")
	}
	rec := httptest.NewRecorder()
	writeJSON(rec, map[string]int{"a": 1})
	if rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"a":1`) {
		t.Fatal("writeJSON")
	}
}
