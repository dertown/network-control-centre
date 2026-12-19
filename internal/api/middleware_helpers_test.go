package api

import (
	"net/http/httptest"
	"testing"
)

func TestStatusWriter(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &statusWriter{ResponseWriter: rec}
	w.Write([]byte("hello"))
	if w.code != 200 || w.bytes != 5 || w.Unwrap() != rec {
		t.Fatalf("%+v", w)
	}
	w2 := &statusWriter{ResponseWriter: httptest.NewRecorder()}
	w2.WriteHeader(404)
	w2.WriteHeader(500)
	if w2.code != 404 {
		t.Fatal("first status wins")
	}
}

func TestRequestIDAndInfo(t *testing.T) {
	a, b := newRequestID(), newRequestID()
	if len(a) != 16 || a == b {
		t.Fatalf("%s %s", a, b)
	}
	if infoFrom(httptest.NewRequest("GET", "/", nil)) != nil {
		t.Fatal("no info expected")
	}
}
