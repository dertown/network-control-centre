package certdeploy

import (
	"reflect"
	"testing"
)

func TestKeyOrder(t *testing.T) {
	got := keyOrder([]byte(`{"b":1,"a":{"z":1,"y":[{"q":1}]},"c":2}`))
	if want := []string{"b", "a", "c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if len(keyOrder([]byte(`not json`))) != 0 {
		t.Fatal("garbage has no keys")
	}
}
