package smarthome

import "testing"

func TestVerhoeffValid(t *testing.T) {
	if !verhoeffValid("2363") {
		t.Fatal("2363 is a valid Verhoeff number")
	}
	if verhoeffValid("2364") || verhoeffValid("2336") {
		t.Fatal("a wrong digit or a swapped pair must be caught")
	}
}
