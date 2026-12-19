package ca

import "testing"

func TestColonHex(t *testing.T) {
	if colonHex("abcdef01") != "AB:CD:EF:01" || colonHex("") != "" {
		t.Fatal(colonHex("abcdef01"))
	}
}
