package netutil

import "testing"

func TestNormMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA-BB-CC-DD-EE-FF": "aa:bb:cc:dd:ee:ff",
		" aabbccddeeff ":    "aa:bb:cc:dd:ee:ff",
		"aabb.ccdd.eeff":    "aa:bb:cc:dd:ee:ff",
		"aa:bb:cc:dd:ee:ff": "aa:bb:cc:dd:ee:ff",
		"":                  "",
		"not-a-mac":         "not:a:mac",
	} {
		if got := NormMAC(in); got != want {
			t.Errorf("NormMAC(%q) = %q, want %q", in, got, want)
		}
	}
	if !ValidMAC("aa:bb:cc:dd:ee:ff") || ValidMAC("aa:bb:cc:dd:ee:fg") || ValidMAC("aa-bb-cc-dd-ee-ff") || ValidMAC("") {
		t.Error("ValidMAC")
	}
}
