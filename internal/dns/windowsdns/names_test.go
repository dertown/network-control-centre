package windowsdns

import "testing"

func TestRelNameAndHost(t *testing.T) {
	if relName("corp.example", "corp.example.") != "@" || relName("www.corp.example.", "corp.example") != "www" {
		t.Fatal("relName")
	}
	if host(" dc01.corp. ") != "dc01.corp" {
		t.Fatal("host")
	}
}
