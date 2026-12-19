package azuredns

import "testing"

func TestNameHelpers(t *testing.T) {
	if fq("www.example.com") != "www.example.com." || fq("a.") != "a." {
		t.Fatal("fq")
	}
	if host(" www.example.com. ") != "www.example.com" {
		t.Fatal("host")
	}
	if recordType("Microsoft.Network/dnszones/CNAME") != "CNAME" || recordType("Microsoft.Network/privateDnsZones/a") != "A" {
		t.Fatal("recordType")
	}
	c := &client{base: "https://m/zones/z", api: "2018-05-01"}
	if c.url("/A/www") != "https://m/zones/z/A/www?api-version=2018-05-01" {
		t.Fatal(c.url("/A/www"))
	}
}
