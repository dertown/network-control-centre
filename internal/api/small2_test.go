package api

import "testing"

func TestNum(t *testing.T) {
	if num(21.5) != "21.5" || num(3) != "3" || num(0.1) != "0.1" {
		t.Fatal("num")
	}
}
