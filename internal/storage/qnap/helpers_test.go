package qnap

import "testing"

func TestNumberParsers(t *testing.T) {
	for in, want := range map[string]int{"42": 42, " 7 ": 7, "55%": 55, "3.9": 3, "": 0, "x": 0} {
		if got := atoi(in); got != want {
			t.Errorf("atoi(%q) = %d, want %d", in, got, want)
		}
	}
	for in, want := range map[string]float64{"12.5": 12.5, "80 %": 80, "": 0, "x": 0} {
		if got := atof(in); got != want {
			t.Errorf("atof(%q) = %v, want %v", in, got, want)
		}
	}
	if atoi64(" 9000000000 ") != 9000000000 || atoi64("no") != 0 {
		t.Error("atoi64")
	}
}

func TestCGIName(t *testing.T) {
	if cgiName("authLogout.cgi?logout=1") != "authLogout.cgi" || cgiName("sys/sysRequest.cgi") != "sys/sysRequest.cgi" {
		t.Error("cgiName")
	}
}
