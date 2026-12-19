package vmware

import (
	"errors"
	"reflect"
	"testing"
)

func TestSDKURL(t *testing.T) {
	u, err := sdkURL(" https://vcenter.lan/ ")
	if err != nil || u.String() != "https://vcenter.lan/sdk" {
		t.Fatalf("%v %v", u, err)
	}
	u, _ = sdkURL("https://h/custom")
	if u.Path != "/custom" {
		t.Fatal(u.Path)
	}
	for _, bad := range []string{"", "ftp://h", "vcenter.lan", "https://"} {
		if _, err := sdkURL(bad); err == nil {
			t.Fatalf("%q should be rejected", bad)
		}
	}
}

func TestAppendIP(t *testing.T) {
	ips := []string{"10.0.0.1", "fe80::1x"}
	ips = []string{"10.0.0.1", "2001:db8::1"}
	ips = appendIP(ips, "10.0.0.2")
	ips = appendIP(ips, "10.0.0.2")
	ips = appendIP(ips, "127.0.0.1")
	ips = appendIP(ips, "169.254.1.1")
	ips = appendIP(ips, "junk")
	ips = appendIP(ips, "2001:db8::2")
	want := []string{"10.0.0.1", "10.0.0.2", "2001:db8::1", "2001:db8::2"}
	if !reflect.DeepEqual(ips, want) {
		t.Fatalf("%v", ips)
	}
}

func TestInvalidLogin(t *testing.T) {
	if !invalidLogin(errors.New("ServerFaultCode: Cannot complete login due to an incorrect user name or password.")) {
		t.Fatal("message match")
	}
	if invalidLogin(errors.New("connection refused")) {
		t.Fatal("unrelated error")
	}
}
