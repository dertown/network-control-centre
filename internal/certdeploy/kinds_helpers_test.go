package certdeploy

import (
	"strings"
	"testing"
)

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{"web.example.com": "web.example.com", "*.example.com": "wildcard.example.com",
		"my cert/1": "my_cert_1", ".hidden.": "hidden", "a-b_c": "a-b_c"} {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKVDetail(t *testing.T) {
	kvs := []KV{{Key: "a", Value: "1"}, {Key: "b", Value: "2"}}
	if kvDetail("", kvs) != "a = 1, b = 2" || kvDetail("tls", kvs) != "[tls] a = 1, b = 2" {
		t.Error("kvDetail")
	}
}

func TestKindByID(t *testing.T) {
	if len(kinds) == 0 {
		t.Fatal("no kinds registered")
	}
	first := kinds[0]
	if kindByID(first.ID) != first || kindByID("no-such-kind") != nil {
		t.Error("kindByID")
	}
}

func TestPlannerSettings(t *testing.T) {
	p := &planner{transport: "ssh", opts: map[string]string{"on": "Yes", "off": "no", "abs": "/etc/ssl/x.pem", "rel": "etc/x.pem", "nl": "/a\nb"}}
	if !p.bool("on") || p.bool("off") || p.bool("missing") {
		t.Error("bool")
	}
	if v, err := p.path("abs"); err != nil || v != "/etc/ssl/x.pem" {
		t.Errorf("abs = %q %v", v, err)
	}
	for key, want := range map[string]string{"missing": "set missing", "rel": "absolute path", "nl": "line break"} {
		if _, err := p.path(key); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("path(%s) err = %v, want %q", key, err, want)
		}
	}
	// a Windows path is fine over WinRM
	w := &planner{transport: "winrm", opts: map[string]string{"p": `C:\certs\x.pfx`}}
	if v, err := w.path("p"); err != nil || v != `C:\certs\x.pfx` {
		t.Errorf("winrm path = %q %v", v, err)
	}
}

func TestPlannerSteps(t *testing.T) {
	p := &planner{}
	p.write("Write cert", "/etc/x.pem", []byte("abc"), "0644", "root", "")
	p.write("Write key", "/etc/x.key", []byte("k"), "", "", "")
	p.write("Custom", "/etc/y", nil, "0600", "", "custom detail")
	p.edit("Edit", "/etc/conf", "set ssl", func(b []byte) ([]byte, error) { return b, nil })
	p.run("Reload", "systemctl reload nginx")
	p.run("Nothing", "   ")
	if len(p.steps) != 5 {
		t.Fatalf("steps = %d", len(p.steps))
	}
	if p.steps[0].Detail != "3 bytes, mode 0644, owner root" || p.steps[1].Detail != "1 bytes" || p.steps[2].Detail != "custom detail" {
		t.Errorf("details = %q %q %q", p.steps[0].Detail, p.steps[1].Detail, p.steps[2].Detail)
	}
	if p.steps[3].Op != "edit" || p.steps[4].Op != "run" || p.steps[4].Detail != "systemctl reload nginx" {
		t.Errorf("steps = %+v", p.steps[3:])
	}
}
