package syslog

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/siem"
)

func TestDestOfDefaults(t *testing.T) {
	d, err := destOf(siem.Target{Address: "tls://logs.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if d.transport != "tls" || d.format != "cef" || d.framing != "lf" || d.addr != "logs.example.com:6514" || d.facility != 20 {
		t.Fatalf("%+v", d)
	}
	d, _ = destOf(siem.Target{Address: "udp://[::1]", Options: map[string]string{OptTransport: "udp", OptFacility: "99"}})
	if d.addr != "[::1]:514" || d.facility != 20 {
		t.Fatalf("%+v", d)
	}
	d, _ = destOf(siem.Target{Address: "10.0.0.1:1514", Options: map[string]string{OptTransport: "tcp", OptFraming: "octet", OptFacility: "5", OptFormat: "leef"}})
	if d.addr != "10.0.0.1:1514" || d.framing != "octet" || d.facility != 5 || d.format != "leef" {
		t.Fatalf("%+v", d)
	}
	if _, err := destOf(siem.Target{Address: "  "}); err == nil {
		t.Fatal("empty address must fail")
	}
}

func TestFrame(t *testing.T) {
	if string(frame("a\nb\r", "tcp", "lf")) != "a b \n" {
		t.Fatal("lf framing flattens newlines")
	}
	if string(frame("hello", "tcp", "octet")) != "5 hello" {
		t.Fatal("octet framing")
	}
	if got := frame(strings.Repeat("x", 9000), "udp", ""); len(got) != 8000 {
		t.Fatalf("udp length %d", len(got))
	}
}

func TestFormInputs(t *testing.T) {
	if f := formatField("leef"); f.Default != "leef" || len(f.Choices) != 3 {
		t.Fatalf("%+v", f)
	}
	if fs := transportFields("tcp"); len(fs) < 4 || fs[0].Default != "tcp" {
		t.Fatalf("%d fields", len(fs))
	}
}
