package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestOutcome(t *testing.T) {
	if s, ok := outcome("NOERROR", nil); s != "NOERROR" || !ok {
		t.Fatal("noerror")
	}
	if s, ok := outcome("SERVFAIL", nil); s != "SERVFAIL" || ok {
		t.Fatal("servfail")
	}
	var ne net.Error = timeoutErr{}
	if s, ok := outcome("", ne); s != "no answer" || ok {
		t.Fatal("timeout")
	}
	if s, _ := outcome("", errors.New("read: connection refused")); s != "port 53 closed" {
		t.Fatal("refused")
	}
	if s, _ := outcome("", errors.New("odd")); s != "odd" {
		t.Fatal("other")
	}
}

func TestRcodeNameAndBuildQuery(t *testing.T) {
	if rcodeName(3) != "NXDOMAIN" || rcodeName(9) != "RCODE9" {
		t.Fatal("rcodeName")
	}
	q, id, err := buildQuery("www.example.com.", 1)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(q) != id || q[2] != 1 || binary.BigEndian.Uint16(q[4:]) != 1 {
		t.Fatal("header")
	}
	if _, _, err := buildQuery("a..b", 1); err == nil {
		t.Fatal("empty label must fail")
	}
}

func TestQueryPort(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP")
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			return
		}
		pc.WriteTo([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, addr) // wrong id is ignored
		reply := append([]byte{}, buf[:n]...)
		reply[2], reply[3] = 0x81, 0x83 // response, NXDOMAIN
		pc.WriteTo(reply, addr)
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := queryPort(ctx, "127.0.0.1", port, "nope.example.", 1)
	if err != nil || got != "NXDOMAIN" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestQuerylogHelpers(t *testing.T) {
	s := set{}
	s.add("10.0.0.1")
	if !anyIn(s, []string{"x", "10.0.0.1"}) || anyIn(s, []string{"x"}) {
		t.Fatal("anyIn")
	}
	if !anyAllowed(func(a string) bool { return a == "b" }, []string{"a", "b"}) || anyAllowed(func(string) bool { return false }, []string{"a"}) {
		t.Fatal("anyAllowed")
	}
	if port("0.0.0.0:5300") != "5300" || port("nope") != "4242" {
		t.Fatal("port")
	}
	if addrsOr("a", "b") != "a" || addrsOr("", "b") != "b" {
		t.Fatal("addrsOr")
	}
}
