package audit

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestSyslogFormat(t *testing.T) {
	s := &Syslog{app: "ncc", host: "h", facility: 10}
	got := string(s.Format(Entry{ID: 7, TS: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Actor: `al"ice`, Action: "login", Target: "x]\n", Detail: "a\nb", Hash: "abc"}))
	for _, want := range []string{"<86>1 2026-01-02T03:04:05Z h ncc - audit ", `actor="al\"ice"`, `target="x\] "`, `id="7"`, "] a b"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.ContainsAny(got, "\n") {
		t.Errorf("newline in %q", got)
	}
}

func TestSyslogTCPDelivery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		got <- string(buf[:n])
	}()
	s := NewSyslog("tcp", ln.Addr().String(), "", "", nil)
	s.Send(Entry{ID: 1, TS: time.Now(), Actor: "a", Action: "b", Target: "c", Detail: "d", Hash: "h"})
	select {
	case m := <-got:
		if !strings.Contains(m, `action="b"`) || !strings.Contains(m, " <86>1 ") && !strings.Contains(m, "<86>1 ") {
			t.Errorf("unexpected message %q", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no message received")
	}
	s.Close()
}

func TestSyslogDropsWhenDown(t *testing.T) {
	s := NewSyslog("udp", "127.0.0.1:1", "local0", "x", nil)
	for i := 0; i < 5; i++ {
		s.Send(Entry{ID: int64(i)})
	}
	s.Close()
}
