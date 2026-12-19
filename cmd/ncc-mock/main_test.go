package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestNetListen(t *testing.T) {
	l, err := netListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := netListen("256.0.0.1:1"); err == nil {
		t.Fatal("a bad address must fail")
	}
}

func TestSendDNSDeliversFramedQueries(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go sendDNS(l.Addr().String())
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		t.Fatal("empty frame")
	}
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
}
