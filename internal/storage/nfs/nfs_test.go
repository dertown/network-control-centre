package nfs

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/storage"
)

func xstr(b []byte, s string) []byte {
	b = be(b, uint32(len(s)))
	b = append(b, s...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestParseExports(t *testing.T) {
	var b []byte
	b = be(b, 1)
	b = xstr(b, "/volume1/media")
	b = be(b, 1)
	b = xstr(b, "192.168.1.0/24")
	b = be(b, 1)
	b = xstr(b, "10.0.0.5")
	b = be(b, 0)
	b = be(b, 1)
	b = xstr(b, "/export/open")
	b = be(b, 0)
	b = be(b, 0)
	got, err := ParseExports(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Dir != "/volume1/media" || len(got[0].Groups) != 2 || got[0].Groups[1] != "10.0.0.5" || len(got[1].Groups) != 0 {
		t.Fatalf("%+v", got)
	}
	if _, err := ParseExports(b[:10]); err == nil {
		t.Fatal("truncated reply accepted")
	}
}

func TestParseDump(t *testing.T) {
	b := be(nil, 1, 100003, 3, 6, 2049, 1, 100005, 3, 6, 20048, 0)
	got, err := ParseDump(b)
	if err != nil || len(got) != 2 || got[1].Port != 20048 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestHost(t *testing.T) {
	for in, want := range map[string]string{"nfs://nas.lan": "nas.lan", "192.168.1.5": "192.168.1.5", "nas:/volume1/x": "nas", "nas:2049": "nas"} {
		if got := Host(in); got != want {
			t.Errorf("Host(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestXDRReadsAndPadding(t *testing.T) {
	b := be(nil, 7)
	b = xstr(b, "abcde") // 5 bytes + 3 padding
	b = be(b, 9)
	x := &xdr{b: b}
	if x.u32() != 7 || string(x.opaque()) != "abcde" || x.u32() != 9 || x.err != nil {
		t.Fatalf("reads wrong: err=%v", x.err)
	}
	// reading past the end sets the error and returns zero from then on
	if x.u32() != 0 || x.err == nil {
		t.Error("expected an error after the end")
	}
	// an opaque longer than the data is an error, not a panic
	y := &xdr{b: be(nil, 100, 1)}
	if y.opaque() != nil || y.err == nil {
		t.Error("oversized opaque must fail")
	}
}

// fakeRPC serves one call on a local listener: it reads the request, then answers with
// reply built from the request's xid (or a wrong one).
func fakeRPC(t *testing.T, build func(xid uint32) []byte) *rpc {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[:])&0x7fffffff)
		io.ReadFull(c, body)
		reply := build(binary.BigEndian.Uint32(body))
		c.Write(append(be(nil, 0x80000000|uint32(len(reply))), reply...))
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r, err := dialRPC(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	return r
}

func TestRPCCall(t *testing.T) {
	// accepted reply (xid, REPLY, MSG_ACCEPTED, verifier none, SUCCESS) then the result
	ok := func(xid uint32) []byte { return be(nil, xid, 1, 0, 0, 0, 0, 0xCAFE) }
	got, err := fakeRPC(t, ok).call(100005, 3, 5, nil)
	if err != nil || len(got) != 4 || binary.BigEndian.Uint32(got) != 0xCAFE {
		t.Fatalf("call = %x %v", got, err)
	}
	for name, tc := range map[string]struct {
		build func(uint32) []byte
		want  string
	}{
		"wrong xid":    {func(xid uint32) []byte { return be(nil, xid+1, 1, 0, 0, 0, 0) }, "unexpected reply"},
		"denied":       {func(xid uint32) []byte { return be(nil, xid, 1, 1) }, "denied"},
		"no program":   {func(xid uint32) []byte { return be(nil, xid, 1, 0, 0, 0, 1) }, "program unavailable"},
		"no version":   {func(xid uint32) []byte { return be(nil, xid, 1, 0, 0, 0, 2) }, "version unavailable"},
		"no procedure": {func(xid uint32) []byte { return be(nil, xid, 1, 0, 0, 0, 3) }, "procedure unavailable"},
		"other":        {func(xid uint32) []byte { return be(nil, xid, 1, 0, 0, 0, 9) }, "call failed"},
	} {
		if _, err := fakeRPC(t, tc.build).call(1, 1, 1, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestCollectErrors(t *testing.T) {
	var p Provider
	if _, err := p.Collect(context.Background(), storage.Target{Address: ""}, nil); err == nil {
		t.Fatal("a missing address must fail")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// nothing answers on the loopback portmapper port in the test environment
	if _, err := p.Collect(ctx, storage.Target{Address: "nfs://127.0.0.1"}, nil); err == nil {
		t.Skip("a portmapper is running here")
	}
}
