package assistant

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInstallJobLog(t *testing.T) {
	j := &installJob{}
	j.logf("run %s", "x")
	if v := j.snapshot(); v.Output != "$ run x\n" {
		t.Fatalf("output %q", v.Output)
	}
	j.Write([]byte("\x1b[31mred\x1b[0m"))
	if !strings.HasSuffix(j.snapshot().Output, "red") {
		t.Fatal("ANSI codes should be stripped")
	}
	big := &installJob{}
	n, err := big.Write(bytes.Repeat([]byte("a"), 600<<10))
	if err != nil || n != 600<<10 {
		t.Fatal("write should report everything written")
	}
	big.Write([]byte("more"))
	if big.out.Len() > 700<<10 {
		t.Fatal("log should stop growing past the cap")
	}
	if len(big.snapshot().Output) > 32<<10 {
		t.Fatal("snapshot should be trimmed")
	}
}

func TestInstallPaths(t *testing.T) {
	s := &Service{ToolsDir: "/t"}
	if s.npmDir() != "/t/npm" || s.nodeDir() != "/t/node" {
		t.Fatal("dirs")
	}
	args := npmArgs("npm", "/p", "tool")
	if args[0] != "npm" || args[len(args)-1] != "tool@latest" || !strings.Contains(strings.Join(args, " "), "--prefix /p") {
		t.Fatalf("args %v", args)
	}
	if s.httpClient() != http.DefaultClient {
		t.Fatal("default client")
	}
	c := &http.Client{}
	s.HTTP = c
	if s.httpClient() != c {
		t.Fatal("custom client")
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("0123456789"))
	}))
	defer srv.Close()
	s := &Service{HTTP: srv.Client()}
	var buf bytes.Buffer
	if err := s.fetch(context.Background(), srv.URL+"/ok", &buf, 100); err != nil || buf.String() != "0123456789" {
		t.Fatalf("fetch: %v %q", err, buf.String())
	}
	if err := s.fetch(context.Background(), srv.URL+"/ok", &bytes.Buffer{}, 5); err == nil {
		t.Fatal("expected size limit error")
	}
	if err := s.fetch(context.Background(), srv.URL+"/missing", &bytes.Buffer{}, 100); err == nil {
		t.Fatal("expected status error")
	}
}
