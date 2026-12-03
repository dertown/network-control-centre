package recursorfix

import (
	"context"
	"strings"
	"testing"
)

const nccLog = "192.168.1.247:4242"

// dns3 as it is: Recursor 5.3.5 on port 53, YAML in recursor.conf, API on, no logging section.
const dns3Conf = `incoming:
  listen: [0.0.0.0]
recursor:
  include_dir: /etc/powerdns/recursor.d
  forward_zones:
    - zone: izanami.org
      forwarders: ['127.0.0.1:5300']
webservice:
  webserver: true
  address: 0.0.0.0
  port: 8082
  allow_from: [127.0.0.1, '::1', 192.168.1.247]
  api_key: k3y
`

func TestQueryLogYAML(t *testing.T) {
	srv := &fakeServer{facts: facts(ssRec53, "Recursor 4.8.4=>Recursor 5.3.5"), files: map[string]string{"/etc/powerdns/recursor.conf": dns3Conf}}
	o := opts()
	o.QueryLog = nccLog
	p, err := Inspect(context.Background(), srv, o)
	if err != nil || p.Blocked != "" || p.Facts.Style != "yaml" || len(p.Facts.QueryLog) != 0 {
		t.Fatalf("inspect: %v %+v", err, p)
	}
	var titles []string
	for _, s := range p.Steps {
		titles = append(titles, s.Title+" "+strings.Join(s.Diff, ";"))
	}
	if !strings.Contains(strings.Join(titles, "\n"), "send DNS query logs to NCC") || !strings.Contains(strings.Join(titles, "\n"), "protobuf_servers") {
		t.Fatalf("steps: %v", titles)
	}
	if r := Apply(context.Background(), srv, p, okChecks()); !r.OK {
		t.Fatalf("apply: %+v", r)
	}
	out := srv.files["/etc/powerdns/recursor.conf"]
	for _, want := range []string{"logging:", "protobuf_servers:", "servers: ['" + nccLog + "']", "logQueries: true", "logResponses: false", "zone: izanami.org", "api_key: k3y"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if !isYAMLConfig([]byte(out)) {
		t.Fatal("must stay YAML")
	}
	got, _ := yamlProtobufServers([]byte(out))
	if len(got) != 1 || got[0] != nccLog {
		t.Fatalf("servers: %v", got)
	}

	// a second Fix leaves the logging alone
	p, err = Inspect(context.Background(), srv, o)
	if err != nil || len(p.Facts.QueryLog) != 1 {
		t.Fatalf("again: %v %+v", err, p.Facts)
	}
	for _, s := range p.Steps {
		if strings.Contains(strings.Join(s.Diff, ";"), "protobuf_servers") {
			t.Fatalf("added twice: %v", s.Diff)
		}
	}
}

func TestQueryLogYAMLElsewhereIsKept(t *testing.T) {
	conf := dns3Conf + "logging:\n  protobuf_servers:\n    - servers: ['10.0.0.9:4242']\n"
	srv := &fakeServer{facts: facts(ssRec53, "Recursor 4.8.4=>Recursor 5.3.5"), files: map[string]string{"/etc/powerdns/recursor.conf": conf}}
	o := opts()
	o.QueryLog = nccLog
	p, err := Inspect(context.Background(), srv, o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.Warnings, " "), "10.0.0.9:4242") {
		t.Fatalf("warnings: %v", p.Warnings)
	}
	for _, s := range p.Steps {
		if strings.Contains(strings.Join(s.Diff, ";"), "protobuf_servers") {
			t.Fatalf("must not add: %v", s.Diff)
		}
	}
}

func TestQueryLogOldStyle(t *testing.T) {
	srv := &fakeServer{facts: facts(ssRec53), files: map[string]string{"/etc/powerdns/recursor.conf": "local-address=0.0.0.0\nwebserver=yes\nwebserver-port=8082\napi-key=k3y\n"}}
	o := opts()
	o.QueryLog = nccLog
	p, err := Inspect(context.Background(), srv, o)
	if err != nil || p.Blocked != "" {
		t.Fatalf("inspect: %v %+v", err, p)
	}
	if r := Apply(context.Background(), srv, p, okChecks()); !r.OK {
		t.Fatalf("apply: %+v", r)
	}
	lua := srv.files["/etc/powerdns/ncc-querylog.lua"]
	if !strings.Contains(lua, `protobufServer("`+nccLog+`", {logQueries=true, logResponses=false})`) {
		t.Fatalf("lua: %q", lua)
	}
	if !strings.Contains(srv.files["/etc/powerdns/recursor.conf"], "\nlua-config-file=/etc/powerdns/ncc-querylog.lua\n") {
		t.Fatalf("conf:\n%s", srv.files["/etc/powerdns/recursor.conf"])
	}

	// an existing Lua file gets the line appended, after a backup
	srv = &fakeServer{facts: facts(ssRec53), files: map[string]string{
		"/etc/powerdns/recursor.conf": "local-address=0.0.0.0\nlua-config-file=/etc/powerdns/rec.lua\napi-key=k3y\n",
		"/etc/powerdns/rec.lua":       "addTA('.', 'x')\n"}}
	p, err = Inspect(context.Background(), srv, o)
	if err != nil || p.Facts.LuaConfig != "/etc/powerdns/rec.lua" {
		t.Fatalf("inspect: %v %+v", err, p.Facts)
	}
	if r := Apply(context.Background(), srv, p, okChecks()); !r.OK {
		t.Fatalf("apply: %+v", r)
	}
	if got := srv.files["/etc/powerdns/rec.lua"]; !strings.HasPrefix(got, "addTA('.', 'x')\n") || !strings.Contains(got, "protobufServer(\""+nccLog) {
		t.Fatalf("lua: %q", got)
	}
	if !strings.Contains(strings.Join(srv.ran, "\n"), "cp -p '/etc/powerdns/rec.lua' '/etc/powerdns/rec.lua.ncc-bak-") {
		t.Fatalf("no backup: %v", srv.ran)
	}
	if _, ok := srv.files["/etc/powerdns/ncc-querylog.lua"]; ok {
		t.Fatal("must use the existing Lua file")
	}
}

func TestQueryLogOldStyleRollsBack(t *testing.T) {
	srv := &fakeServer{facts: facts(ssRec53), files: map[string]string{"/etc/powerdns/recursor.conf": "local-address=0.0.0.0\napi-key=k3y\n"},
		active: map[string]bool{"pdns-recursor": false}}
	o := opts()
	o.QueryLog = nccLog
	p, err := Inspect(context.Background(), srv, o)
	if err != nil {
		t.Fatal(err)
	}
	r := Apply(context.Background(), srv, p, okChecks())
	if r.OK || !r.RolledBack {
		t.Fatalf("want rollback: %+v", r)
	}
	if !strings.Contains(strings.Join(srv.ran, "\n"), "rm -f '/etc/powerdns/ncc-querylog.lua'") {
		t.Fatalf("new Lua file not removed: %v", srv.ran)
	}
}
