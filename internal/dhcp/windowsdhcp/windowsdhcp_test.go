package windowsdhcp

import (
	"context"
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/winps"
)

type fakeShell struct{ scripts []string }

func (f *fakeShell) Run(_ context.Context, script string) (string, error) {
	f.scripts = append(f.scripts, script)
	if strings.Contains(script, "Get-DhcpServerv4Scope") {
		return `[{"id":"192.168.10.0","name":"Office","mask":"255.255.255.0","start":"192.168.10.50","end":"192.168.10.250","state":"Active","lease":691200,"gw":"192.168.10.1",
"ex":[{"s":"192.168.10.50","e":"192.168.10.59"}],"res":[{"ip":"192.168.10.60","mac":"AA-BB-CC-00-00-60","n":"printer"}],
"leases":[{"ip":"192.168.10.60","mac":"aa-bb-cc-00-00-60","n":"printer.corp","st":"ActiveReservation","exp":""},
{"ip":"192.168.10.61","mac":"aa-bb-cc-00-00-61","n":"pc-61.corp","st":"Active","exp":"2030-01-02T03:04:05.0000000Z"}]}]`, nil
	}
	return "", nil
}
func (f *fakeShell) Close() error { return nil }

func TestReadAndRelease(t *testing.T) {
	sh := &fakeShell{}
	old := winps.Dial
	winps.Dial = func(context.Context, string, map[string]string, map[string]string) (winps.Shell, error) {
		return sh, nil
	}
	defer func() { winps.Dial = old }()
	inv, err := Provider{}.Read(context.Background(), dhcp.Server{Address: "dc01"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Scopes) != 1 || inv.Scopes[0].Subnet != "192.168.10.0/24" || !inv.Scopes[0].Active || len(inv.Scopes[0].Exclusions) != 1 {
		t.Fatalf("scopes %+v", inv.Scopes)
	}
	if len(inv.Leases) != 2 || !inv.Leases[0].Reservation || inv.Leases[1].MAC != "aa:bb:cc:00:00:61" || inv.Leases[1].Expires == nil {
		t.Fatalf("leases %+v", inv.Leases)
	}
	res := Provider{}.Release(context.Background(), dhcp.Server{Address: "dc01"}, nil, []dhcp.Lease{{IP: "192.168.10.61"}})
	if len(res) != 1 || !res[0].OK || !strings.Contains(sh.scripts[len(sh.scripts)-1], "Remove-DhcpServerv4Lease -IPAddress '192.168.10.61'") {
		t.Fatalf("release %+v %v", res, sh.scripts)
	}
}
