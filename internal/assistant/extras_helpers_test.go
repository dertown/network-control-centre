package assistant

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/pki"
)

func TestCapSlice(t *testing.T) {
	got, omitted := capSlice([]int{1, 2, 3}, 2)
	if len(got) != 2 || omitted != 1 {
		t.Fatalf("%v %d", got, omitted)
	}
	got, omitted = capSlice[int](nil, 2)
	if got == nil || len(got) != 0 || omitted != 0 {
		t.Fatalf("nil should become empty: %v", got)
	}
}

func TestBuildersCap(t *testing.T) {
	if len(buildHosts(make([]HostView, maxHosts+5))) != maxHosts {
		t.Fatal("hosts")
	}
	if len(buildFindings(make([]core.Finding, maxFinding+1))) != maxFinding {
		t.Fatal("findings")
	}
	cs := buildCerts(append(make([]pki.Cert, maxCerts), pki.Cert{Name: "extra"}))
	if len(cs) != maxCerts {
		t.Fatal("certs")
	}
	if cs := buildCerts([]pki.Cert{{Name: "n", Subject: "s", DaysLeft: 5}}); cs[0].Name != "n" || cs[0].SANs == nil || cs[0].DaysLeft != 5 {
		t.Fatalf("%+v", cs[0])
	}
}
