package dnscheck

import (
	"strings"
	"testing"
)

func TestQueryLogChecks(t *testing.T) {
	servers := []Resolver{{ID: 3, Name: "dns3", Addresses: []string{"192.168.1.70"}}}

	off := QueryLogChecks(servers, QueryLog{})
	if len(off) != 1 || off[0].Status != Skip || off[0].Action != "" {
		t.Fatalf("off: %+v", off)
	}

	allow := func(ip string) bool { return ip == "192.168.1.70" }
	none := QueryLogChecks(servers, QueryLog{On: true, Listen: "[::]:4242", Allows: allow})
	if none[0].Status != Unknown || none[0].Action != ActionRecursorQueryLog || none[0].Target != 3 || strings.Contains(none[0].Detail, "allow") {
		t.Fatalf("none: %+v", none[0])
	}

	refused := QueryLogChecks(servers, QueryLog{On: true, Listen: "[::]:4242", Allows: func(string) bool { return false }})
	if !strings.Contains(refused[0].Detail, "dns_log.allow") {
		t.Fatalf("refused: %+v", refused[0])
	}

	ok := QueryLogChecks(servers, QueryLog{On: true, Listen: "[::]:4242", Senders: []string{"192.168.1.70"}, Allows: allow})
	if ok[0].Status != Pass || ok[0].Action != "" {
		t.Fatalf("ok: %+v", ok[0])
	}
}
