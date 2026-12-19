package unifi

import (
	"strings"
	"testing"
	"time"

	inv "github.com/dertown/network-control-centre/internal/inventory"
)

func TestRawEventTextAndWhen(t *testing.T) {
	if (rawEvent{Msg: "a", Message: "b"}).text() != "a" || (rawEvent{Message: "b"}).text() != "b" {
		t.Error("text")
	}
	if got := (rawEvent{Time: 1_700_000_000_000}).when(); got.Unix() != 1_700_000_000 || got.Location() != time.UTC {
		t.Errorf("millisecond time = %v", got)
	}
	if got := (rawEvent{Datetime: "2026-01-02T03:04:05+02:00"}).when(); !got.Equal(time.Date(2026, 1, 2, 1, 4, 5, 0, time.UTC)) {
		t.Errorf("datetime = %v", got)
	}
	if !(rawEvent{Datetime: "junk"}).when().IsZero() {
		t.Error("unusable time is zero")
	}
}

func TestEndpointKey(t *testing.T) {
	if (endpoint{mac: "aa", port: 3}).key() != "aa#3" || (endpoint{mac: "aa", peer: "bb"}).key() != "aa?bb" {
		t.Error("key")
	}
}

func TestUnionFind(t *testing.T) {
	u := unionFind{}
	if !u.union("a", "b") || !u.union("b", "c") {
		t.Fatal("joining separate groups reports true")
	}
	if u.union("a", "c") {
		t.Error("a and c are already connected: a loop")
	}
	if u.find("a") != u.find("c") || u.find("a") == u.find("z") {
		t.Error("find")
	}
}

func TestBFSPath(t *testing.T) {
	adj := map[string][]string{"a": {"b"}, "b": {"a", "c"}, "c": {"b", "d"}, "d": {"c"}, "x": nil}
	if got := strings.Join(bfsPath(adj, "a", "d"), ">"); got != "a>b>c>d" {
		t.Errorf("path = %s", got)
	}
	if got := bfsPath(adj, "a", "a"); len(got) != 1 {
		t.Errorf("same node = %v", got)
	}
	if bfsPath(adj, "a", "x") != nil {
		t.Error("unreachable node gives nil")
	}
}

func TestLoopSmallHelpers(t *testing.T) {
	if firstPort(map[int]bool{5: true, 2: true, 9: true}) != 2 || firstPort(nil) != 0 {
		t.Error("firstPort")
	}
	ps := dedupPorts([]inv.LoopPort{{Device: "a", Port: 1}, {Device: "a", Port: 1, PortName: "dup"}, {Device: "a", Port: 2}, {Device: "b", Port: 1}})
	if len(ps) != 3 || ps[0].PortName != "" {
		t.Errorf("dedupPorts = %+v", ps)
	}
	for in, want := range map[string]string{"": "", "a": "a", "a,b": "a and b", "a,b,c": "a, b and c"} {
		var items []string
		if in != "" {
			items = strings.Split(in, ",")
		}
		if got := joinAnd(items); got != want {
			t.Errorf("joinAnd(%q) = %q, want %q", in, got, want)
		}
	}
	if orUnknown("") != "(port unknown)" || orUnknown("Port 3") != "Port 3" {
		t.Error("orUnknown")
	}
}

func TestLoopIDIsStableAndOrderIndependent(t *testing.T) {
	a := inv.Loop{Kind: "cable", Summary: "s", Ports: []inv.LoopPort{{Device: "a", Port: 1}, {Device: "b", Port: 2}}}
	b := inv.Loop{Kind: "cable", Summary: "s", Ports: []inv.LoopPort{{Device: "b", Port: 2}, {Device: "a", Port: 1}}}
	c := inv.Loop{Kind: "stp", Summary: "s", Ports: a.Ports}
	if loopID(a) != loopID(b) || loopID(a) == loopID(c) || !strings.HasPrefix(loopID(a), "loop-") || len(loopID(a)) != 17 {
		t.Errorf("ids: %s %s %s", loopID(a), loopID(b), loopID(c))
	}
}
