package mocklab

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSmallHelpers(t *testing.T) {
	if str("x") != "x" || str(1) != "" || str(nil) != "" {
		t.Error("str")
	}
	for in, want := range map[string]int{`{"vlan": 20}`: 20, `{"vlan": "30"}`: 30, `{}`: 0, `{"vlan": true}`: 0} {
		var m map[string]any
		_ = json.Unmarshal([]byte(in), &m)
		if got := vlanOf(m); got != want {
			t.Errorf("vlanOf(%s) = %d, want %d", in, got, want)
		}
	}
	a := []string{"c", "a", "b"}
	sortStrings(a)
	if strings.Join(a, "") != "abc" {
		t.Errorf("sortStrings = %v", a)
	}
}

func TestEnvelopeAndAPIErr(t *testing.T) {
	rows := dataOf(envelope([]map[string]any{{"a": 1}, {"a": 2}}))
	if len(rows) != 2 || rows[1]["a"].(float64) != 2 {
		t.Errorf("round trip = %v", rows)
	}
	w := httptest.NewRecorder()
	apiErr(w, 400, "api.err.Bad")
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"rc":"error"`) || !strings.Contains(w.Body.String(), "api.err.Bad") {
		t.Errorf("apiErr = %d %s", w.Code, w.Body)
	}
}

func TestSampleStateLoads(t *testing.T) {
	s := newUState(StatDevice)
	if len(s.networks) == 0 || len(s.policies) == 0 || len(s.zones) == 0 || len(s.devices) == 0 {
		t.Fatalf("sample data missing: %d networks, %d policies, %d zones, %d devices", len(s.networks), len(s.policies), len(s.zones), len(s.devices))
	}
	for _, d := range s.devices {
		if str(d["_id"]) == "" {
			t.Error("every device must have an id")
		}
	}
	id := str(s.networks[0]["_id"])
	if s.network(id) == nil || s.network("zz") != nil {
		t.Error("network lookup")
	}
	if got := dataOf(s.list(func(u *uState) []map[string]any { return u.networks })); len(got) != len(s.networks) {
		t.Error("list")
	}
	// the NAS has a fixed IP in the sample; an unknown MAC has no record
	if u := s.user("DE:AD:00:00:00:01"); u == nil || u["fixed_ip"] != "192.168.1.50" {
		t.Errorf("NAS record = %v", u)
	}
	if s.user("00:00:00:00:00:00") != nil {
		t.Error("unknown MAC")
	}
	if len(policiesOf()) == 0 || len(zonesOf()) == 0 {
		t.Error("embedded policies and zones")
	}
}
