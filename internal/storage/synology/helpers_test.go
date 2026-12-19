package synology

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestRAIDNameAndUptime(t *testing.T) {
	for in, want := range map[string]string{
		"shr_without_disk_protect": "SHR (no protection)", "shr_2": "SHR-2", "SHR2": "SHR-2", "shr": "SHR",
		"raid_5": "RAID 5", "basic": "Basic", "Other": "other",
	} {
		if got := raidName(in); got != want {
			t.Errorf("raidName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]int64{"1:02:03": 3723, "0:00:09": 9, "bad": 0, "1:2": 0} {
		if got := parseUptime(in); got != want {
			t.Errorf("parseUptime(%q) = %d, want %d", in, got, want)
		}
	}
	if firstOf("", " ", "x") != "x" || firstOf() != "" {
		t.Error("firstOf")
	}
}

func TestFlexAndAPIError(t *testing.T) {
	var v struct{ A, B, C flex }
	if err := json.Unmarshal([]byte(`{"A": 3, "B": "4.5", "C": "n/a"}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.A != 3 || v.B != 4.5 || v.C != 0 {
		t.Errorf("flex = %+v", v)
	}
	if err := error(&apiError{api: "SYNO.API.Auth", code: 400}); err.Error() == "" || errors.Unwrap(err) != nil {
		t.Errorf("apiError = %v", err)
	}
	if got := (&apiError{api: "SYNO.X", code: 99999}).Error(); got != "synology: SYNO.X: error 99999" {
		t.Errorf("unknown code = %q", got)
	}
}
