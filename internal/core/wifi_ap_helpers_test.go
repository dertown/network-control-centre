package core

import (
	"testing"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestChannelHelpers(t *testing.T) {
	if len(channelsOf("2.4")) != 13 || len(channelsOf("5")) == 0 || len(channelsOf("6")) == 0 || channelsOf("60") != nil {
		t.Error("channelsOf")
	}
	if !hasInt([]int{1, 6, 11}, 6) || hasInt([]int{1, 6, 11}, 7) || hasInt(nil, 1) {
		t.Error("hasInt")
	}
	if !hasStr([]string{"a"}, "a") || hasStr([]string{"a"}, "b") {
		t.Error("hasStr")
	}
	if !overlaps([]int{1, 2}, []int{2, 3}) || overlaps([]int{1}, []int{2}) || overlaps(nil, []int{1}) {
		t.Error("overlaps")
	}
	if joinInts([]int{1, 6, 11}) != "1, 6 and 11" || joinInts([]int{36}) != "36" {
		t.Errorf("joinInts = %q", joinInts([]int{1, 6, 11}))
	}
}

func TestWifiTextHelpers(t *testing.T) {
	if plural(1, "radio", "radios") != "1 radio" || plural(3, "radio", "radios") != "3 radios" || plural(0, "radio", "radios") != "0 radios" {
		t.Error("plural")
	}
	if channelText(0) != "auto" || channelText(36) != "36" {
		t.Error("channelText")
	}
	for _, tc := range []struct {
		mode string
		dbm  int
		want string
	}{{"", 0, "auto"}, {"auto", 5, "auto"}, {"custom", 17, "17 dBm"}, {"high", 0, "high"}} {
		if got := powerText(tc.mode, tc.dbm); got != tc.want {
			t.Errorf("powerText(%q,%d) = %q, want %q", tc.mode, tc.dbm, got, tc.want)
		}
	}
	bands := sortedBands(map[string]*inventory.Radio{"6": {}, "2.4": {}, "5": {}})
	if len(bands) != 3 || bands[0] != "2.4" || bands[1] != "5" || bands[2] != "6" {
		t.Errorf("sortedBands = %v", bands)
	}
	if capFirst("hello") != "Hello" || capFirst("") != "" {
		t.Error("capFirst")
	}
}
