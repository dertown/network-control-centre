package mocklab

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// get requests path from h and returns the status code.
func get(h http.Handler, path string, hdr map[string]string) int {
	req := httptest.NewRequest("GET", path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestPowerDNSMocksCheckTheAPIKey(t *testing.T) {
	for name, h := range map[string]http.Handler{"pdns": NewPowerDNS("k"), "recursor": NewRecursor("k")} {
		if c := get(h, "/api/v1/servers/localhost", nil); c != 401 && c != 403 {
			t.Errorf("%s without a key: %d", name, c)
		}
		if c := get(h, "/api/v1/servers/localhost", map[string]string{"X-API-Key": "k"}); c != 200 {
			t.Errorf("%s with the key: %d", name, c)
		}
	}
}

func TestHandlersAnswerWithoutServerErrors(t *testing.T) {
	handlers := map[string]http.Handler{
		"unifi": UniFi(), "loops": UniFiWithLoops(), "office": UniFiOffice(), "homelab": UniFiHomelab(),
		"pihole": PiHole("pw"), "kea": Kea("u", "pw"), "ha": HomeAssistant("tok"),
		"proxmox": Proxmox("secret", "pw"), "qnap": QNAP("pw"), "synology": Synology("pw"),
	}
	for name, h := range handlers {
		for _, path := range []string{"/", "/api/auth/login", "/unknown/path"} {
			if c := get(h, path, nil); c >= 500 {
				t.Errorf("%s %s: status %d", name, path, c)
			}
		}
	}
}

func TestUniFiLabRemembersWrites(t *testing.T) {
	lab := NewUniFi()
	if len(lab.Writes()) != 0 {
		t.Fatal("a new console has no writes")
	}
	lab.IgnoreOverride("AA:BB:CC:00:00:01")
	if !lab.state.noOverride["aa:bb:cc:00:00:01"] {
		t.Fatal("override should be remembered in lower case")
	}
	if len(LoopDevices()) == 0 {
		t.Fatal("loop devices should not be empty")
	}
}
