package mocklab

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// PiHole emulates Pi-hole v6's API for its DHCP server, handing out 192.168.1.100-199 on the
// Default LAN of the pretend UniFi network. Its leases match the pretend smart home clients,
// except the garage camera (set to a static address inside the pool), and add an old tablet
// that has gone offline and a phone with a private MAC that no switch reports.
func PiHole(password string) http.Handler {
	type lease struct {
		Expires int64  `json:"expires"`
		Name    string `json:"name"`
		HWAddr  string `json:"hwaddr"`
		IP      string `json:"ip"`
		Client  string `json:"clientid"`
	}
	now := time.Now().Unix()
	var mu sync.Mutex
	leases := []lease{
		{now + 20*3600, "kitchen-plug", "de:ad:00:00:00:09", "192.168.1.101", "*"},
		{now + 18*3600, "lounge-speaker", "de:ad:00:00:00:0a", "192.168.1.102", "*"},
		{now + 22*3600, "doorbell", "de:ad:00:00:00:0b", "192.168.1.103", "*"},
		{now + 9*3600, "Hall-lights", "de:ad:00:00:00:0c", "192.168.1.104", "*"},
		{now + 3*3600, "old-ipad", "de:ad:00:00:00:21", "192.168.1.120", "*"},
		{now + 23*3600, "Galaxy-S24", "6a:4f:12:9c:3e:b1", "192.168.1.150", "*"},
		{now + 1*3600, "*", "de:ad:00:00:00:22", "192.168.1.151", "*"},
	}
	hosts := []string{"de:ad:00:00:00:0d,192.168.1.110,laptop"}
	sid := "mock-pihole-sid"
	mux := http.NewServeMux()
	authed := func(r *http.Request) bool { return r.Header.Get("X-FTL-SID") == sid }
	mux.HandleFunc("POST /api/auth", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Password != password {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSON(w, map[string]any{"session": map[string]any{"valid": false, "message": "password incorrect"}})
			return
		}
		writeJSON(w, map[string]any{"session": map[string]any{"valid": true, "sid": sid, "validity": 1800}})
	})
	mux.HandleFunc("DELETE /api/auth", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/config/dhcp", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, `{"error":{"key":"unauthorized","message":"Unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, map[string]any{"config": map[string]any{"dhcp": map[string]any{
			"active": true, "start": "192.168.1.100", "end": "192.168.1.199", "router": "192.168.1.1", "netmask": "255.255.255.0",
			"leaseTime": "24h", "hosts": hosts,
		}}})
	})
	mux.HandleFunc("GET /api/dhcp/leases", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, `{"error":{"key":"unauthorized","message":"Unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, map[string]any{"leases": leases})
	})
	mux.HandleFunc("PUT /api/config/dhcp/hosts/{host}", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, `{"error":{"key":"unauthorized","message":"Unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		hosts = append(hosts, r.PathValue("host"))
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{"took": 0.01})
	})
	mux.HandleFunc("DELETE /api/dhcp/leases/{ip}", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, `{"error":{"key":"unauthorized","message":"Unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		ip := r.PathValue("ip")
		for i, l := range leases {
			if l.IP == ip {
				leases = append(leases[:i], leases[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]any{"error": map[string]any{"key": "not_found", "message": "Lease not found"}})
	})
	return mux
}

// Kea emulates the Kea Control Agent for a DHCPv4 server with two subnets on a lab behind
// another router: Servers (10.20.0.0/24, with reservations and an exclusion-like split pool)
// and Lab (10.20.1.0/24, with a declined lease).
func Kea(user, password string) http.Handler {
	type lease struct {
		IP       string `json:"ip-address"`
		HW       string `json:"hw-address"`
		Hostname string `json:"hostname"`
		SubnetID int    `json:"subnet-id"`
		ValidLft int64  `json:"valid-lft"`
		CLTT     int64  `json:"cltt"`
		State    int    `json:"state"`
	}
	now := time.Now().Unix()
	var mu sync.Mutex
	leases := []lease{
		{"10.20.0.50", "52:54:00:aa:01:50", "build-01.lab.", 1, 7200, now - 1800, 0},
		{"10.20.0.51", "52:54:00:aa:01:51", "build-02.lab.", 1, 7200, now - 3000, 0},
		{"10.20.0.52", "52:54:00:aa:01:52", "ci-runner.lab.", 1, 7200, now - 600, 0},
		{"10.20.0.60", "52:54:00:aa:01:60", "grafana.lab.", 1, 7200, now - 6000, 0},
		{"10.20.1.100", "3c:22:fb:10:20:01", "lab-laptop-1", 2, 3600, now - 900, 0},
		{"10.20.1.101", "3c:22:fb:10:20:02", "lab-laptop-2", 2, 3600, now - 2400, 0},
		{"10.20.1.102", "00:00:00:00:00:00", "", 2, 3600, now - 300, 1},
		{"10.20.1.103", "b8:27:eb:44:55:66", "raspberrypi", 2, 3600, now - 120, 0},
		{"10.20.1.110", "f2:9a:01:7c:aa:10", "", 2, 3600, now - 60, 0},
	}
	config := map[string]any{"Dhcp4": map[string]any{
		"valid-lifetime": 7200,
		"subnet4": []any{
			map[string]any{"id": 1, "subnet": "10.20.0.0/24", "user-context": map[string]any{"name": "Servers"},
				"pools":       []any{map[string]any{"pool": "10.20.0.50 - 10.20.0.99"}, map[string]any{"pool": "10.20.0.150 - 10.20.0.199"}},
				"option-data": []any{map[string]any{"name": "routers", "data": "10.20.0.1"}},
				"reservations": []any{
					map[string]any{"hw-address": "52:54:00:aa:01:0a", "ip-address": "10.20.0.10", "hostname": "db-01"},
					map[string]any{"hw-address": "52:54:00:aa:01:0b", "ip-address": "10.20.0.11", "hostname": "db-02"},
				}},
			map[string]any{"id": 2, "subnet": "10.20.1.0/24", "valid-lifetime": 3600, "user-context": map[string]any{"name": "Lab"},
				"pools":       []any{map[string]any{"pool": "10.20.1.100 - 10.20.1.199"}},
				"option-data": []any{map[string]any{"name": "routers", "data": "10.20.1.1"}}},
		},
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); user != "" && (!ok || u != user || p != password) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in struct {
			Command   string         `json:"command"`
			Arguments map[string]any `json:"arguments"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		ans := func(result int, text string, args any) {
			a := map[string]any{"result": result, "text": text}
			if args != nil {
				a["arguments"] = args
			}
			writeJSON(w, []any{a})
		}
		switch in.Command {
		case "config-get":
			ans(0, "", config)
		case "lease4-get-all":
			ans(0, "leases found", map[string]any{"leases": leases})
		case "lease4-get":
			ip, _ := in.Arguments["ip-address"].(string)
			for _, l := range leases {
				if l.IP == ip {
					ans(0, "IPv4 lease found.", l)
					return
				}
			}
			ans(3, "IPv4 lease not found.", nil)
		case "lease4-update":
			ip, _ := in.Arguments["ip-address"].(string)
			for i := range leases {
				if leases[i].IP == ip {
					if c, ok := in.Arguments["cltt"].(float64); ok {
						leases[i].CLTT = int64(c)
					}
					ans(0, "IPv4 lease updated.", nil)
					return
				}
			}
			ans(3, "IPv4 lease not found.", nil)
		case "lease4-del":
			ip, _ := in.Arguments["ip-address"].(string)
			for i, l := range leases {
				if l.IP == ip {
					leases = append(leases[:i], leases[i+1:]...)
					ans(0, "IPv4 lease deleted.", nil)
					return
				}
			}
			ans(3, "IPv4 lease not found.", nil)
		default:
			ans(2, "'"+strings.ReplaceAll(in.Command, "'", "")+"' command not supported.", nil)
		}
	})
}
