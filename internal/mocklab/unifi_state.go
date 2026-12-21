package mocklab

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// uState is the changeable part of the pretend UniFi console: networks, device port
// overrides and per-client settings. Changes show up in what the console reports, as on a
// real console: a client moved to another network gets an address there.
type uState struct {
	mu       sync.Mutex
	networks []map[string]any
	wlans    []map[string]any
	// policies are the v2 zone firewall policies (a bare JSON array, no envelope).
	policies []map[string]any
	// zones are the v2 firewall zones and the networks in each.
	zones []map[string]any
	// forwards are the port forwards (rest/portforward).
	forwards []map[string]any
	groups   []map[string]any
	routes   []map[string]any
	devices  []map[string]any
	clients  []map[string]any
	users    map[string]map[string]any // by MAC
	down     map[string]bool           // switch ports switched off, "mac#port"
	// noOverride lists Wi-Fi clients (by MAC) whose access point ignores a Virtual Network
	// Override: when they rejoin they land back on their Wi-Fi network's VLAN.
	noOverride map[string]bool
	nextID     int
	// Writes records every change request, for tests: "METHOD path body".
	writes []string
}

// dataOf reads the "data" list of a UniFi answer from its JSON; the embedded samples must be valid.
func dataOf(b []byte) []map[string]any {
	var env struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		panic(err)
	}
	return env.Data
}

// newUState builds the mock console's state from the embedded sample data (networks, Wi-Fi
// networks, firewall policies and zones, port forwards, objects, routes, devices and clients).
// Devices without an id get one made from their MAC.
func newUState(devices []byte) *uState {
	s := &uState{networks: dataOf(RestNetworkConf), wlans: dataOf(RestWLANConf), policies: policiesOf(), zones: zonesOf(), forwards: dataOf(RestPortForward), groups: dataOf(RestFirewallGroup), routes: dataOf(RestRouting), devices: dataOf(devices), clients: dataOf(StatSta), users: map[string]map[string]any{}, down: map[string]bool{}}
	for _, d := range s.devices {
		if str(d["_id"]) == "" {
			d["_id"] = "dev_" + strings.ReplaceAll(strings.ToLower(str(d["mac"])), ":", "")
		}
	}
	return s
}

// envelope wraps data in UniFi's {meta: {rc: ok}, data} answer.
func envelope(data any) []byte {
	b, _ := json.Marshal(map[string]any{"meta": map[string]string{"rc": "ok"}, "data": data})
	return b
}

// apiErr answers like UniFi does for a failed call: the status code and an error envelope.
func apiErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]any{"meta": map[string]string{"rc": "error", "msg": msg}, "data": []any{}})
	_, _ = w.Write(b)
}

// list answers with one of the state's lists, read under the lock.
func (s *uState) list(sel func(*uState) []map[string]any) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return envelope(sel(s))
}

// str returns v as a string, or "" when it is not one.
func str(v any) string { x, _ := v.(string); return x }

// vlanOf reads a network's VLAN id, which UniFi sends as a number or as text; 0 when absent.
func vlanOf(n map[string]any) int {
	switch v := n["vlan"].(type) {
	case float64:
		return int(v)
	case string:
		var i int
		fmt.Sscanf(v, "%d", &i)
		return i
	}
	return 0
}

// network finds a network by its _id, or nil.
func (s *uState) network(id string) map[string]any {
	for _, n := range s.networks {
		if str(n["_id"]) == id {
			return n
		}
	}
	return nil
}

// readdress puts a client in a network. Like a real device, it keeps its old address until
// it reconnects (renew).
func (s *uState) readdress(c map[string]any, netID string) {
	n := s.network(netID)
	if n == nil {
		return
	}
	c["network_id"], c["network"] = netID, n["name"]
	if v := vlanOf(n); v > 0 && n["vlan_enabled"] == true {
		c["vlan"] = v
	} else {
		delete(c, "vlan")
	}
}

// renew is a client asking DHCP again: it gets its fixed IP, or an address in its network
// keeping the last number.
func (s *uState) renew(c map[string]any) {
	n := s.network(str(c["network_id"]))
	if n == nil {
		return
	}
	if u, ok := s.users[strings.ToLower(str(c["mac"]))]; ok && u["use_fixedip"] == true && str(u["network_id"]) == str(c["network_id"]) {
		c["ip"] = u["fixed_ip"]
		return
	}
	p, err := netip.ParsePrefix(str(n["ip_subnet"]))
	old, err2 := netip.ParseAddr(str(c["ip"]))
	if err != nil || err2 != nil || !p.Addr().Is4() {
		return
	}
	a, o := p.Masked().Addr().As4(), old.As4()
	a[3] = o[3]
	c["ip"] = netip.AddrFrom4(a).String()
}

// createNetwork handles POST rest/networkconf: it records the write, refuses a duplicate name and
// adds the network to the state.
func (s *uState) createNetwork(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, 400, "api.err.InvalidPayload")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(in)
	s.writes = append(s.writes, "POST rest/networkconf "+string(raw))
	for _, n := range s.networks {
		if strings.EqualFold(str(n["name"]), str(in["name"])) {
			apiErr(w, 400, "api.err.DuplicateName")
			return
		}
		if in["vlan_enabled"] == true && n["vlan_enabled"] == true && vlanOf(n) == vlanOf(in) {
			apiErr(w, 400, "api.err.VlanUsed")
			return
		}
	}
	s.nextID++
	in["_id"] = fmt.Sprintf("net_new%d", s.nextID)
	s.networks = append(s.networks, in)
	_, _ = w.Write(envelope([]any{in}))
}

// updateNetwork is a PUT of a whole network object, as UniFi expects.
func (s *uState) updateNetwork(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, 400, "api.err.InvalidPayload")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.network(r.PathValue("id"))
	if n == nil {
		apiErr(w, 400, "api.err.NetworkNotFound")
		return
	}
	s.writes = append(s.writes, "PUT rest/networkconf/"+r.PathValue("id")+" domain_name="+str(in["domain_name"]))
	for k, v := range in {
		if k != "_id" {
			n[k] = v
		}
	}
	_, _ = w.Write(envelope([]any{n}))
}

// updateWLAN is a PUT of a whole WLAN object. Clients on the SSID follow a change of name
// or network, as they would by rejoining. The passphrase is never recorded in Writes.
func (s *uState) updateWLAN(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, 400, "api.err.InvalidPayload")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var wl map[string]any
	for _, x := range s.wlans {
		if str(x["_id"]) == r.PathValue("id") {
			wl = x
		}
	}
	if wl == nil {
		apiErr(w, 400, "api.err.WlanNotFound")
		return
	}
	if p, ok := in["x_passphrase"].(string); ok && in["security"] == "wpapsk" && len(p) < 8 {
		apiErr(w, 400, "api.err.InvalidPassphrase")
		return
	}
	var changed []string
	for k, v := range in {
		if k == "_id" {
			continue
		}
		old, _ := json.Marshal(wl[k])
		nw, _ := json.Marshal(v)
		if string(old) != string(nw) {
			changed = append(changed, k)
		}
	}
	sortStrings(changed)
	s.writes = append(s.writes, "PUT rest/wlanconf/"+r.PathValue("id")+" "+strings.Join(changed, ","))
	oldName, oldNet := str(wl["name"]), str(wl["networkconf_id"])
	for k := range wl {
		if _, ok := in[k]; !ok && k != "_id" {
			delete(wl, k)
		}
	}
	for k, v := range in {
		if k != "_id" {
			wl[k] = v
		}
	}
	for _, c := range s.clients {
		if c["is_wired"] == true || str(c["essid"]) != oldName {
			continue
		}
		c["essid"] = wl["name"]
		if n := str(wl["networkconf_id"]); n != oldNet && n != "" {
			s.readdress(c, n)
			s.renew(c)
		}
	}
	_, _ = w.Write(envelope([]any{wl}))
}

// sortStrings sorts a short list in place (insertion sort).
func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// updateDevice handles a device update: switch port overrides (port profiles) or access point
// radio and Wi-Fi settings. It records the write.
func (s *uState) updateDevice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PortOverrides []map[string]any `json:"port_overrides"`
		RadioTable    []map[string]any `json:"radio_table"`
		WLANOverrides []map[string]any `json:"wlan_overrides"`
	}
	raw, _ := readAll(r)
	if err := json.Unmarshal(raw, &in); err != nil || (in.PortOverrides == nil && in.RadioTable == nil && in.WLANOverrides == nil) {
		apiErr(w, 400, "api.err.InvalidPayload")
		return
	}
	if in.PortOverrides == nil {
		s.updateRadios(w, r, raw, in.RadioTable, in.WLANOverrides)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, "PUT rest/device/"+r.PathValue("id")+" "+string(raw))
	var dev map[string]any
	for _, d := range s.devices {
		if str(d["_id"]) == r.PathValue("id") {
			dev = d
		}
	}
	if dev == nil {
		apiErr(w, 400, "api.err.UnknownDevice")
		return
	}
	list := make([]any, len(in.PortOverrides))
	for i, o := range in.PortOverrides {
		list[i] = o
		idx, _ := o["port_idx"].(float64)
		key := fmt.Sprintf("%s#%d", strings.ToLower(str(dev["mac"])), int(idx))
		if str(o["forward"]) == "disabled" {
			s.down[key] = true
			continue
		}
		wasDown := s.down[key]
		delete(s.down, key)
		native := str(o["native_networkconf_id"])
		for _, c := range s.portClients(str(dev["mac"]), int(idx)) {
			if native != "" && s.network(native) != nil {
				s.readdress(c, native)
			}
			if wasDown { // the link came back: the device asks for an address again
				s.renew(c)
			}
		}
	}
	dev["port_overrides"] = list
	_, _ = w.Write(envelope([]any{}))
}

// user returns the known-client record for a MAC, creating it for a client the mock has (the NAS
// starts with a fixed IP); nil for an unknown MAC.
func (s *uState) user(mac string) map[string]any {
	mac = strings.ToLower(mac)
	if u, ok := s.users[mac]; ok {
		return u
	}
	for _, c := range s.clients {
		if strings.EqualFold(str(c["mac"]), mac) {
			u := map[string]any{"_id": "user_" + strings.ReplaceAll(mac, ":", ""), "mac": mac}
			if mac == "de:ad:00:00:00:01" { // the NAS has a fixed IP
				u["use_fixedip"], u["fixed_ip"], u["network_id"] = true, "192.168.1.50", "net_default"
			}
			s.users[mac] = u
			return u
		}
	}
	return nil
}

// getUser answers GET for one known client's record.
func (s *uState) getUser(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.user(r.PathValue("mac"))
	if u == nil {
		apiErr(w, 400, "api.err.UnknownUser")
		return
	}
	_, _ = w.Write(envelope([]any{u}))
}

// updateUser handles PUT rest/user/{id}: it records the write, merges the fields into the client's
// record, copies the fixed IP onto the client and, for a network override on a Wi-Fi client, moves
// it to that network's address range.
func (s *uState) updateUser(w http.ResponseWriter, r *http.Request) {
	raw, _ := readAll(r)
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		apiErr(w, 400, "api.err.InvalidPayload")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, "PUT rest/user/"+r.PathValue("id")+" "+string(raw))
	var u map[string]any
	for mac := range s.users {
		if str(s.users[mac]["_id"]) == r.PathValue("id") {
			u = s.users[mac]
		}
	}
	if u == nil {
		apiErr(w, 400, "api.err.UnknownUser")
		return
	}
	for k, v := range in {
		u[k] = v
	}
	for _, c := range s.clients {
		if strings.EqualFold(str(c["mac"]), str(u["mac"])) {
			c["use_fixedip"], c["fixed_ip"] = u["use_fixedip"], u["fixed_ip"]
		}
	}
	if u["virtual_network_override_enabled"] == true {
		for _, c := range s.clients {
			if strings.EqualFold(str(c["mac"]), str(u["mac"])) && c["is_wired"] != true {
				s.readdress(c, str(u["virtual_network_override_id"]))
			}
		}
	}
	_, _ = w.Write(envelope([]any{u}))
}

// portClients lists the wired clients seen on a switch's port.
func (s *uState) portClients(swMAC string, idx int) []map[string]any {
	var out []map[string]any
	for _, c := range s.clients {
		sw, _ := c["sw_port"].(float64)
		if strings.EqualFold(str(c["sw_mac"]), swMAC) && int(sw) == idx && c["is_wired"] == true {
			out = append(out, c)
		}
	}
	return out
}

// command handles device manager commands (such as kick-sta, which makes a client rejoin and ask
// for an address) and records them.
func (s *uState) command(w http.ResponseWriter, r *http.Request) {
	raw, _ := readAll(r)
	var in map[string]any
	_ = json.Unmarshal(raw, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, "POST cmd/"+r.PathValue("mgr")+" "+string(raw))
	switch str(in["cmd"]) {
	case "kick-sta": // the client rejoins and asks for an address
		for _, c := range s.clients {
			if strings.EqualFold(str(c["mac"]), str(in["mac"])) {
				if s.noOverride[strings.ToLower(str(c["mac"]))] {
					for _, w := range s.wlans {
						if str(w["name"]) == str(c["essid"]) {
							s.readdress(c, str(w["networkconf_id"]))
						}
					}
				}
				s.renew(c)
			}
		}
	case "power-cycle":
		idx, _ := in["port_idx"].(float64)
		for _, c := range s.portClients(str(in["mac"]), int(idx)) {
			s.renew(c)
		}
	}
	_, _ = w.Write(envelope([]any{}))
}

// readAll reads a request body, at most 1 MiB.
func readAll(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(io.LimitReader(r.Body, 1<<20))
}

// Writes returns every change request the console received, as "METHOD path body".
func (s *uState) Writes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.writes...)
}

// allUsers is rest/user: every client's saved record.
func (s *uState) allUsers() []map[string]any {
	var out []map[string]any
	for _, c := range s.clients {
		if u := s.user(str(c["mac"])); u != nil {
			out = append(out, u)
		}
	}
	return out
}

// updateRadios changes an access point's radio settings and per-AP Wi-Fi overrides. A radio
// moved to a fixed channel reports it straight away, with the channel use measured afresh.
func (s *uState) updateRadios(w http.ResponseWriter, r *http.Request, raw []byte, table, overrides []map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, "PUT rest/device/"+r.PathValue("id")+" "+string(raw))
	var dev map[string]any
	for _, d := range s.devices {
		if str(d["_id"]) == r.PathValue("id") {
			dev = d
		}
	}
	if dev == nil {
		apiErr(w, 400, "api.err.UnknownDevice")
		return
	}
	if table != nil {
		for _, rt := range table {
			switch v := rt["channel"].(type) {
			case string:
				if v != "auto" {
					apiErr(w, 400, "api.err.InvalidChannel")
					return
				}
			case float64:
				if v < 1 || v > 233 {
					apiErr(w, 400, "api.err.InvalidChannel")
					return
				}
			}
		}
		old := map[string]map[string]any{}
		if list, ok := dev["radio_table"].([]any); ok {
			for _, x := range list {
				if m, ok := x.(map[string]any); ok {
					old[str(m["name"])] = m
				}
			}
		}
		list := make([]any, len(table))
		for i, rt := range table {
			list[i] = rt
			if stats, ok := dev["radio_table_stats"].([]any); ok {
				for _, x := range stats {
					st, ok := x.(map[string]any)
					if !ok || str(st["name"]) != str(rt["name"]) {
						continue
					}
					if ch, ok := rt["channel"].(float64); ok {
						if prev, _ := old[str(rt["name"])]["channel"].(float64); prev != ch {
							st["channel"] = ch
							st["cu_total"] = 14
						}
					}
				}
			}
		}
		dev["radio_table"] = list
	}
	if overrides != nil {
		list := make([]any, len(overrides))
		for i, o := range overrides {
			list[i] = o
		}
		dev["wlan_overrides"] = list
	}
	_, _ = w.Write(envelope([]any{}))
}

// policiesOf loads the embedded sample zone policies.
func policiesOf() []map[string]any {
	var out []map[string]any
	if err := json.Unmarshal(FirewallPolicies, &out); err != nil {
		panic(err)
	}
	return out
}

// listPolicies answers with the firewall policies.
func (s *uState) listPolicies(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.policies)
}

// changePolicy handles PUT (replace), POST (create) and DELETE on v2 firewall-policies.
// The console's predefined policies refuse a change or a delete.
func (s *uState) changePolicy(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if r.Method != http.MethodDelete {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, `{"message":"invalid payload"}`, http.StatusBadRequest)
			return
		}
	}
	for k := range in {
		if strings.HasPrefix(k, "attr_") && r.Method == http.MethodPut {
			http.Error(w, `{"errorCode":400,"message":"JSON parse error: Unrecognized field \"`+k+`\""}`, http.StatusBadRequest)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("id")
	s.writes = append(s.writes, r.Method+" firewall-policies/"+id)
	if r.Method == http.MethodPost {
		if str(in["name"]) == "" || in["source"] == nil || in["destination"] == nil {
			http.Error(w, `{"message":"api.err.InvalidPayload"}`, http.StatusBadRequest)
			return
		}
		s.nextID++
		in["_id"] = "fp_new_" + strconv.Itoa(s.nextID)
		in["predefined"] = false
		in["index"] = 10000 + len(s.policies)
		s.policies = append(s.policies, in)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(in)
		return
	}
	for i, p := range s.policies {
		if str(p["_id"]) != id {
			continue
		}
		if p["predefined"] == true {
			http.Error(w, `{"message":"api.err.PredefinedPolicy"}`, http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodDelete {
			s.policies = append(s.policies[:i], s.policies[i+1:]...)
		} else {
			in["_id"] = id
			s.policies[i] = in
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
		return
	}
	http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
}

// zonesOf loads the embedded sample firewall zones.
func zonesOf() []map[string]any {
	var out []map[string]any
	if err := json.Unmarshal(FirewallZones, &out); err != nil {
		panic(err)
	}
	return out
}

// listZones answers with the firewall zones.
func (s *uState) listZones(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.zones)
}

// changeZone handles PUT on v2 firewall/zone/{id}: the zone is replaced with the body, so the
// networks it lists are in it. Like the console it does not take them out of other zones
// itself here; a client that wants a network to move must also change the zone it left.
func (s *uState) changeZone(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, `{"message":"invalid payload"}`, http.StatusBadRequest)
		return
	}
	// like the console, accept only the fields the zone API knows
	for k := range in {
		if k != "_id" && k != "name" && k != "network_ids" {
			http.Error(w, `{"errorCode":400,"message":"JSON parse error: Unrecognized field \"`+k+`\""}`, http.StatusBadRequest)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("id")
	ids, _ := in["network_ids"].([]any)
	s.writes = append(s.writes, fmt.Sprintf("PUT firewall/zone/%s network_ids=%v", id, ids))
	for _, z := range s.zones {
		if str(z["_id"]) == id {
			// like the console: a network can't be dropped from a zone without being put in
			// another, and one put in this zone leaves the zone it was in
			if _, ok := in["network_ids"]; ok {
				now := map[string]bool{}
				for _, n := range ids {
					now[str(n)] = true
				}
				old, _ := z["network_ids"].([]any)
				for _, n := range old {
					if !now[str(n)] {
						http.Error(w, `{"code":"api.err.NetworkCantBeRemovedFromDefaultZone","details":{"ids":["`+str(n)+`"]},"errorCode":400,"message":"Network can't be removed from default zone"}`, http.StatusBadRequest)
						return
					}
				}
				for _, other := range s.zones {
					if str(other["_id"]) == id {
						continue
					}
					var keep []any
					cur, _ := other["network_ids"].([]any)
					for _, n := range cur {
						if !now[str(n)] {
							keep = append(keep, n)
						}
					}
					if keep == nil {
						keep = []any{}
					}
					other["network_ids"] = keep
				}
			}
			for k, v := range in { // a partial body updates the zone; other fields stay
				z[k] = v
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(z)
			return
		}
	}
	http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
}

// changeList returns a handler for POST, PUT and DELETE on a rest list (port forwards, groups,
// routes): the object is replaced with the body, as the console does. must names the fields a
// new object needs.
func (s *uState) changeList(list func() *[]map[string]any, name, idPrefix string, must ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		if r.Method != http.MethodDelete {
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				apiErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
				return
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		items := list()
		id := r.PathValue("id")
		s.writes = append(s.writes, r.Method+" "+name+"/"+id)
		if r.Method == http.MethodPost {
			for _, k := range must {
				if in[k] == nil || in[k] == "" {
					apiErr(w, http.StatusBadRequest, "api.err.InvalidPayload")
					return
				}
			}
			s.nextID++
			in["_id"] = idPrefix + strconv.Itoa(s.nextID)
			*items = append(*items, in)
			_, _ = w.Write(envelope([]any{in}))
			return
		}
		for i, f := range *items {
			if str(f["_id"]) != id {
				continue
			}
			if r.Method == http.MethodDelete {
				*items = append((*items)[:i], (*items)[i+1:]...)
			} else {
				in["_id"] = id
				(*items)[i] = in
			}
			_, _ = w.Write(envelope([]any{}))
			return
		}
		apiErr(w, http.StatusNotFound, "api.err.ObjectNotFound")
	}
}

// deleteNetwork handles DELETE on rest/networkconf/{id}. Like the console it refuses a
// network a Wi-Fi network still uses.
func (s *uState) deleteNetwork(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("id")
	s.writes = append(s.writes, "DELETE rest/networkconf/"+id)
	for _, wl := range s.wlans {
		if str(wl["networkconf_id"]) == id {
			apiErr(w, http.StatusBadRequest, "api.err.NetworkInUse")
			return
		}
	}
	for i, n := range s.networks {
		if str(n["_id"]) == id {
			s.networks = append(s.networks[:i], s.networks[i+1:]...)
			_, _ = w.Write(envelope([]any{}))
			return
		}
	}
	apiErr(w, http.StatusBadRequest, "api.err.NetworkNotFound")
}
