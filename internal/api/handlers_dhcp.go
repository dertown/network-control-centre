package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// freeShown caps how many free addresses one scope lists (the count is always exact).
const freeShown = 1024

// dhcpLease is a lease as the DHCP page shows it: with whether the device is online now and
// the name the network knows it by.
type dhcpLease struct {
	dhcp.Lease
	Online bool   `json:"online"`
	Known  string `json:"known_as,omitempty"` // the router's or the IP scanner's name
	// Approved is set when the device is approved as known in the IP scanner.
	Approved bool `json:"approved"`
}

// dhcpScope is a scope with its usage, free addresses, and addresses used without a lease.
type dhcpScope struct {
	dhcp.Scope
	Usage dhcp.Usage `json:"usage"`
	Free  []string   `json:"free"`
	// Unleased are addresses inside the pools that devices use without a lease (static
	// addresses), which DHCP could hand out again and cause a conflict.
	Unleased []dhcpSeen `json:"unleased,omitempty"`
}

type dhcpSeen struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Name string `json:"name,omitempty"`
	// Device is set for gear the controller manages (a switch or access point): its address is
	// set in the device's own settings, so it can't be reserved from here.
	Device bool `json:"device,omitempty"`
}

// dhcpSource is one DHCP connection, or a router that hands out addresses itself.
type dhcpSource struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Address   string     `json:"address"`
	Enabled   bool       `json:"enabled"`
	LastError string     `json:"last_error,omitempty"`
	TakenAt   *time.Time `json:"taken_at,omitempty"`
	Router    bool       `json:"router,omitempty"` // a router's built-in DHCP, read from its networks (leases are read-only)
	// RouterID is the router's connection id; reservations on its networks are made with it.
	RouterID int64       `json:"router_id,omitempty"`
	Release  bool        `json:"can_release"`
	Reserve  bool        `json:"can_reserve"`
	Renew    bool        `json:"can_renew"`
	Warnings []string    `json:"warnings,omitempty"`
	Scopes   []dhcpScope `json:"scopes"`
	Leases   []dhcpLease `json:"leases"`
}

// onlineView is what the latest router and switch polls saw: MAC -> client, IP -> MAC.
type onlineView struct {
	byMAC map[string]inventory.Client
	byIP  map[string]string
	// managed are the MACs of devices a controller has adopted (UniFi gear): their address is
	// set in the device's own settings, not as a client reservation.
	managed map[string]bool
	snaps   []inventory.Snapshot
}

// onlineNow gathers who is on the network now from the latest snapshots, indexed by MAC and IP, plus which
// addresses belong to managed devices.
func (s *Server) onlineNow(ctx context.Context) (*onlineView, error) {
	snaps, err := core.LatestSnapshots(ctx, s.Store.DB)
	if err != nil {
		return nil, err
	}
	v := &onlineView{byMAC: map[string]inventory.Client{}, byIP: map[string]string{}, managed: map[string]bool{}, snaps: snaps}
	for _, sn := range snaps {
		for _, c := range sn.Clients {
			mac := dhcp.NormMAC(c.MAC)
			v.byMAC[mac] = c
			if c.IP != "" {
				v.byIP[c.IP] = mac
			}
		}
		for _, d := range sn.Devices {
			if d.MAC == "" || d.Discovery == inventory.SourceInferred {
				continue
			}
			mac := dhcp.NormMAC(d.MAC)
			if d.Discovery == inventory.SourceController {
				v.managed[mac] = true
			}
			if _, ok := v.byMAC[mac]; !ok {
				v.byMAC[mac] = inventory.Client{MAC: mac, Name: d.Name, IP: d.IP, Vendor: d.Make, Wired: true}
			}
			if d.IP != "" {
				v.byIP[d.IP] = mac
			}
		}
	}
	return v, nil
}

// listDHCP returns every DHCP server with its scopes, leases and reservations, marking which leases are online now.
func (s *Server) listDHCP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ts, err := s.Targets.List(ctx, core.CategoryDHCP)
	if err != nil {
		s.fail(w, err)
		return
	}
	entries, err := core.LatestDHCP(ctx, s.Store.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	on, err := s.onlineNow(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	hosts, err := core.Hosts(ctx, s.Store.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	byHost := map[string]core.Host{}
	for _, h := range hosts {
		byHost[h.MAC] = h
	}
	byID := map[int64]*dhcp.Inventory{}
	for i := range entries {
		byID[entries[i].TargetID] = &entries[i].Inventory
	}
	out := struct {
		Sources []dhcpSource `json:"sources"`
	}{Sources: []dhcpSource{}}
	for _, t := range ts {
		src := dhcpSource{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Enabled: t.Enabled, LastError: t.LastError,
			Scopes: []dhcpScope{}, Leases: []dhcpLease{}}
		if inv, ok := byID[t.ID]; ok && t.Enabled {
			at := inv.TakenAt
			src.TakenAt, src.Release, src.Reserve, src.Renew, src.Warnings = &at, inv.CanRelease, inv.CanReserve, inv.CanRenew, inv.Warnings
			fillDHCP(&src, inv, on, byHost)
		}
		out.Sources = append(out.Sources, src)
	}
	covered := map[string]bool{}
	for _, src := range out.Sources {
		for _, sc := range src.Scopes {
			covered[sc.Subnet] = true
		}
	}
	routers := map[string]int64{}
	if dts, err := s.Targets.List(ctx, core.CategoryDevice); err == nil {
		for _, t := range dts {
			if t.Enabled {
				if d, err := drivers.Get(t.Kind); err == nil {
					if _, ok := d.(drivers.FixedIPSetter); ok {
						routers[t.Name] = t.ID
					}
				}
			}
		}
	}
	for _, rs := range routerDHCP(on, byHost, covered) {
		rs.RouterID = routers[rs.Name]
		rs.Reserve = rs.RouterID != 0
		out.Sources = append(out.Sources, rs)
	}
	writeJSON(w, 200, out)
}

// fillDHCP adds a server's scopes and leases, with what the network sees, to src.
func fillDHCP(src *dhcpSource, inv *dhcp.Inventory, on *onlineView, byHost map[string]core.Host) {
	leased := map[string]bool{}
	for _, l := range inv.Leases {
		leased[l.IP] = true
		dl := dhcpLease{Lease: l}
		if c, ok := on.byMAC[l.MAC]; ok {
			dl.Online = c.IP == "" || c.IP == l.IP
			if c.Name != "" && c.Name != c.MAC {
				dl.Known = c.Name
			}
		}
		if h, ok := byHost[l.MAC]; ok {
			dl.Approved = h.Approved
			if dl.Known == "" && h.Name != "" {
				dl.Known = h.Name
			}
		}
		src.Leases = append(src.Leases, dl)
	}
	sort.SliceStable(src.Leases, func(i, j int) bool { return ipLess(src.Leases[i].IP, src.Leases[j].IP) })
	for _, sc := range inv.Scopes {
		seen := map[string]bool{}
		var unleased []dhcpSeen
		for ip, mac := range on.byIP {
			if !dhcp.InScope(sc, ip) {
				continue
			}
			seen[ip] = true
			if !leased[ip] && inPools(sc, ip) {
				unleased = append(unleased, dhcpSeen{IP: ip, MAC: mac, Name: on.byMAC[mac].Name, Device: on.managed[mac]})
			}
		}
		sort.Slice(unleased, func(i, j int) bool { return ipLess(unleased[i].IP, unleased[j].IP) })
		free, u := dhcp.Free(sc, inv.Leases, seen, freeShown)
		if free == nil {
			free = []string{}
		}
		src.Scopes = append(src.Scopes, dhcpScope{Scope: sc, Usage: u, Free: free, Unleased: unleased})
	}
}

// inPools reports whether ip falls inside any of the scope's address pools.
func inPools(sc dhcp.Scope, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range sc.Pools {
		s, err1 := netip.ParseAddr(p.Start)
		e, err2 := netip.ParseAddr(p.End)
		if err1 == nil && err2 == nil && a.Compare(s) >= 0 && a.Compare(e) <= 0 {
			return true
		}
	}
	return false
}

// ipLess orders two address strings numerically, falling back to text order if either is not an address.
func ipLess(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return a < b
	}
	return x.Less(y)
}

// routerDHCP lists the networks a router hands out addresses on itself (UniFi). The router's
// API has no lease table and can't release a lease, so these are read-only: the clients it
// reports stand in for leases, which is enough to find free addresses. Networks whose subnet
// a DHCP connection already serves are left out (the router relays or has DHCP off there).
func routerDHCP(on *onlineView, byHost map[string]core.Host, covered map[string]bool) []dhcpSource {
	var out []dhcpSource
	for _, sn := range on.snaps {
		src := dhcpSource{ID: 0, Name: sn.Target, Kind: "router", Enabled: true, Router: true, Scopes: []dhcpScope{}, Leases: []dhcpLease{}}
		at := sn.TakenAt
		src.TakenAt = &at
		inv := routerInventory(sn, covered)
		if len(inv.Scopes) == 0 {
			continue
		}
		fillDHCP(&src, inv, on, byHost)
		out = append(out, src)
	}
	return out
}

// dhcpTarget resolves a DHCP connection and its latest read for a release.
func (s *Server) dhcpTarget(r *http.Request, id int64) (*core.Target, dhcp.Releaser, map[string]string, *dhcp.Inventory, int, error) {
	t, err := s.Targets.Get(r.Context(), id)
	if err != nil || t.Category != core.CategoryDHCP {
		return nil, nil, nil, nil, 404, errors.New("no such DHCP connection")
	}
	if !t.Enabled {
		return nil, nil, nil, nil, 409, errors.New(t.Name + " is disabled")
	}
	prov, err := dhcp.Get(t.Kind)
	if err != nil {
		return nil, nil, nil, nil, 500, err
	}
	rel, ok := prov.(dhcp.Releaser)
	if !ok {
		return nil, nil, nil, nil, 501, errors.New(t.Kind + " connections can't release leases")
	}
	inv, err := core.DHCPFor(r.Context(), s.Store.DB, t.ID)
	if err != nil {
		return nil, nil, nil, nil, 0, err
	}
	if inv == nil {
		return nil, nil, nil, nil, 409, errors.New(t.Name + " has not been read yet; refresh it first")
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		return nil, nil, nil, nil, 0, err
	}
	return t, rel, creds, inv, 0, nil
}

type releaseIn struct {
	ID      int64    `json:"id"`
	IPs     []string `json:"ips"`
	Confirm bool     `json:"confirm"`
}

// releasePlan is the preview of a release: the leases, and what to expect.
type releasePlan struct {
	Server   string      `json:"server"`
	Leases   []dhcpLease `json:"leases"`
	Warnings []string    `json:"warnings"`
}

// planRelease works out which leases a release request would remove and what is online on them, without changing anything.
func (s *Server) planRelease(r *http.Request, in releaseIn) (*core.Target, dhcp.Releaser, map[string]string, *releasePlan, int, error) {
	t, rel, creds, inv, code, err := s.dhcpTarget(r, in.ID)
	if err != nil {
		return nil, nil, nil, nil, code, err
	}
	leases, err := dhcp.Plan(inv, in.IPs)
	if err != nil {
		return nil, nil, nil, nil, 400, err
	}
	on, err := s.onlineNow(r.Context())
	if err != nil {
		return nil, nil, nil, nil, 0, err
	}
	plan := &releasePlan{Server: t.Name, Leases: []dhcpLease{}, Warnings: []string{}}
	var online []string
	for _, l := range leases {
		dl := dhcpLease{Lease: l}
		if c, ok := on.byMAC[l.MAC]; ok && (c.IP == "" || c.IP == l.IP) {
			dl.Online = true
			dl.Known = c.Name
			name := c.Name
			if name == "" {
				name = l.MAC
			}
			online = append(online, name+" ("+l.IP+")")
		}
		plan.Leases = append(plan.Leases, dl)
	}
	if len(online) > 0 {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s still online. A released device keeps using its address until it renews, "+
			"and the server may hand the same address to another device in the meantime: reconnect or restart it afterwards.",
			strings.Join(online, ", ")+map[bool]string{true: " is", false: " are"}[len(online) == 1]))
	}
	return t, rel, creds, plan, 0, nil
}

// dhcpReleasePlan previews a release without changing anything.
func (s *Server) dhcpReleasePlan(w http.ResponseWriter, r *http.Request) {
	var in releaseIn
	if !readJSON(w, r, &in) {
		return
	}
	_, _, _, plan, code, err := s.planRelease(r, in)
	if err != nil {
		s.vmFail(w, code, err)
		return
	}
	writeJSON(w, 200, plan)
}

// dhcpRelease releases leases after a preview (confirm: true).
func (s *Server) dhcpRelease(w http.ResponseWriter, r *http.Request) {
	var in releaseIn
	if !readJSON(w, r, &in) {
		return
	}
	t, rel, creds, plan, code, err := s.planRelease(r, in)
	if err != nil {
		s.vmFail(w, code, err)
		return
	}
	if !in.Confirm {
		writeErr(w, 409, "preview the release and confirm it first")
		return
	}
	leases := make([]dhcp.Lease, 0, len(plan.Leases))
	for _, l := range plan.Leases {
		leases = append(leases, l.Lease)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	results := rel.Release(ctx, core.DHCPServer(t), creds, leases)
	failed := 0
	for i, res := range results {
		if !res.OK {
			failed++
		}
		detail := map[string]string{"ip": res.IP, "result": "ok"}
		if i < len(leases) {
			detail["mac"], detail["hostname"], detail["scope"] = leases[i].MAC, leases[i].Hostname, leases[i].Scope
		}
		if !res.OK {
			detail["result"] = "failed: " + res.Error
		}
		_ = s.Audit.Record(r.Context(), actor(r), "dhcp.lease.release", "dhcp/"+t.Name+"/"+res.IP, detail)
	}
	// show the freed addresses at once, then read the server again
	gone := map[string]bool{}
	for _, res := range results {
		gone[res.IP] = res.OK
	}
	if inv, err := core.DHCPFor(r.Context(), s.Store.DB, t.ID); err == nil && inv != nil {
		kept := inv.Leases[:0]
		for _, l := range inv.Leases {
			if l.Reservation || !gone[l.IP] {
				kept = append(kept, l)
			}
		}
		inv.Leases = kept
		_ = core.SaveDHCP(r.Context(), s.Store.DB, t.ID, inv)
	}
	s.refreshStorage(t.ID, 2*time.Second)
	writeJSON(w, 200, map[string]any{"ok": failed == 0, "results": results})
}

// dhcpRenew renews dynamic leases on the server: each term starts again from now.
func (s *Server) dhcpRenew(w http.ResponseWriter, r *http.Request) {
	var in releaseIn
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Targets.Get(r.Context(), in.ID)
	if err != nil || t.Category != core.CategoryDHCP {
		writeErr(w, 404, "no such DHCP connection")
		return
	}
	prov, err := dhcp.Get(t.Kind)
	if err != nil {
		s.vmFail(w, 500, err)
		return
	}
	ren, ok := prov.(dhcp.Renewer)
	if !ok {
		writeErr(w, 501, t.Kind+" connections can't renew leases")
		return
	}
	if !t.Enabled {
		writeErr(w, 409, t.Name+" is disabled")
		return
	}
	inv, err := core.DHCPFor(r.Context(), s.Store.DB, t.ID)
	if err != nil {
		s.vmFail(w, 0, err)
		return
	}
	if inv == nil {
		writeErr(w, 409, t.Name+" has not been read yet; refresh it first")
		return
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		s.vmFail(w, 0, err)
		return
	}
	leases, err := dhcp.Plan(inv, in.IPs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	results := ren.Renew(ctx, core.DHCPServer(t), creds, leases)
	failed := 0
	for i, res := range results {
		detail := map[string]string{"ip": res.IP, "result": "ok"}
		if i < len(leases) {
			detail["mac"], detail["hostname"], detail["scope"] = leases[i].MAC, leases[i].Hostname, leases[i].Scope
		}
		if !res.OK {
			failed++
			detail["result"] = "failed: " + res.Error
		}
		_ = s.Audit.Record(r.Context(), actor(r), "dhcp.lease.renew", "dhcp/"+t.Name+"/"+res.IP, detail)
	}
	s.refreshStorage(t.ID, 2*time.Second)
	writeJSON(w, 200, map[string]any{"ok": failed == 0, "results": results})
}

type reserveIn struct {
	ID       int64  `json:"id"`
	Router   bool   `json:"router"` // id is a router connection and scope one of its networks
	Scope    string `json:"scope"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	Confirm  bool   `json:"confirm"`
}

// reservePlan is the preview of a reservation.
type reservePlan struct {
	Server      string           `json:"server"`
	Reservation dhcp.Reservation `json:"reservation"`
	Known       string           `json:"known_as,omitempty"`
	Online      bool             `json:"online"`
	Warnings    []string         `json:"warnings"`
}

// reserveTarget is where a reservation is made: a DHCP server, or a router's own DHCP.
type reserveTarget struct {
	t     *core.Target
	srv   dhcp.Reserver // a DHCP server
	fixed drivers.FixedIPSetter
	inv   *dhcp.Inventory
	creds map[string]string
}

// planReserve checks a reservation request against the scope and current leases and returns the plan with any
// warnings, without changing anything.
func (s *Server) planReserve(r *http.Request, in reserveIn) (*reserveTarget, *reservePlan, int, error) {
	rt, code, err := s.reserveTarget(r, in)
	if err != nil {
		return nil, nil, code, err
	}
	t, inv := rt.t, rt.inv
	rv, warns, err := dhcp.PlanReserve(inv, dhcp.Reservation{IP: in.IP, MAC: in.MAC, Hostname: in.Hostname, Scope: in.Scope})
	if err != nil {
		return nil, nil, 400, err
	}
	on, err := s.onlineNow(r.Context())
	if err != nil {
		return nil, nil, 0, err
	}
	if rt.fixed != nil && on.managed[rv.MAC] {
		name := on.byMAC[rv.MAC].Name
		if name == "" {
			name = rv.MAC
		}
		return nil, nil, 400, fmt.Errorf("%s is a device %s manages, so it can't have a client reservation. Set its address in the UniFi console: Devices, pick it, Settings, IP configuration (static)", name, t.Name)
	}
	plan := &reservePlan{Server: t.Name, Reservation: rv, Warnings: warns}
	if plan.Warnings == nil {
		plan.Warnings = []string{}
	}
	if c, ok := on.byMAC[rv.MAC]; ok {
		plan.Online = true
		if c.Name != "" && c.Name != c.MAC {
			plan.Known = c.Name
		}
		if c.IP != "" && c.IP != rv.IP {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("The network sees this device at %s, not %s. It keeps its current address until it renews or reconnects.", c.IP, rv.IP))
		}
	}
	if other, ok := on.byIP[rv.IP]; ok && other != rv.MAC {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s is in use right now by %s. Reserving it for another device causes a conflict until that device moves.", rv.IP, other))
	}
	return rt, plan, 0, nil
}

// dhcpReservePlan previews a reservation without changing anything.
func (s *Server) dhcpReservePlan(w http.ResponseWriter, r *http.Request) {
	var in reserveIn
	if !readJSON(w, r, &in) {
		return
	}
	_, plan, code, err := s.planReserve(r, in)
	if err != nil {
		s.vmFail(w, code, err)
		return
	}
	writeJSON(w, 200, plan)
}

// dhcpReserve adds a reservation after a preview (confirm: true).
func (s *Server) dhcpReserve(w http.ResponseWriter, r *http.Request) {
	var in reserveIn
	if !readJSON(w, r, &in) {
		return
	}
	rt, plan, code, err := s.planReserve(r, in)
	if err != nil {
		s.vmFail(w, code, err)
		return
	}
	if !in.Confirm {
		writeErr(w, 409, "preview the reservation and confirm it first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	t, rv := rt.t, plan.Reservation
	var results []dhcp.Result
	if rt.fixed != nil {
		res := dhcp.Result{IP: rv.IP, OK: true}
		if err := rt.fixed.SetFixedIP(ctx, devTarget(t), rt.creds, rv.MAC, rv.IP, rv.Scope, rv.Hostname); err != nil {
			res.OK, res.Error = false, err.Error()
		}
		results = []dhcp.Result{res}
	} else {
		results = rt.srv.Reserve(ctx, core.DHCPServer(t), rt.creds, []dhcp.Reservation{rv})
	}
	ok := len(results) == 1 && results[0].OK
	detail := map[string]string{"ip": rv.IP, "mac": rv.MAC, "hostname": rv.Hostname, "scope": rv.Scope, "result": "ok"}
	if !ok {
		msg := "no answer"
		if len(results) > 0 {
			msg = results[0].Error
		}
		detail["result"] = "failed: " + msg
	}
	_ = s.Audit.Record(r.Context(), actor(r), "dhcp.reservation.add", "dhcp/"+t.Name+"/"+rv.IP, detail)
	if ok && rt.fixed != nil {
		s.refreshTarget(t.ID, 2*time.Second, 8*time.Second)
	} else if ok {
		// show the reservation at once (replacing the device's dynamic lease), then read the server again
		if inv, err := core.DHCPFor(r.Context(), s.Store.DB, t.ID); err == nil && inv != nil {
			kept := inv.Leases[:0]
			for _, l := range inv.Leases {
				if !l.Reservation && l.Scope == rv.Scope && (l.IP == rv.IP || l.MAC == rv.MAC) {
					continue
				}
				kept = append(kept, l)
			}
			inv.Leases = append(kept, dhcp.Lease{IP: rv.IP, MAC: rv.MAC, Hostname: rv.Hostname, Scope: rv.Scope, Reservation: true})
			_ = core.SaveDHCP(r.Context(), s.Store.DB, t.ID, inv)
		}
		s.refreshStorage(t.ID, 2*time.Second)
	}
	writeJSON(w, 200, map[string]any{"ok": ok, "results": results})
}

// reserveTarget resolves the connection a reservation goes to, with the latest read of its DHCP.
func (s *Server) reserveTarget(r *http.Request, in reserveIn) (*reserveTarget, int, error) {
	t, err := s.Targets.Get(r.Context(), in.ID)
	if err != nil {
		return nil, 404, errors.New("no such connection")
	}
	if !t.Enabled {
		return nil, 409, errors.New(t.Name + " is disabled")
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		return nil, 0, err
	}
	rt := &reserveTarget{t: t, creds: creds}
	if in.Router {
		if t.Category != core.CategoryDevice {
			return nil, 400, errors.New(t.Name + " is not a router connection")
		}
		d, err := drivers.Get(t.Kind)
		if err != nil {
			return nil, 500, err
		}
		fs, ok := d.(drivers.FixedIPSetter)
		if !ok {
			return nil, 501, errors.New(t.Kind + " connections can't reserve addresses")
		}
		rt.fixed = fs
		on, err := s.onlineNow(r.Context())
		if err != nil {
			return nil, 0, err
		}
		for _, sn := range on.snaps {
			if sn.Target == t.Name {
				rt.inv = routerInventory(sn, nil)
			}
		}
		if rt.inv == nil {
			return nil, 409, errors.New(t.Name + " has not been read yet; refresh it first")
		}
		return rt, 0, nil
	}
	if t.Category != core.CategoryDHCP {
		return nil, 404, errors.New("no such DHCP connection")
	}
	prov, err := dhcp.Get(t.Kind)
	if err != nil {
		return nil, 500, err
	}
	res, ok := prov.(dhcp.Reserver)
	if !ok {
		return nil, 501, errors.New(t.Kind + " connections can't add reservations")
	}
	rt.srv = res
	rt.inv, err = core.DHCPFor(r.Context(), s.Store.DB, t.ID)
	if err != nil {
		return nil, 0, err
	}
	if rt.inv == nil {
		return nil, 409, errors.New(t.Name + " has not been read yet; refresh it first")
	}
	return rt, 0, nil
}

// routerInventory is a router's own DHCP as an inventory: its DHCP networks as scopes and the
// clients it reports as leases. Networks whose subnet is in covered are left out.
func routerInventory(sn inventory.Snapshot, covered map[string]bool) *dhcp.Inventory {
	inv := &dhcp.Inventory{}
	for _, n := range sn.Networks {
		if n.DNS == nil || !n.DNS.DHCP || n.Subnet == "" {
			continue
		}
		p, err := netip.ParsePrefix(n.Subnet)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		sc := dhcp.Scope{ID: n.ID, Name: n.Name, Subnet: p.Masked().String(), Gateway: n.DNS.Gateway, Active: true}
		if covered[sc.Subnet] {
			continue
		}
		if n.DNS.DHCPStart != "" && n.DNS.DHCPStop != "" {
			sc.Pools = []dhcp.Range{{Start: n.DNS.DHCPStart, End: n.DNS.DHCPStop}}
		} else if r, ok := dhcp.SubnetRange(sc.Subnet); ok {
			sc.Pools = []dhcp.Range{r}
		}
		inv.Scopes = append(inv.Scopes, sc)
		for _, c := range sn.Clients {
			if c.FixedIP != "" && dhcp.InScope(sc, c.FixedIP) {
				// the router reserves this address for the client
				inv.Leases = append(inv.Leases, dhcp.Lease{IP: c.FixedIP, MAC: dhcp.NormMAC(c.MAC), Hostname: c.Name, Scope: sc.ID, Reservation: true})
				continue
			}
			if c.IP == "" || !dhcp.InScope(sc, c.IP) {
				continue
			}
			inv.Leases = append(inv.Leases, dhcp.Lease{IP: c.IP, MAC: dhcp.NormMAC(c.MAC), Hostname: c.Name, Scope: sc.ID, State: "Online"})
		}
	}
	return inv
}
