package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dhcp"
)

// hostRow is a device as the IP scanner shows it.
type hostRow struct {
	core.Host
	Online bool `json:"online"`
	// Lease is the DHCP lease the device holds now, when a DHCP server reports one.
	Lease *hostLease `json:"lease,omitempty"`
	// Flags are the findings this device is part of (finding codes).
	Flags []string `json:"flags,omitempty"`
}

type hostLease struct {
	Server  string     `json:"server"`
	Expires *time.Time `json:"expires,omitempty"`
	Static  bool       `json:"reservation,omitempty"`
}

type hostsView struct {
	Hosts    []hostRow      `json:"hosts"`
	Findings []core.Finding `json:"findings"`
	Stats    struct {
		Total    int `json:"total"`
		Online   int `json:"online"`
		Unknown  int `json:"unknown"`  // online and not approved
		New24h   int `json:"new_24h"`  // first seen in the last 24 hours
		Approved int `json:"approved"` // approved, online or not
	} `json:"stats"`
	Sources int `json:"sources"` // router, switch and DHCP connections that feed the list
}

// listHosts returns the network's hosts view (devices, who is online, approvals and findings).
func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	view, err := s.hostsView(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, view)
}

// hostsView is the IP scanner's list: every device seen, whether it is online and approved,
// and what looks suspicious. The assistant reads it too.
func (s *Server) hostsView(ctx context.Context) (*hostsView, error) {
	hosts, err := core.Hosts(ctx, s.Store.DB)
	if err != nil {
		return nil, err
	}
	on, err := s.onlineNow(ctx)
	if err != nil {
		return nil, err
	}
	online := map[string]string{}
	for mac, c := range on.byMAC {
		online[mac] = c.IP
	}
	subnets := map[string]string{}
	for _, sn := range on.snaps {
		for _, n := range sn.Networks {
			subnets[n.Name] = n.Subnet
		}
	}
	leases := map[string]hostLease{}
	dts, _ := s.Targets.List(ctx, core.CategoryDHCP)
	names := map[int64]string{}
	for _, t := range dts {
		names[t.ID] = t.Name
	}
	entries, _ := core.LatestDHCP(ctx, s.Store.DB)
	now := time.Now()
	for _, e := range entries {
		for _, l := range e.Inventory.Leases {
			if l.MAC == "" || (l.Expires != nil && l.Expires.Before(now)) {
				continue
			}
			// a DHCP-only device (no router connection reports it) is online while its lease is active
			if _, ok := online[l.MAC]; !ok && !l.Reservation && (l.State == "" || strings.EqualFold(l.State, "Active")) {
				online[l.MAC] = l.IP
			}
			leases[l.MAC] = hostLease{Server: names[e.TargetID], Expires: l.Expires, Static: l.Reservation}
		}
	}
	var view hostsView
	view.Sources = len(on.snaps) + len(entries)
	view.Findings = core.HostFindings(hosts, online, subnets, now)
	if view.Findings == nil {
		view.Findings = []core.Finding{}
	}
	flags := map[string][]string{}
	for _, f := range view.Findings {
		for _, m := range f.MACs {
			flags[m] = append(flags[m], f.Code)
		}
	}
	view.Hosts = make([]hostRow, 0, len(hosts))
	for _, h := range hosts {
		row := hostRow{Host: h, Flags: flags[h.MAC]}
		if ip, ok := online[h.MAC]; ok {
			row.Online = true
			if ip != "" {
				row.IP = ip
			}
			view.Stats.Online++
			if !h.Approved {
				view.Stats.Unknown++
			}
		}
		if l, ok := leases[h.MAC]; ok {
			l := l
			row.Lease = &l
		}
		if h.Approved {
			view.Stats.Approved++
		}
		if now.Sub(h.FirstSeen) < 24*time.Hour {
			view.Stats.New24h++
		}
		view.Hosts = append(view.Hosts, row)
	}
	view.Stats.Total = len(hosts)
	return &view, nil
}

// approveHosts marks devices as known (approved: true) or unknown again.
func (s *Server) approveHosts(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MACs     []string `json:"macs"`
		Approved bool     `json:"approved"`
		Note     string   `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.MACs) == 0 || len(in.MACs) > 5000 {
		writeErr(w, 400, "pick between 1 and 5000 devices")
		return
	}
	if len(in.Note) > 500 {
		writeErr(w, 400, "the note is limited to 500 characters")
		return
	}
	n, err := core.ApproveHosts(r.Context(), s.Store.DB, in.MACs, in.Approved, actor(r), strings.TrimSpace(in.Note))
	if err != nil {
		s.fail(w, err)
		return
	}
	action := "hosts.approve"
	if !in.Approved {
		action = "hosts.unapprove"
	}
	target := "hosts/" + dhcp.NormMAC(in.MACs[0])
	if len(in.MACs) > 1 {
		target = "hosts/" + strconv.Itoa(len(in.MACs)) + " devices"
	}
	_ = s.Audit.Record(r.Context(), actor(r), action, target, map[string]string{"macs": strings.Join(in.MACs, ","), "note": in.Note})
	writeJSON(w, 200, map[string]int{"changed": n})
}

// forgetHost removes a device from the list; it is reported as new if it comes back.
func (s *Server) forgetHost(w http.ResponseWriter, r *http.Request) {
	mac := dhcp.NormMAC(r.PathValue("mac"))
	ok, err := core.ForgetHost(r.Context(), s.Store.DB, mac)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		writeErr(w, 404, "no such device")
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "hosts.forget", "hosts/"+mac, nil)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// scanPorts are probed on every address. A refused connection proves the address is up as
// much as an accepted one, so a sweep finds devices without needing ping (raw sockets).
var scanPorts = []int{22, 53, 80, 443, 445, 554, 3389, 8080, 8443, 62078}

// scanResult is one address that answered a sweep.
type scanResult struct {
	IP    string `json:"ip"`
	Ports []int  `json:"ports"`          // open ports
	Name  string `json:"name,omitempty"` // reverse DNS
	MAC   string `json:"mac,omitempty"`  // the device NCC knows at this address
	Known string `json:"known_as,omitempty"`
	// Unmanaged is set when no router, switch or DHCP connection reports a device here: a
	// device behind a third-party switch, or one NCC can't otherwise see.
	Unmanaged bool `json:"unmanaged"`
}

// scanDial is the connection a sweep makes; tests replace it.
var scanDial = func(ctx context.Context, addr string) error {
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

var scanLookup = func(ctx context.Context, ip string) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// scanMu lets one sweep run at a time.
var scanMu sync.Mutex

// scanSubnet sweeps a private subnet (at most a /22) from the NCC server and lists every
// address that answers, marked with the device NCC knows there.
func (s *Server) scanSubnet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Subnet string `json:"subnet"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(in.Subnet))
	if err != nil || !p.Addr().Is4() {
		writeErr(w, 400, "give an IPv4 subnet such as 192.168.1.0/24")
		return
	}
	p = p.Masked()
	if !p.Addr().IsPrivate() {
		writeErr(w, 400, "NCC only sweeps private subnets (10/8, 172.16/12, 192.168/16)")
		return
	}
	if p.Bits() < 22 {
		writeErr(w, 400, "sweep at most a /22 (1024 addresses) at a time")
		return
	}
	if !scanMu.TryLock() {
		writeErr(w, 409, "a sweep is already running; wait for it to finish")
		return
	}
	defer scanMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	results, err := sweep(ctx, p)
	if err != nil {
		writeErr(w, 504, err.Error())
		return
	}
	on, err := s.onlineNow(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	hosts, _ := core.Hosts(r.Context(), s.Store.DB)
	hostIP := map[string]core.Host{}
	for _, h := range hosts {
		if h.IP != "" {
			hostIP[h.IP] = h
		}
	}
	unmanaged := 0
	for i := range results {
		res := &results[i]
		if mac, ok := on.byIP[res.IP]; ok {
			res.MAC, res.Known = mac, on.byMAC[mac].Name
		} else if h, ok := hostIP[res.IP]; ok {
			res.MAC, res.Known = h.MAC, h.Name
		} else {
			res.Unmanaged = true
			unmanaged++
		}
	}
	_ = s.Audit.Record(r.Context(), actor(r), "hosts.scan", "subnet/"+p.String(),
		map[string]string{"answered": strconv.Itoa(len(results)), "unmanaged": strconv.Itoa(unmanaged)})
	writeJSON(w, 200, map[string]any{"subnet": p.String(), "addresses": 1 << (32 - p.Bits()), "results": results})
}

// sweep probes every usable address in the prefix (not the network or broadcast address) for a set of common open ports
// (up to 64 hosts at a time) and returns the hosts that answered and the ports that were open. It stops early if ctx is cancelled.
func sweep(ctx context.Context, p netip.Prefix) ([]scanResult, error) {
	var addrs []netip.Addr
	a := p.Addr()
	if p.Bits() < 31 {
		a = a.Next() // skip the network address
	}
	for ; p.Contains(a); a = a.Next() {
		addrs = append(addrs, a)
	}
	if p.Bits() < 31 && len(addrs) > 0 {
		addrs = addrs[:len(addrs)-1] // and the broadcast address
	}
	var mu sync.Mutex
	var out []scanResult
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for _, ip := range addrs {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			var pmu sync.Mutex
			var pwg sync.WaitGroup
			up := false
			var open []int
			for _, port := range scanPorts {
				pwg.Add(1)
				go func(port int) {
					defer pwg.Done()
					err := scanDial(ctx, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
					pmu.Lock()
					defer pmu.Unlock()
					if err == nil {
						up = true
						open = append(open, port)
					} else if isRefused(err) {
						up = true
					}
				}(port)
			}
			pwg.Wait()
			sort.Ints(open)
			if !up {
				return
			}
			res := scanResult{IP: ip.String(), Ports: open, Name: scanLookup(ctx, ip.String())}
			if res.Ports == nil {
				res.Ports = []int{}
			}
			mu.Lock()
			out = append(out, res)
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, errors.New("the sweep took too long; try a smaller subnet")
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	if out == nil {
		out = []scanResult{}
	}
	return out, nil
}

// isRefused reports whether err is a "connection refused" error, which still proves a host is there.
func isRefused(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

// hostEvents lists the latest new-device alerts.
func (s *Server) hostEvents(w http.ResponseWriter, r *http.Request) {
	evs, err := core.NewDeviceEvents(r.Context(), s.Store.DB, 50)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": evs})
}
