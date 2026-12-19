package api

import (
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dnslog"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// The data-flow view of the topology map: how traffic and DNS lookups get from the clients
// through the switches, the router and the DNS servers to the internet, and which devices
// call which servers. NCC has no per-connection flow data (NetFlow, sFlow or conntrack), so
// links between servers come from what it can see: lookups of home-network names in the DNS
// query log, the VMs each hypervisor runs, and the router's port forwards.

// FlowClient is one client's traffic and lookups in the window.
type FlowClient struct {
	ID       string `json:"id"` // map node id (the MAC)
	Name     string `json:"name"`
	IP       string `json:"ip,omitempty"`
	Parent   string `json:"parent,omitempty"` // device it hangs off
	Network  string `json:"network,omitempty"`
	Online   bool   `json:"online"`
	Down     int64  `json:"down"`
	Up       int64  `json:"up"`
	DownRate int64  `json:"down_rate"`
	UpRate   int64  `json:"up_rate"`
	// Lookups is how many internet names it looked up; Sites the most looked up.
	Lookups int64              `json:"lookups"`
	Sites   []dnslog.SiteCount `json:"sites,omitempty"`
}

// FlowDNS is one DNS server clients are handed, or a resolver connection NCC reads.
type FlowDNS struct {
	IP   string `json:"ip"`
	Node string `json:"node,omitempty"` // map node, when the address is on the map
	Name string `json:"name"`
	// Role is router (the router answers itself), server (a DNS server on the network) or
	// public (an internet resolver handed out directly).
	Role string `json:"role"`
	// Networks are the networks whose DHCP hands this server out.
	Networks []string `json:"networks,omitempty"`
	// Forwarders are where it sends internet lookups; Known says NCC could read that.
	Forwarders []string `json:"forwarders,omitempty"`
	Known      bool     `json:"known"`
	// Queries is how many queries its query log sent NCC since NCC started; Logging says the
	// server sends NCC its query log at all.
	Queries int64 `json:"queries"`
	Logging bool  `json:"logging"`
}

// FlowLink is a connection between two nodes that NCC knows of.
type FlowLink struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Kind is lookup (From looked up To's name), runs-on (From is a VM on host To).
	Kind  string   `json:"kind"`
	Count int64    `json:"count,omitempty"`
	Names []string `json:"names,omitempty"`
}

// FlowUnresolved is a home-network name clients looked up that is not on the map.
type FlowUnresolved struct {
	Name  string   `json:"name"`
	Count int64    `json:"count"`
	From  []string `json:"from"`
}

// FlowInbound is a port forward: the internet reaching a device inside.
type FlowInbound struct {
	To           string `json:"to,omitempty"`
	IP           string `json:"ip"`
	Name         string `json:"name"`
	Protocol     string `json:"protocol"`
	ExternalPort string `json:"external_port"`
	ForwardPort  string `json:"forward_port"`
	Source       string `json:"source,omitempty"`
}

// FlowView is the response of GET /api/flows.
type FlowView struct {
	Window     string             `json:"window"`
	TakenAt    *time.Time         `json:"taken_at,omitempty"`
	Clients    []FlowClient       `json:"clients"`
	DNS        []FlowDNS          `json:"dns"`
	Links      []FlowLink         `json:"links"`
	Unresolved []FlowUnresolved   `json:"unresolved,omitempty"`
	Inbound    []FlowInbound      `json:"inbound"`
	Sites      []dnslog.SiteCount `json:"sites"`
	// WANUpstream are the DNS servers the router itself asks.
	WANUpstream []string      `json:"wan_upstream,omitempty"`
	DNSLog      dnslog.Status `json:"dns_log"`
	// Names are every map node's name by id, clients included, for the lists.
	Names map[string]string `json:"names"`
	// Limits say plainly what this view cannot show with the data NCC has.
	Limits []string `json:"limits"`
}

// normAddr returns the canonical form of an IP address (dropping any /prefix and IPv4-mapped form), or "" if invalid.
func normAddr(s string) string {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

// firstLabel returns the lower-case first label of a host name ("nas.lan." gives "nas").
func firstLabel(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	return s
}

// flows returns recent traffic between devices for ?window= (session, 1h, 24h or 7d; default 24h), with each
// end resolved to a device name where known.
func (s *Server) flows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	win := r.URL.Query().Get("window")
	if win == "" {
		win = "24h"
	}
	d, ok := trafficWindows[win]
	if !ok {
		writeErr(w, 400, "window must be session, 1h, 24h or 7d")
		return
	}
	snaps, err := core.LatestSnapshots(ctx, s.Store.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	g := core.BuildGraph(snaps, true)
	src, err := s.identitySources(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	core.Enrich(&g, snaps, src)
	view := buildFlows(g, snaps, src.DNS)
	view.Window = win

	// traffic per client in the window
	reports := s.freshTraffic()
	for _, rep := range reports {
		if view.TakenAt == nil || rep.TakenAt.After(*view.TakenAt) {
			t := rep.TakenAt
			view.TakenAt = &t
		}
	}
	byMAC, err := s.windowTraffic(r, reports, d)
	if err != nil {
		s.fail(w, err)
		return
	}
	nodes := map[string]core.Node{}
	view.Names = map[string]string{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
		view.Names[n.ID] = n.Label
	}
	for mac, tc := range byMAC {
		n, onMap := nodes[mac]
		fc := FlowClient{ID: mac, Name: tc.Name, IP: tc.IP, Online: tc.Online, Down: tc.WindowDown, Up: tc.WindowUp, DownRate: tc.DownRate, UpRate: tc.UpRate}
		if onMap {
			fc.Name, fc.Parent, fc.Network = n.Label, n.Parent, n.Network
			if fc.IP == "" {
				fc.IP = n.IP
			}
		}
		view.Clients = append(view.Clients, fc)
	}

	// DNS lookups: per client, network-wide, and of home-network names
	view.DNSLog = s.DNSLog.Status()
	if s.DNSLog != nil {
		since := time.Now().Add(-d)
		if d == 0 {
			since = time.Now().Add(-24 * time.Hour)
		}
		sites, err := s.DNSLog.TopSites(ctx, since, 0)
		if err != nil {
			s.fail(w, err)
			return
		}
		byIP := map[string]int{}
		for i, c := range view.Clients {
			if c.IP != "" {
				byIP[normAddr(c.IP)] = i
			}
		}
		for ip, l := range sites {
			if ip == "" {
				view.Sites = append(view.Sites, l[:min(len(l), 10)]...)
				continue
			}
			i, ok := byIP[normAddr(ip)]
			if !ok {
				continue
			}
			for _, sc := range l {
				view.Clients[i].Lookups += sc.Count
			}
			view.Clients[i].Sites = l[:min(len(l), 5)]
		}
		local, err := s.DNSLog.LocalLookups(ctx, since)
		if err != nil {
			s.fail(w, err)
			return
		}
		view.addLookups(g, src.DNS, local)
		for i := range view.DNS {
			v := &view.DNS[i]
			v.Queries = view.DNSLog.SenderQueries[v.IP]
			v.Logging = v.Queries > 0
		}
	}
	if resolvers, err := core.Resolvers(ctx, s.Store.DB, s.Targets); err == nil {
		view.addResolvers(g, resolvers)
	}
	sort.Slice(view.Clients, func(i, j int) bool {
		a, b := view.Clients[i], view.Clients[j]
		if ta, tb := a.Down+a.Up, b.Down+b.Up; ta != tb {
			return ta > tb
		}
		return a.Name < b.Name
	})

	if len(reports) == 0 {
		view.Limits = append(view.Limits, "No traffic data: link widths need a UniFi console (Settings), which reports what each client sent and received.")
	} else {
		view.Limits = append(view.Limits, "Traffic per client is everything it sent and received, local and internet together; the console does not split the two.")
	}
	if s.DNSLog == nil {
		view.Limits = append(view.Limits, "DNS query logging is off, so the map cannot show what each device looks up or which servers it calls by name. Turn on dns_log and point your PowerDNS Recursor's protobuf logging at NCC.")
	}
	view.Limits = append(view.Limits, "NCC has no per-connection flow data (NetFlow, sFlow or conntrack), so it cannot show every connection by address and port. Server links come from lookups of home-network names, the VMs each host runs and the router's port forwards.")
	writeJSON(w, 200, view)
}

// buildFlows works out the DNS servers each network uses, VM hosts and port forwards from the
// snapshots and the enriched map.
func buildFlows(g core.Graph, snaps []inventory.Snapshot, names []core.DNSName) FlowView {
	view := FlowView{Clients: []FlowClient{}, DNS: []FlowDNS{}, Links: []FlowLink{}, Inbound: []FlowInbound{}, Sites: []dnslog.SiteCount{}}
	ipNode := nodeAddrs(g)
	gateway := ""
	for _, n := range g.Nodes {
		if n.Kind == "gateway" {
			gateway = n.ID
			break
		}
	}
	byIP := map[string]int{}
	server := func(ip string) *FlowDNS {
		ip = normAddr(ip)
		if ip == "" {
			return nil
		}
		if i, ok := byIP[ip]; ok {
			return &view.DNS[i]
		}
		f := FlowDNS{IP: ip, Node: ipNode[ip], Role: "server", Name: ip}
		if a, err := netip.ParseAddr(ip); err == nil && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && f.Node == "" {
			f.Role = "public"
		}
		byIP[ip] = len(view.DNS)
		view.DNS = append(view.DNS, f)
		return &view.DNS[len(view.DNS)-1]
	}
	label := map[string]string{}
	kind := map[string]string{}
	for _, n := range g.Nodes {
		label[n.ID], kind[n.ID] = n.Label, n.Kind
	}
	for _, snap := range snaps {
		for _, n := range snap.Networks {
			if n.DNS == nil {
				continue
			}
			if n.Purpose == "wan" {
				for _, u := range n.DNS.Upstream {
					if a := normAddr(u); a != "" && !contains(view.WANUpstream, a) {
						view.WANUpstream = append(view.WANUpstream, a)
					}
				}
				continue
			}
			addrs := n.DNS.Servers
			if len(addrs) == 0 && n.DNS.Gateway != "" {
				addrs = []string{n.DNS.Gateway}
			}
			for _, a := range addrs {
				f := server(a)
				if f == nil {
					continue
				}
				if a == n.DNS.Gateway && len(n.DNS.Servers) == 0 {
					f.Role = "router"
					if f.Node == "" {
						f.Node = gateway
					}
				}
				if !contains(f.Networks, n.ID) {
					f.Networks = append(f.Networks, n.ID)
				}
			}
		}
		if snap.Firewall != nil {
			for _, pf := range snap.Firewall.Forwards {
				if !pf.Enabled {
					continue
				}
				ip := normAddr(pf.ForwardIP)
				view.Inbound = append(view.Inbound, FlowInbound{To: ipNode[ip], IP: pf.ForwardIP, Name: pf.Name, Protocol: pf.Protocol,
					ExternalPort: pf.ExternalPort, ForwardPort: pf.ForwardPort, Source: pf.Source})
			}
		}
	}
	aName := map[string]string{}
	for _, d := range names {
		if d.Type != "PTR" {
			if a := normAddr(d.IP); a != "" && aName[a] == "" {
				aName[a] = d.Name
			}
		}
	}
	for i := range view.DNS {
		f := &view.DNS[i]
		if f.Node == "" && aName[f.IP] != "" {
			f.Name = aName[f.IP]
		}
		if f.Node != "" && kind[f.Node] == "gateway" {
			f.Role = "router"
			f.Forwarders, f.Known = view.WANUpstream, len(view.WANUpstream) > 0
		}
		if f.Node != "" && label[f.Node] != "" {
			f.Name = label[f.Node]
		}
	}
	// VMs and the hosts they run on
	hosts := map[string]string{}
	for _, n := range g.Nodes {
		if n.Related != nil && n.Related.Host != nil {
			// the host's own NIC can show up as a client too: the device tile wins
			k := strings.ToLower(n.Related.Host.Name)
			if _, dup := hosts[k]; !dup || n.Kind != "client" {
				hosts[k] = n.ID
			}
		}
	}
	for _, n := range g.Nodes {
		if n.Related == nil || n.Related.VM == nil {
			continue
		}
		if h := hosts[strings.ToLower(n.Related.VM.Host)]; h != "" && h != n.ID {
			view.Links = append(view.Links, FlowLink{From: n.ID, To: h, Kind: "runs-on", Names: []string{n.Related.VM.Name}})
		}
	}
	return view
}

// nodeAddrs maps every address on the map (a node's own, and its VM's) to the node.
func nodeAddrs(g core.Graph) map[string]string {
	out := map[string]string{}
	for _, n := range g.Nodes {
		if a := normAddr(n.IP); a != "" {
			if _, dup := out[a]; !dup || n.Kind != "client" {
				out[a] = n.ID
			}
		}
		if n.Related != nil && n.Related.VM != nil {
			for _, ip := range n.Related.VM.IPs {
				if a := normAddr(ip); a != "" {
					if _, dup := out[a]; !dup {
						out[a] = n.ID
					}
				}
			}
		}
	}
	return out
}

// addLookups turns lookups of home-network names into links from the asking device to the
// device the name belongs to.
func (view *FlowView) addLookups(g core.Graph, names []core.DNSName, local []dnslog.LocalLookup) {
	ipNode := nodeAddrs(g)
	byName := map[string]string{} // full name -> node
	byShort := map[string]string{}
	for _, d := range names {
		if d.Type == "PTR" {
			continue
		}
		if id := ipNode[normAddr(d.IP)]; id != "" {
			byName[strings.ToLower(d.Name)] = id
			if _, dup := byShort[firstLabel(d.Name)]; !dup {
				byShort[firstLabel(d.Name)] = id
			}
		}
	}
	for _, n := range g.Nodes {
		for _, s := range []string{n.Label, identityName(n)} {
			if k := firstLabel(s); k != "" {
				if _, dup := byShort[k]; !dup {
					byShort[k] = n.ID
				}
			}
		}
	}
	type pair struct{ from, to string }
	links := map[pair]*FlowLink{}
	unresolved := map[string]*FlowUnresolved{}
	for _, l := range local {
		from := ipNode[normAddr(l.ClientIP)]
		to := byName[l.Name]
		if to == "" {
			to = byShort[firstLabel(l.Name)]
		}
		if from == "" || to == "" || from == to {
			if to == "" {
				u := unresolved[l.Name]
				if u == nil {
					u = &FlowUnresolved{Name: l.Name}
					unresolved[l.Name] = u
				}
				u.Count += l.Count
				who := from
				if who == "" {
					who = l.ClientIP
				}
				if !contains(u.From, who) {
					u.From = append(u.From, who)
				}
			}
			continue
		}
		k := pair{from, to}
		fl := links[k]
		if fl == nil {
			fl = &FlowLink{From: from, To: to, Kind: "lookup"}
			links[k] = fl
		}
		fl.Count += l.Count
		if !contains(fl.Names, l.Name) {
			fl.Names = append(fl.Names, l.Name)
		}
	}
	var out []FlowLink
	for _, fl := range links {
		out = append(out, *fl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].From+out[i].To < out[j].From+out[j].To
	})
	view.Links = append(out, view.Links...)
	for _, u := range unresolved {
		view.Unresolved = append(view.Unresolved, *u)
	}
	sort.Slice(view.Unresolved, func(i, j int) bool { return view.Unresolved[i].Count > view.Unresolved[j].Count })
}

// identityName returns the node's identified name, or "".
func identityName(n core.Node) string {
	if n.Identity != nil {
		return n.Identity.Name
	}
	return ""
}

// addResolvers adds the DNS server connections in Settings: their name and forwarders.
func (view *FlowView) addResolvers(g core.Graph, rs []core.ResolverInfo) {
	ipNode := nodeAddrs(g)
	for _, r := range rs {
		for _, a := range r.Addresses {
			ip := normAddr(a)
			if ip == "" {
				continue
			}
			i := -1
			for j := range view.DNS {
				if view.DNS[j].IP == ip {
					i = j
					break
				}
			}
			if i < 0 {
				view.DNS = append(view.DNS, FlowDNS{IP: ip, Node: ipNode[ip], Role: "server"})
				i = len(view.DNS) - 1
			}
			f := &view.DNS[i]
			f.Name = r.Name
			if f.Role == "public" {
				f.Role = "server"
			}
			if r.Known {
				f.Forwarders, f.Known = r.Forwarders, true
			}
			if q := view.DNSLog.SenderQueries[ip]; q > 0 {
				f.Queries, f.Logging = q, true
			}
		}
	}
}

// contains reports whether l holds s.
func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
