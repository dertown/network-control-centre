package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/dns"
	"github.com/dertown/network-control-centre/internal/dnscheck"
)

// The DNS chain check: routers hand out the internal DNS server, which forwards internet
// queries to the ISP. Each DNS poll also reads the resolver side (its addresses and its
// forwarders) into dns_resolver_status; DNSChain combines that with the routers' latest
// snapshots. The rules live in internal/dnscheck.

// ResolverStatus is what one DNS server connection last reported about its resolver.
type ResolverStatus struct {
	CheckedAt  time.Time       `json:"checked_at"`
	Addresses  []string        `json:"addresses"`
	Forwarding *dns.Forwarding `json:"forwarding,omitempty"`
	NoResolver bool            `json:"no_resolver,omitempty"`
	Error      string          `json:"error,omitempty"`
	// Live are real lookups sent to each address (an internet name and an internal zone).
	Live []dnscheck.Live `json:"live,omitempty"`
}

// ProbeDNS sends the live lookups of the DNS chain check; tests replace it.
var ProbeDNS dnscheck.Prober = dnscheck.Query

// Options on a DNS server connection used by the check.
const (
	// OptResolverIPs are the addresses clients should be handed (comma separated). Without
	// it NCC uses the address of the Recursor API URL or of the connection.
	OptResolverIPs = "resolver_ips"
	// OptISPDNS are the ISP's DNS servers (comma separated). Without it NCC uses what the
	// router learned from the provider on its WAN.
	OptISPDNS = "isp_dns"
	// OptRecursorURL is the PowerDNS Recursor API base.
	OptRecursorURL = "recursor_url"
)

// lookupHost is replaced in tests.
var lookupHost = func(h string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupHost(ctx, h)
}

// resolverAddresses is what clients should get as DNS for a DNS server connection.
func resolverAddresses(t *Target) []string {
	if v := strings.TrimSpace(t.Options[OptResolverIPs]); v != "" {
		// only the address counts: "http://192.168.1.70:8082" or "192.168.1.70:53" is 192.168.1.70
		var out []string
		for _, a := range dnscheck.SplitList(v) {
			out = append(out, dnscheck.HostAddresses(a, lookupHost)...)
		}
		return out
	}
	from := t.Options[OptRecursorURL]
	if strings.TrimSpace(from) == "" {
		from = t.Address
	}
	var out []string
	for _, a := range dnscheck.HostAddresses(from, lookupHost) {
		// NCC on the same machine reaches it on loopback, which is no use to clients
		if ip, err := netip.ParseAddr(a); err == nil && !ip.IsLoopback() {
			out = append(out, a)
		}
	}
	return out
}

// readResolver reads and stores the resolver side of one DNS server connection. Failures
// are recorded in the status, not returned: they don't make the connection itself fail.
func (p *Poller) readResolver(ctx context.Context, t *Target, prov dns.Provider, creds map[string]string) {
	st := ResolverStatus{CheckedAt: time.Now().UTC(), Addresses: resolverAddresses(t)}
	if f, ok := prov.(dns.Forwarder); ok {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		fwd, err := f.Forwarders(cctx, dns.Server{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Options: t.Options}, creds)
		cancel()
		switch {
		case errors.Is(err, dns.ErrNoResolver):
			st.NoResolver = true
		case err != nil:
			st.Error = err.Error()
		default:
			st.Forwarding = fwd
		}
	} else {
		st.NoResolver = true
	}
	// ask each address what a client would: an internet name, and a zone this server holds
	zone := ""
	zctx, zcancel := context.WithTimeout(ctx, 10*time.Second)
	if zs, err := prov.ListZones(zctx, dns.Server{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Options: t.Options}, creds); err == nil {
		zone = forwardZone(zs)
	}
	zcancel()
	for _, a := range st.Addresses {
		lctx, lcancel := context.WithTimeout(ctx, 8*time.Second)
		st.Live = append(st.Live, dnscheck.ProbeServer(lctx, ProbeDNS, a, zone))
		lcancel()
	}
	if err := SaveResolverStatus(ctx, p.DB, t.ID, st); err != nil && p.Log != nil {
		p.Log.Warn("save resolver status", "target", t.Name, "err", err)
	}
	p.readDNSNames(ctx, t, prov, creds)
}

// forwardZone picks the zone to test internal lookups with: the shortest forward zone.
func forwardZone(zs []dns.Zone) string {
	best := ""
	for _, z := range zs {
		n := strings.TrimSuffix(z.Name, ".")
		if n == "" || strings.HasSuffix(n, ".arpa") {
			continue
		}
		if best == "" || len(n) < len(best) {
			best = n
		}
	}
	return best
}

// SaveResolverStatus replaces the stored resolver status of one DNS server connection.
func SaveResolverStatus(ctx context.Context, db *sql.DB, targetID int64, st ResolverStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO dns_resolver_status (target_id, checked_at, data) VALUES (?,?,?)
		ON CONFLICT(target_id) DO UPDATE SET checked_at = excluded.checked_at, data = excluded.data`,
		targetID, st.CheckedAt.Format(time.RFC3339Nano), string(b))
	return err
}

// resolverStatuses loads the saved health of each DNS resolver, by target id.
func resolverStatuses(ctx context.Context, db *sql.DB) (map[int64]ResolverStatus, error) {
	rows, err := db.QueryContext(ctx, `SELECT target_id, data FROM dns_resolver_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]ResolverStatus{}
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var st ResolverStatus
		if json.Unmarshal([]byte(raw), &st) == nil {
			out[id] = st
		}
	}
	return out, rows.Err()
}

// DNSChain runs the DNS chain check from the routers' latest snapshots and the DNS
// servers' last resolver status.
func DNSChain(ctx context.Context, db *sql.DB, targets *Targets) (dnscheck.Report, error) {
	all, err := targets.List(ctx, "")
	if err != nil {
		return dnscheck.Report{}, err
	}
	snaps, err := LatestSnapshots(ctx, db)
	if err != nil {
		return dnscheck.Report{}, err
	}
	servers, err := dnsResolvers(ctx, db, all)
	if err != nil {
		return dnscheck.Report{}, err
	}
	byName := map[string]Target{}
	for _, t := range all {
		if t.Enabled {
			byName[t.Name] = t
		}
	}
	var routers []dnscheck.Router
	for _, s := range snaps {
		t, ok := byName[s.Target]
		if !ok || t.Category != CategoryDevice || len(s.Networks) == 0 {
			continue
		}
		routers = append(routers, dnscheck.Router{ID: t.ID, Name: s.Target, Kind: t.Kind, URL: adminURL(t.Address), Networks: s.Networks})
	}
	return dnscheck.Evaluate(routers, servers), nil
}

// DNSResolvers lists the enabled DNS server connections as the DNS check sees them.
func DNSResolvers(ctx context.Context, db *sql.DB, targets *Targets) ([]dnscheck.Resolver, error) {
	all, err := targets.List(ctx, "")
	if err != nil {
		return nil, err
	}
	return dnsResolvers(ctx, db, all)
}

// dnsResolvers lists the enabled DNS server targets as resolvers, with their saved status, for the DNS chain check.
func dnsResolvers(ctx context.Context, db *sql.DB, all []Target) ([]dnscheck.Resolver, error) {
	statuses, err := resolverStatuses(ctx, db)
	if err != nil {
		return nil, err
	}
	var servers []dnscheck.Resolver
	for _, t := range all {
		if !t.Enabled || t.Category != CategoryDNS {
			continue
		}
		r := dnscheck.Resolver{ID: t.ID, Name: t.Name, ISP: dnscheck.SplitList(t.Options[OptISPDNS])}
		if st, ok := statuses[t.ID]; ok {
			r.Addresses, r.Forwarding, r.NoResolver, r.Error, r.Live = st.Addresses, st.Forwarding, st.NoResolver, st.Error, st.Live
		} else {
			r.Addresses = resolverAddresses(&t)
		}
		servers = append(servers, r)
	}
	return servers, nil
}

// adminURL turns a connection address into a link a browser can open, or "".
func adminURL(a string) string {
	a = strings.TrimSpace(a)
	if a == "" {
		return ""
	}
	if !strings.Contains(a, "://") {
		a = "https://" + a
	}
	if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
		return a
	}
	return ""
}

// ResolverInfo is one DNS server connection's resolver, for the data-flow map: the
// addresses clients use and where it sends internet queries.
type ResolverInfo struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	// Forwarders are the upstream resolvers internet queries go to. Empty with Known set
	// means the server resolves from the root servers itself.
	Forwarders []string `json:"forwarders,omitempty"`
	Known      bool     `json:"known"`
}

// Resolvers lists the enabled DNS server connections with their last resolver status.
func Resolvers(ctx context.Context, db *sql.DB, targets *Targets) ([]ResolverInfo, error) {
	all, err := targets.List(ctx, "")
	if err != nil {
		return nil, err
	}
	statuses, err := resolverStatuses(ctx, db)
	if err != nil {
		return nil, err
	}
	var out []ResolverInfo
	for _, t := range all {
		if !t.Enabled || t.Category != CategoryDNS {
			continue
		}
		r := ResolverInfo{ID: t.ID, Name: t.Name}
		if st, ok := statuses[t.ID]; ok && len(st.Addresses) > 0 {
			r.Addresses = st.Addresses
		} else {
			r.Addresses = resolverAddresses(&t)
		}
		if st, ok := statuses[t.ID]; ok && st.Forwarding != nil {
			r.Forwarders, r.Known = st.Forwarding.Servers, true
		}
		out = append(out, r)
	}
	return out, nil
}
