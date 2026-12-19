// Package dhcp defines the DHCP server interface (Windows DHCP Server, ISC Kea, Pi-hole) and
// the helpers the DHCP page shares across them: which addresses of a scope are free, and
// checks before a lease is released.
package dhcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/netutil"
)

// Server is a configured DHCP server.
type Server struct {
	ID      int64             `json:"id"`
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Address string            `json:"address"`
	Options map[string]string `json:"options"`
}

// Range is an inclusive run of IPv4 addresses.
type Range struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// Scope is one subnet a server hands out addresses in.
type Scope struct {
	// ID is the server's own name for the scope: the scope id (network address) on Windows,
	// the subnet id on Kea. Release requests name scopes by it.
	ID     string `json:"id"`
	Name   string `json:"name"`
	Subnet string `json:"subnet"` // CIDR, e.g. 192.168.30.0/24
	// Pools are the ranges handed out. Exclusions inside them are never handed out.
	Pools      []Range `json:"pools"`
	Exclusions []Range `json:"exclusions,omitempty"`
	Gateway    string  `json:"gateway,omitempty"`
	LeaseSecs  int     `json:"lease_secs,omitempty"`
	Active     bool    `json:"active"`
}

// Lease is an address the server has handed out or reserved.
type Lease struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac,omitempty"` // lower case, colon separated
	Hostname string `json:"hostname,omitempty"`
	Scope    string `json:"scope"` // Scope.ID
	// Expires is when the lease runs out; nil for reservations and infinite leases.
	Expires *time.Time `json:"expires,omitempty"`
	// Reservation is a fixed address for a MAC. Releasing never removes a reservation.
	Reservation bool `json:"reservation,omitempty"`
	// State is the server's word for the lease when it has one (Active, Declined, Expired...).
	State string `json:"state,omitempty"`
}

// Inventory is what one read of a DHCP server returns.
type Inventory struct {
	TakenAt time.Time `json:"taken_at"`
	Scopes  []Scope   `json:"scopes"`
	Leases  []Lease   `json:"leases"`
	// CanRelease is set when the server lets NCC release (delete) leases.
	CanRelease bool `json:"can_release"`
	// CanReserve is set when the server lets NCC add reservations.
	CanReserve bool `json:"can_reserve,omitempty"`
	// CanRenew is set when the server lets NCC renew leases (restart their term from now).
	CanRenew bool     `json:"can_renew,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Provider talks to one kind of DHCP server.
type Provider interface {
	Kind() string
	Read(ctx context.Context, s Server, creds map[string]string) (*Inventory, error)
}

// Releaser is implemented by providers that can release (delete) leases, so the address is
// free to hand out again. The client keeps using the address until it next renews or is
// reconnected; the server just stops holding it.
type Releaser interface {
	Release(ctx context.Context, s Server, creds map[string]string, leases []Lease) []Result
}

// Renewer is implemented by providers that can renew a lease on the server: its term starts
// again from now, so the client keeps the address. (A server can't make a client ask; the
// client's own renewal at half the term does the same thing from its side.)
type Renewer interface {
	Renew(ctx context.Context, s Server, creds map[string]string, leases []Lease) []Result
}

// Reservation is a fixed address to create for a MAC.
type Reservation struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
	Scope    string `json:"scope"` // Scope.ID
}

// Reserver is implemented by providers that can add reservations (static leases): the server
// then always hands the MAC that address.
type Reserver interface {
	Reserve(ctx context.Context, s Server, creds map[string]string, rs []Reservation) []Result
}

// Result is what happened to one lease of a release.
type Result struct {
	IP    string `json:"ip"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

var (
	mu        sync.RWMutex
	providers = map[string]Provider{}
)

// Register adds a provider and its entries for the Settings wizard (see package catalog).
func Register(p Provider, entries ...catalog.Vendor) {
	mu.Lock()
	providers[p.Kind()] = p
	mu.Unlock()
	catalog.Register(p.Kind(), "dhcp", entries...)
}

// Get returns a provider by kind.
func Get(kind string) (Provider, error) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := providers[kind]
	if !ok {
		return nil, fmt.Errorf("no DHCP provider %q", kind)
	}
	return p, nil
}

// Kinds lists registered providers.
func Kinds() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(providers))
	for k := range providers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// NormMAC lower-cases a MAC and uses colons: AA-BB-CC-DD-EE-FF -> aa:bb:cc:dd:ee:ff.
func NormMAC(m string) string { return netutil.NormMAC(m) }

// maxWalk caps how many addresses Free looks at, so a /8 scope can't stall a request.
const maxWalk = 1 << 18

// Usage is how a scope's pools are used.
type Usage struct {
	Size     int `json:"size"`     // addresses in the pools, less exclusions
	Leased   int `json:"leased"`   // dynamic leases in the pools
	Reserved int `json:"reserved"` // reservations in the pools
	// Seen are addresses with no lease that something on the network is using anyway (a
	// device with a static address inside the pool); they are not counted as free.
	Seen int `json:"seen"`
	Free int `json:"free"`
}

// Free returns the free addresses of a scope's pools, in order, up to limit (0 = all), and how
// the pools are used. An address is free when it is in a pool, not excluded, not the gateway,
// has no lease or reservation, and is not in seen (addresses devices on the network use).
func Free(sc Scope, leases []Lease, seen map[string]bool, limit int) ([]string, Usage) {
	held := map[netip.Addr]bool{}
	reserved := map[netip.Addr]bool{}
	for _, l := range leases {
		if l.Scope != sc.ID {
			continue
		}
		a, err := netip.ParseAddr(l.IP)
		if err != nil {
			continue
		}
		if l.Reservation {
			reserved[a] = true
		} else if !expired(l) {
			held[a] = true
		}
	}
	var excl []rng
	for _, r := range sc.Exclusions {
		if x, ok := parseRange(r); ok {
			excl = append(excl, x)
		}
	}
	gw, _ := netip.ParseAddr(sc.Gateway)
	var u Usage
	var out []string
	walked := 0
	done := map[netip.Addr]bool{} // pools may overlap
	for _, p := range sc.Pools {
		r, ok := parseRange(p)
		if !ok {
			continue
		}
		for a := r.start; a.Compare(r.end) <= 0 && walked < maxWalk; a = a.Next() {
			walked++
			if done[a] || inAny(a, excl) || a == gw {
				continue
			}
			done[a] = true
			u.Size++
			switch {
			case reserved[a]:
				u.Reserved++
			case held[a]:
				u.Leased++
			case seen[a.String()]:
				u.Seen++
			default:
				u.Free++
				if limit == 0 || len(out) < limit {
					out = append(out, a.String())
				}
			}
			if a == r.end {
				break
			}
		}
	}
	return out, u
}

// expired reports whether the lease has an expiry time that has passed.
func expired(l Lease) bool { return l.Expires != nil && l.Expires.Before(time.Now()) }

type rng struct{ start, end netip.Addr }

// parseRange parses an IPv4 range; it fails if either end is not IPv4 or the end is before the start.
func parseRange(r Range) (rng, bool) {
	a, err1 := netip.ParseAddr(strings.TrimSpace(r.Start))
	b, err2 := netip.ParseAddr(strings.TrimSpace(r.End))
	if err1 != nil || err2 != nil || !a.Is4() || !b.Is4() || b.Less(a) {
		return rng{}, false
	}
	return rng{a, b}, true
}

// inAny reports whether a lies in any of the ranges.
func inAny(a netip.Addr, rs []rng) bool {
	for _, r := range rs {
		if a.Compare(r.start) >= 0 && a.Compare(r.end) <= 0 {
			return true
		}
	}
	return false
}

// InScope reports whether ip is inside the scope's subnet.
func InScope(sc Scope, ip string) bool {
	p, err := netip.ParsePrefix(sc.Subnet)
	a, err2 := netip.ParseAddr(ip)
	return err == nil && err2 == nil && p.Contains(a)
}

// PoolRange parses Kea's pool syntax: "10.0.0.10 - 10.0.0.200" or a CIDR ("10.0.0.0/25").
func PoolRange(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if a, b, ok := strings.Cut(s, "-"); ok {
		r := Range{Start: strings.TrimSpace(a), End: strings.TrimSpace(b)}
		if _, ok := parseRange(r); !ok {
			return Range{}, fmt.Errorf("pool %q is not a range of IPv4 addresses", s)
		}
		return r, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return Range{}, fmt.Errorf("pool %q is not a range or an IPv4 prefix", s)
	}
	p = p.Masked()
	first := p.Addr()
	last := first
	for i := 0; i < (1<<(32-p.Bits()))-1; i++ {
		last = last.Next()
	}
	return Range{Start: first.String(), End: last.String()}, nil
}

// SubnetRange returns the usable host range of a subnet: 192.168.1.0/24 -> .1 to .254.
func SubnetRange(cidr string) (Range, bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 {
		return Range{}, false
	}
	r, err := PoolRange(p.Masked().String())
	if err != nil {
		return Range{}, false
	}
	a, _ := netip.ParseAddr(r.Start)
	b, _ := netip.ParseAddr(r.End)
	return Range{Start: a.Next().String(), End: b.Prev().String()}, true
}

// Plan checks a release before anything is sent: every address must be a dynamic lease the
// latest read of the server shows. It returns the leases in the order asked.
func Plan(inv *Inventory, ips []string) ([]Lease, error) {
	if len(ips) == 0 {
		return nil, errors.New("pick at least one lease to release")
	}
	if len(ips) > 256 {
		return nil, errors.New("release at most 256 leases at a time")
	}
	byIP := map[string]Lease{}
	for _, l := range inv.Leases {
		byIP[l.IP] = l
	}
	seen := map[string]bool{}
	var out []Lease
	for _, ip := range ips {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		l, ok := byIP[ip]
		if !ok {
			return nil, fmt.Errorf("%s has no lease on this server; refresh and try again", ip)
		}
		if l.Reservation {
			return nil, fmt.Errorf("%s is a reservation for %s; NCC releases leases, not reservations", ip, l.MAC)
		}
		out = append(out, l)
	}
	return out, nil
}

// PlanReserve checks a reservation before anything is sent, against the latest read of the
// server: the scope must exist, the address must be in its subnet and not the gateway, no
// reservation may already hold the address or the MAC in that scope, and a live lease on the
// address must belong to the same MAC (reserve what the device has now, or a free address).
// It returns the cleaned reservation, and a warning when a different address is reserved
// than the one the device holds now.
func PlanReserve(inv *Inventory, in Reservation) (Reservation, []string, error) {
	in.IP = strings.TrimSpace(in.IP)
	in.MAC = NormMAC(in.MAC)
	in.Hostname = strings.TrimSpace(in.Hostname)
	if a, err := netip.ParseAddr(in.IP); err != nil || !a.Is4() {
		return in, nil, fmt.Errorf("%q is not an IPv4 address", in.IP)
	}
	if len(in.MAC) != 17 || strings.Count(in.MAC, ":") != 5 || in.MAC == "00:00:00:00:00:00" {
		return in, nil, fmt.Errorf("%q is not a MAC address", in.MAC)
	}
	if len(in.Hostname) > 63 || strings.ContainsAny(in.Hostname, " ,\"'`$;\r\n") {
		return in, nil, errors.New("the name must be at most 63 characters, without spaces or punctuation other than - _ .")
	}
	var sc *Scope
	for i := range inv.Scopes {
		if inv.Scopes[i].ID == in.Scope {
			sc = &inv.Scopes[i]
		}
	}
	if sc == nil {
		return in, nil, fmt.Errorf("scope %q is not on this server; refresh and try again", in.Scope)
	}
	if !InScope(*sc, in.IP) {
		return in, nil, fmt.Errorf("%s is outside the scope's subnet %s", in.IP, sc.Subnet)
	}
	if in.IP == sc.Gateway {
		return in, nil, fmt.Errorf("%s is the gateway", in.IP)
	}
	var warns []string
	for _, l := range inv.Leases {
		if l.Scope != sc.ID {
			continue
		}
		if l.Reservation && l.IP == in.IP {
			return in, nil, fmt.Errorf("%s is already reserved for %s", in.IP, l.MAC)
		}
		if l.Reservation && l.MAC == in.MAC {
			return in, nil, fmt.Errorf("%s already has a reservation (%s) in this scope", in.MAC, l.IP)
		}
		if !l.Reservation && l.IP == in.IP && l.MAC != in.MAC && !expired(l) {
			return in, nil, fmt.Errorf("%s is leased to %s right now; pick a free address or release that lease first", in.IP, l.MAC)
		}
		if !l.Reservation && l.MAC == in.MAC && l.IP != in.IP && !expired(l) {
			warns = append(warns, fmt.Sprintf("%s holds %s now. It moves to %s when it next renews or reconnects, and %s goes back to the pool.", in.MAC, l.IP, in.IP, l.IP))
		}
	}
	return in, warns, nil
}
