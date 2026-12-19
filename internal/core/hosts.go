package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/siem"
)

// Host is one device NCC has seen on the network, by MAC, with how long it has been there.
type Host struct {
	MAC     string `json:"mac"`
	IP      string `json:"ip,omitempty"`
	Name    string `json:"name,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	Network string `json:"network,omitempty"`
	VLAN    int    `json:"vlan,omitempty"`
	Wired   bool   `json:"wired"`
	// Source is what saw it last: a router or switch connection, or a DHCP server's lease.
	Source    string    `json:"source,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// IPs are the addresses it has used, newest first (at most ten).
	IPs        []string   `json:"ips,omitempty"`
	Approved   bool       `json:"approved"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	Note       string     `json:"note,omitempty"`
}

// sighting is one device seen by one poll.
type sighting struct {
	MAC, IP, Name, Vendor, Network string
	VLAN                           int
	Wired                          bool
}

// noteHosts records the clients and devices a router or switch poll saw.
func (p *Poller) noteHosts(ctx context.Context, t *Target, snap *inventory.Snapshot) {
	var ss []sighting
	for _, c := range snap.Clients {
		ss = append(ss, sighting{MAC: c.MAC, IP: c.IP, Name: c.Name, Vendor: c.Vendor, Network: c.Network, VLAN: c.VLAN, Wired: c.Wired})
	}
	for _, d := range snap.Devices {
		if d.MAC == "" || d.Discovery == inventory.SourceInferred {
			continue
		}
		ss = append(ss, sighting{MAC: d.MAC, IP: d.IP, Name: d.Name, Vendor: d.Make, Wired: true})
	}
	p.recordHosts(ctx, t, t.Name, ss)
}

// noteDHCPHosts records the devices holding a DHCP lease: they are on the network even when
// no router connection reports them (a Windows or Kea server behind a third-party router).
func (p *Poller) noteDHCPHosts(ctx context.Context, t *Target, inv *dhcp.Inventory) {
	now := time.Now()
	var ss []sighting
	for _, l := range inv.Leases {
		if l.MAC == "" || l.Reservation && l.State == "" || l.Expires != nil && l.Expires.Before(now) {
			continue
		}
		if l.State != "" && !strings.EqualFold(l.State, "Active") {
			continue
		}
		ss = append(ss, sighting{MAC: l.MAC, IP: l.IP, Name: l.Hostname})
	}
	p.recordHosts(ctx, t, t.Name+" (DHCP)", ss)
}

// recordHosts upserts sightings into network_hosts and journals network.new_device for a MAC
// never seen before. The very first poll that fills an empty table is the baseline: those
// devices are recorded without an event each (the IP scanner lists them as not yet approved).
func (p *Poller) recordHosts(ctx context.Context, t *Target, source string, ss []sighting) {
	if p.DB == nil || len(ss) == 0 {
		return
	}
	var count int
	if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM network_hosts`).Scan(&count); err != nil {
		return
	}
	baseline := count == 0
	now := time.Now().UTC()
	for _, s := range ss {
		mac := dhcp.NormMAC(s.MAC)
		if len(mac) != 17 {
			continue
		}
		h, err := HostByMAC(ctx, p.DB, mac)
		if err != nil {
			continue
		}
		if h == nil {
			ips := []string{}
			if s.IP != "" {
				ips = append(ips, s.IP)
			}
			b, _ := json.Marshal(ips)
			_, err := p.DB.ExecContext(ctx, `INSERT INTO network_hosts (mac, ip, name, vendor, network, vlan, wired, source, first_seen, last_seen, ips)
				VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(mac) DO NOTHING`,
				mac, s.IP, s.Name, s.Vendor, s.Network, s.VLAN, s.Wired, source, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), string(b))
			if err != nil || baseline {
				continue
			}
			p.newDeviceEvent(ctx, t, mac, s)
			continue
		}
		// keep what the router knows over what a lease says (a DHCP hostname is often blank)
		pick := func(newV, old string) string {
			if strings.TrimSpace(newV) == "" || newV == mac {
				return old
			}
			return newV
		}
		ips := h.IPs
		if s.IP != "" && (len(ips) == 0 || ips[0] != s.IP) {
			out := []string{s.IP}
			for _, ip := range ips {
				if ip != s.IP && len(out) < 10 {
					out = append(out, ip)
				}
			}
			ips = out
		}
		b, _ := json.Marshal(ips)
		ip := h.IP
		if s.IP != "" {
			ip = s.IP
		}
		vlan, network, wired := h.VLAN, h.Network, h.Wired
		if s.Network != "" {
			vlan, network, wired = s.VLAN, s.Network, s.Wired
		}
		_, _ = p.DB.ExecContext(ctx, `UPDATE network_hosts SET ip = ?, name = ?, vendor = ?, network = ?, vlan = ?, wired = ?, source = ?, last_seen = ?, ips = ? WHERE mac = ?`,
			ip, pick(s.Name, h.Name), pick(s.Vendor, h.Vendor), network, vlan, wired, source, now.Format(time.RFC3339Nano), string(b), mac)
	}
}

// newDeviceEvent journals network.new_device for a MAC seen for the first time (so it reaches
// the SIEM) and tells the web app through the hub.
func (p *Poller) newDeviceEvent(ctx context.Context, t *Target, mac string, s sighting) {
	name := s.Name
	if name == "" {
		name = "an unnamed device"
	}
	where := ""
	if s.IP != "" {
		where += " at " + s.IP
	}
	if s.Network != "" {
		where += " on " + s.Network
	}
	sev := siem.SevMedium
	fields := map[string]string{"mac": mac, "ip": s.IP, "name": s.Name, "vendor": s.Vendor, "network": s.Network,
		"ncc_connection": t.Name, "ncc_category": t.Category, "ncc_kind": t.Kind}
	vendor := ""
	if s.Vendor != "" {
		vendor = ", " + s.Vendor
	}
	msg := fmt.Sprintf("New device on the network: %s (%s%s)%s.", name, mac, vendor, where)
	if RandomMAC(mac) {
		msg += " It uses a private (randomised) MAC address."
	}
	e := siem.Event{Type: "network.new_device", Severity: sev, Target: "host/" + mac, Message: msg, Fields: fields}
	if _, err := RecordNetworkEvent(ctx, p.DB, e); err != nil && p.Log != nil {
		p.Log.Warn("record network event", "target", t.Name, "err", err)
	}
	if p.Hub != nil {
		p.Hub.Publish("new_device", map[string]any{"mac": mac, "name": s.Name, "ip": s.IP})
	}
}

// RandomMAC reports whether a MAC is locally administered (the second-lowest bit of the first
// byte), as phones and laptops use for private Wi-Fi addresses, and some spoofing tools too.
func RandomMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	var b byte
	if _, err := fmt.Sscanf(mac[:2], "%02x", &b); err != nil {
		return false
	}
	return b&0x02 != 0 && b&0x01 == 0
}

// hostCols is the column list scanHost reads, in order.
const hostCols = `mac, ip, name, vendor, network, vlan, wired, source, first_seen, last_seen, ips, approved, approved_by, approved_at, note`

// scanHost reads one network_hosts row into a Host.
func scanHost(sc interface{ Scan(...any) error }) (*Host, error) {
	var h Host
	var first, last, ips string
	var at sql.NullString
	if err := sc.Scan(&h.MAC, &h.IP, &h.Name, &h.Vendor, &h.Network, &h.VLAN, &h.Wired, &h.Source, &first, &last, &ips,
		&h.Approved, &h.ApprovedBy, &at, &h.Note); err != nil {
		return nil, err
	}
	h.FirstSeen = parseTS(first)
	h.LastSeen = parseTS(last)
	if at.Valid && at.String != "" {
		t := parseTS(at.String)
		h.ApprovedAt = &t
	}
	_ = json.Unmarshal([]byte(ips), &h.IPs)
	return &h, nil
}

// parseTS reads a stored timestamp in any of the layouts SQLite and NCC wrote, as UTC; the
// zero time when it matches none.
func parseTS(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// HostByMAC returns one host, or nil.
func HostByMAC(ctx context.Context, db *sql.DB, mac string) (*Host, error) {
	h, err := scanHost(db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM network_hosts WHERE mac = ?`, mac))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return h, err
}

// Hosts returns every host NCC has seen, most recently seen first.
func Hosts(ctx context.Context, db *sql.DB) ([]Host, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+hostCols+` FROM network_hosts ORDER BY last_seen DESC, mac`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

// ApproveHosts marks hosts as known (or unknown again with approved false), with a note.
func ApproveHosts(ctx context.Context, db *sql.DB, macs []string, approved bool, by, note string) (int, error) {
	n := 0
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, m := range macs {
		m = dhcp.NormMAC(m)
		var res sql.Result
		var err error
		if approved {
			res, err = db.ExecContext(ctx, `UPDATE network_hosts SET approved = 1, approved_by = ?, approved_at = ?, note = CASE WHEN ? = '' THEN note ELSE ? END WHERE mac = ?`,
				by, now, note, note, m)
		} else {
			res, err = db.ExecContext(ctx, `UPDATE network_hosts SET approved = 0, approved_by = '', approved_at = NULL WHERE mac = ?`, m)
		}
		if err != nil {
			return n, err
		}
		k, _ := res.RowsAffected()
		n += int(k)
	}
	return n, nil
}

// ForgetHost removes a host, so it is reported as new if it comes back.
func ForgetHost(ctx context.Context, db *sql.DB, mac string) (bool, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM network_hosts WHERE mac = ?`, dhcp.NormMAC(mac))
	if err != nil {
		return false, err
	}
	k, _ := res.RowsAffected()
	return k > 0, nil
}

// Finding severities, worst first.
const (
	FindHigh   = "high"
	FindMedium = "medium"
	FindLow    = "low"
)

// Finding is something about a host worth a look when hunting rogue devices.
type Finding struct {
	Code     string   `json:"code"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	MACs     []string `json:"macs"`
}

// HostFindings looks for rogue or suspicious devices among hosts. online is the set of MACs
// the latest polls saw (with their address), subnets the router networks by name.
func HostFindings(hosts []Host, online map[string]string, subnets map[string]string, now time.Time) []Finding {
	var out []Finding
	add := func(f Finding) {
		if len(f.MACs) > 0 {
			sort.Strings(f.MACs)
			out = append(out, f)
		}
	}
	var unknownOnline, fresh, random, wrongNet []string
	byIP := map[string][]string{}
	for _, h := range hosts {
		ip, on := online[h.MAC]
		if on && !h.Approved {
			unknownOnline = append(unknownOnline, h.MAC)
		}
		if now.Sub(h.FirstSeen) < 24*time.Hour && !h.Approved {
			fresh = append(fresh, h.MAC)
		}
		if on && RandomMAC(h.MAC) && !h.Approved {
			random = append(random, h.MAC)
		}
		if on && ip != "" {
			byIP[ip] = append(byIP[ip], h.MAC)
			if sn, ok := subnets[h.Network]; ok && sn != "" {
				p, err1 := netip.ParsePrefix(sn)
				a, err2 := netip.ParseAddr(ip)
				if err1 == nil && err2 == nil && a.Is4() == p.Addr().Is4() && !p.Contains(a) {
					wrongNet = append(wrongNet, h.MAC)
				}
			}
		}
	}
	var dup []string
	var dupIPs []string
	for ip, macs := range byIP {
		if len(macs) > 1 {
			dup = append(dup, macs...)
			dupIPs = append(dupIPs, ip)
		}
	}
	sort.Strings(dupIPs)
	add(Finding{Code: "duplicate_ip", Severity: FindHigh, Title: "Several devices claim the same address",
		Detail: "Two or more MACs are using " + strings.Join(dupIPs, ", ") + " right now. That is an address conflict, or a device " +
			"impersonating another (ARP spoofing).", MACs: dup})
	add(Finding{Code: "wrong_subnet", Severity: FindHigh, Title: "Address outside its network",
		Detail: "These devices use an address that doesn't belong to the network they are on: a static address set by hand, or a " +
			"rogue DHCP server handing out its own addresses.", MACs: wrongNet})
	add(Finding{Code: "new", Severity: FindMedium, Title: "New in the last 24 hours",
		Detail: "First seen today and not approved yet. Check you know each one, then approve it.", MACs: fresh})
	add(Finding{Code: "unknown", Severity: FindMedium, Title: "Online and not approved",
		Detail: "On the network now but nobody has marked them as known. Approve the ones you recognise; track down the rest.", MACs: unknownOnline})
	add(Finding{Code: "random_mac", Severity: FindLow, Title: "Private (randomised) MAC addresses",
		Detail: "Phones and laptops use a private Wi-Fi address per network, so they show as a new device. Spoofing tools use made-up " +
			"MACs too: make sure each belongs to someone.", MACs: random})
	return out
}

// NewDeviceEvents returns the newest network.new_device events, newest first.
func NewDeviceEvents(ctx context.Context, db *sql.DB, limit int) ([]siem.Event, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, ts, type, severity, target, message, fields FROM siem_events
		WHERE type = 'network.new_device' ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []siem.Event{}
	for rows.Next() {
		var e siem.Event
		var ts, fields string
		if err := rows.Scan(&e.ID, &ts, &e.Type, &e.Severity, &e.Target, &e.Message, &fields); err != nil {
			return nil, err
		}
		e.Source = siem.SourceNetwork
		e.Time, _ = time.Parse(time.RFC3339Nano, ts)
		_ = json.Unmarshal([]byte(fields), &e.Fields)
		out = append(out, e)
	}
	return out, rows.Err()
}
