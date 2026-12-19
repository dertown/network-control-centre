package dnslog

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Collector listens for protobuf query logs and keeps hourly per-client site counts.
type Collector struct {
	DB *sql.DB
	// Allow lists the resolver addresses that may send logs. Empty allows any sender,
	// which is only sensible on a trusted network.
	Allow []netip.Prefix
	// Retain is how long counts are kept (default 7 days).
	Retain time.Duration
	Log    *slog.Logger

	mu       sync.Mutex
	pending  map[key]int64
	local    map[key]int64 // lookups of names inside the home network, by full name
	lastMsg  time.Time
	received int64
	senders  map[string]time.Time
	bySender map[string]int64
	listen   string
}

type key struct {
	ip, site string
	hour     int64
}

// Status describes the collector for the UI.
type Status struct {
	Enabled  bool      `json:"enabled"`
	Listen   string    `json:"listen,omitempty"`
	Received int64     `json:"received"`
	LastMsg  time.Time `json:"last_message,omitempty"`
	Senders  []string  `json:"senders,omitempty"`
	// SenderQueries counts the queries each resolver sent since NCC started.
	SenderQueries map[string]int64 `json:"sender_queries,omitempty"`
}

// Status reports what the collector has seen since NCC started.
func (c *Collector) Status() Status {
	if c == nil {
		return Status{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := Status{Enabled: true, Listen: c.listen, Received: c.received, LastMsg: c.lastMsg}
	for s := range c.senders {
		st.Senders = append(st.Senders, s)
	}
	if len(c.bySender) > 0 {
		st.SenderQueries = make(map[string]int64, len(c.bySender))
		for s, n := range c.bySender {
			st.SenderQueries[s] = n
		}
	}
	sort.Strings(st.Senders)
	return st
}

// Add counts one query: internet names by site, names inside the home network (nas.home.lan)
// by full name, so the map can show which device looks up which server. Reverse lookups and
// addresses are ignored.
func (c *Collector) Add(q Query) {
	site := Site(q.Name)
	local := ""
	if site == "" {
		local = LocalName(q.Name)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.received++
	c.lastMsg = time.Now().UTC()
	hour := q.Time.Truncate(time.Hour).Unix()
	switch {
	case site != "":
		if c.pending == nil {
			c.pending = map[key]int64{}
		}
		c.pending[key{q.From.String(), site, hour}]++
	case local != "":
		if c.local == nil {
			c.local = map[key]int64{}
		}
		c.local[key{q.From.String(), local, hour}]++
	}
}

// countSender adds one message from a resolver.
func (c *Collector) countSender(addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bySender == nil {
		c.bySender = map[string]int64{}
	}
	c.bySender[addr]++
}

// Flush writes pending counts to the database and drops counts older than Retain.
func (c *Collector) Flush(ctx context.Context) error {
	c.mu.Lock()
	p, lp := c.pending, c.local
	c.pending, c.local = nil, nil
	retain := c.Retain
	c.mu.Unlock()
	if retain <= 0 {
		retain = 7 * 24 * time.Hour
	}
	tx, err := c.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for k, n := range p {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_queries (client_ip, site, hour, count) VALUES (?,?,?,?)
			ON CONFLICT (client_ip, site, hour) DO UPDATE SET count = count + excluded.count`, k.ip, k.site, k.hour, n); err != nil {
			return err
		}
	}
	for k, n := range lp {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_local_queries (client_ip, name, hour, count) VALUES (?,?,?,?)
			ON CONFLICT (client_ip, name, hour) DO UPDATE SET count = count + excluded.count`, k.ip, k.site, k.hour, n); err != nil {
			return err
		}
	}
	cut := time.Now().Add(-retain).Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_queries WHERE hour < ?`, cut); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_local_queries WHERE hour < ?`, cut); err != nil {
		return err
	}
	return tx.Commit()
}

// SiteCount is how often a site was looked up.
type SiteCount struct {
	Site    string `json:"site"`
	Service string `json:"service,omitempty"`
	Count   int64  `json:"count"`
}

// TopSites returns, per client address, its most looked-up sites since a time, and the
// same for the whole network under the key "". limit caps each list.
func (c *Collector) TopSites(ctx context.Context, since time.Time, limit int) (map[string][]SiteCount, error) {
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	rows, err := c.DB.QueryContext(ctx, `SELECT client_ip, site, SUM(count) FROM dns_queries
		WHERE hour >= ? GROUP BY client_ip, site`, since.Truncate(time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]SiteCount{}
	all := map[string]int64{}
	for rows.Next() {
		var ip, site string
		var n int64
		if err := rows.Scan(&ip, &site, &n); err != nil {
			return nil, err
		}
		out[ip] = append(out[ip], SiteCount{Site: site, Service: Service(site), Count: n})
		all[site] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for site, n := range all {
		out[""] = append(out[""], SiteCount{Site: site, Service: Service(site), Count: n})
	}
	for ip, l := range out {
		sort.Slice(l, func(i, j int) bool {
			if l[i].Count != l[j].Count {
				return l[i].Count > l[j].Count
			}
			return l[i].Site < l[j].Site
		})
		if limit > 0 && len(l) > limit {
			l = l[:limit]
		}
		out[ip] = l
	}
	return out, nil
}

// LocalLookup is how often one client looked up one name inside the home network.
type LocalLookup struct {
	ClientIP string `json:"client_ip"`
	Name     string `json:"name"`
	Count    int64  `json:"count"`
}

// LocalLookups returns every client's lookups of home-network names since a time, most
// looked up first.
func (c *Collector) LocalLookups(ctx context.Context, since time.Time) ([]LocalLookup, error) {
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	rows, err := c.DB.QueryContext(ctx, `SELECT client_ip, name, SUM(count) FROM dns_local_queries
		WHERE hour >= ? GROUP BY client_ip, name`, since.Truncate(time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LocalLookup
	for rows.Next() {
		var l LocalLookup
		if err := rows.Scan(&l.ClientIP, &l.Name, &l.Count); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ClientIP+out[i].Name < out[j].ClientIP+out[j].Name
	})
	return out, nil
}

// Allows reports whether a resolver at ip may send query logs (dns_log.allow).
func (c *Collector) Allows(ip string) bool {
	if c == nil {
		return false
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && c.allowed(a)
}

// allowed reports whether queries may be received from address a; with no allow list every sender is accepted.
func (c *Collector) allowed(a netip.Addr) bool {
	if len(c.Allow) == 0 {
		return true
	}
	for _, p := range c.Allow {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// Serve accepts resolver connections on addr until ctx ends, and flushes counts every
// 30 seconds.
func (c *Collector) Serve(ctx context.Context, addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.listen = l.Addr().String()
	c.mu.Unlock()
	go func() { <-ctx.Done(); _ = l.Close() }()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = c.Flush(context.Background())
				return
			case <-t.C:
				if err := c.Flush(ctx); err != nil && c.Log != nil {
					c.Log.Warn("dns log flush", "err", err)
				}
			}
		}
	}()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go c.handle(ctx, conn)
	}
}

// handle reads DNS query log messages (each prefixed by a 2-byte length) from one connection until it closes or ctx
// ends, decoding and storing them. Senders that are not in the allow list are refused.
func (c *Collector) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil || !c.allowed(ap.Addr()) {
		if c.Log != nil {
			c.Log.Warn("dns log: refused connection from a sender not in dns_log.allow", "from", conn.RemoteAddr().String())
		}
		return
	}
	c.mu.Lock()
	if c.senders == nil {
		c.senders = map[string]time.Time{}
	}
	sender := ap.Addr().Unmap().String()
	c.senders[sender] = time.Now()
	c.mu.Unlock()
	go func() { <-ctx.Done(); _ = conn.Close() }()
	r := bufio.NewReader(conn)
	buf := make([]byte, 65535)
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return
		}
		q, ok, err := Decode(buf[:n])
		if err != nil {
			if c.Log != nil {
				c.Log.Warn("dns log: bad message, closing connection", "from", ap.String(), "err", err)
			}
			return
		}
		if ok {
			c.Add(q)
			c.countSender(sender)
		} else {
			c.mu.Lock()
			c.received++
			c.lastMsg = time.Now().UTC()
			c.mu.Unlock()
		}
	}
}

// Send writes one query in the framing PowerDNS uses. Used by the demo and tests.
func Send(w io.Writer, q Query) error {
	b := Encode(q)
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}
