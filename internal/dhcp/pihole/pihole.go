// Package pihole implements the NCC DHCP provider for Pi-hole v6's built-in DHCP server, over
// the Pi-hole REST API (/api/dhcp/leases and /api/config/dhcp).
package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/netutil"
)

// init registers the Pi-hole provider and its setup form.
func init() {
	dhcp.Register(Provider{}, catalog.Vendor{
		Label: "Pi-hole", Groups: []string{catalog.GroupDHCP}, Order: 20,
		Summary: "Pi-hole v6's DHCP server: leases, free addresses, release a lease.",
		Help: "Use the Pi-hole web address and its web interface password, or an app password (Settings → Web interface / API → " +
			"Configure app password). DHCP must be switched on in Pi-hole (Settings → DHCP).",
		NameDefault: "pihole", AddressDefault: "http://192.168.1.10",
		Fields: []catalog.Field{
			{Key: "password", Label: "Password or app password", Type: catalog.Password, Store: catalog.StoreSecret, Required: true},
			catalog.TLSField("verify"),
		},
	})
}

// Provider implements dhcp.Provider for Pi-hole v6.
type Provider struct{}

// Kind implements dhcp.Provider.
func (Provider) Kind() string { return "pihole" }

// client is a signed-in session with Pi-hole's v6 API.
type client struct {
	base, sid string
	http      *http.Client
}

// login checks the address, signs in with the password and returns a client holding the session
// id (empty when Pi-hole has no password set).
func login(ctx context.Context, s dhcp.Server, creds map[string]string) (*client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(s.Address), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("pihole: the address must be a URL, e.g. http://192.168.1.10")
	}
	u.Path = strings.TrimSuffix(strings.TrimSuffix(u.Path, "/admin"), "/api")
	hc, _ := netutil.NewClient(s.Options["tls"], s.Options["tls_fingerprint"], 20*time.Second)
	c := &client{base: u.String() + "/api", http: hc}
	var out struct {
		Session struct {
			Valid   bool   `json:"valid"`
			SID     string `json:"sid"`
			Message string `json:"message"`
		} `json:"session"`
	}
	if err := c.do(ctx, http.MethodPost, "/auth", map[string]string{"password": creds["password"]}, &out); err != nil {
		return nil, err
	}
	if !out.Session.Valid {
		msg := out.Session.Message
		if msg == "" {
			msg = "wrong password"
		}
		return nil, fmt.Errorf("pihole: sign-in refused: %s", msg)
	}
	c.sid = out.Session.SID // empty when Pi-hole has no password set
	return c, nil
}

// logout ends the session: Pi-hole only allows a handful of sessions at once.
func (c *client) logout(ctx context.Context) {
	if c.sid != "" {
		_ = c.do(ctx, http.MethodDelete, "/auth", nil, nil)
	}
}

// do sends one JSON request to the API and decodes the answer into out. Pi-hole's error
// messages (and hints) are turned into errors; a 404 on /auth means a pre-v6 Pi-hole.
func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sid != "" {
		req.Header.Set("X-FTL-SID", c.sid)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("pihole: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode == http.StatusNotFound && strings.HasPrefix(path, "/auth") {
		return errors.New("pihole: no v6 API at this address (Pi-hole v5 and older have no DHCP API)")
	}
	if resp.StatusCode >= 300 && !(path == "/auth" && resp.StatusCode == http.StatusUnauthorized) {
		var e struct {
			Error struct {
				Message string `json:"message"`
				Hint    string `json:"hint"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
			msg := e.Error.Message
			if e.Error.Hint != "" {
				msg += " (" + e.Error.Hint + ")"
			}
			return fmt.Errorf("pihole: %s", msg)
		}
		return fmt.Errorf("pihole: %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("pihole: unexpected answer to %s: %w", path, err)
		}
	}
	return nil
}

// dhcpConfig is the DHCP part of Pi-hole's configuration.
type dhcpConfig struct {
	Config struct {
		DHCP struct {
			Active    bool     `json:"active"`
			Start     string   `json:"start"`
			End       string   `json:"end"`
			Router    string   `json:"router"`
			Netmask   string   `json:"netmask"`
			LeaseTime string   `json:"leaseTime"`
			Hosts     []string `json:"hosts"` // static leases: "aa:bb:cc:dd:ee:ff,192.168.1.20,name"
		} `json:"dhcp"`
	} `json:"config"`
}

// leaseList is the answer of the DHCP leases endpoint.
type leaseList struct {
	Leases []struct {
		Expires  int64  `json:"expires"` // unix seconds; 0 = infinite
		Name     string `json:"name"`
		HWAddr   string `json:"hwaddr"`
		IP       string `json:"ip"`
		ClientID string `json:"clientid"`
	} `json:"leases"`
}

// scopeID is the one scope a Pi-hole has.
const scopeID = "dhcp"

// Read implements dhcp.Provider.
func (Provider) Read(ctx context.Context, s dhcp.Server, creds map[string]string) (*dhcp.Inventory, error) {
	c, err := login(ctx, s, creds)
	if err != nil {
		return nil, err
	}
	defer c.logout(context.WithoutCancel(ctx))
	var cfg dhcpConfig
	if err := c.do(ctx, http.MethodGet, "/config/dhcp", nil, &cfg); err != nil {
		return nil, err
	}
	var ll leaseList
	if err := c.do(ctx, http.MethodGet, "/dhcp/leases", nil, &ll); err != nil {
		return nil, err
	}
	d := cfg.Config.DHCP
	inv := &dhcp.Inventory{CanRelease: true, CanReserve: true, Scopes: []dhcp.Scope{}, Leases: []dhcp.Lease{}}
	if !d.Active {
		inv.Warnings = append(inv.Warnings, "Pi-hole's DHCP server is switched off (Settings → DHCP), so it hands out no addresses.")
	}
	sc := dhcp.Scope{ID: scopeID, Name: "Pi-hole DHCP", Pools: []dhcp.Range{{Start: d.Start, End: d.End}}, Gateway: d.Router, Active: d.Active}
	sc.Subnet = subnetOf(d.Start, d.Netmask)
	if secs, err := time.ParseDuration(leaseDuration(d.LeaseTime)); err == nil {
		sc.LeaseSecs = int(secs.Seconds())
	}
	inv.Scopes = append(inv.Scopes, sc)
	reserved := map[string]bool{}
	for _, h := range d.Hosts {
		mac, ip, name := parseHost(h)
		if ip == "" {
			continue
		}
		reserved[ip] = true
		inv.Leases = append(inv.Leases, dhcp.Lease{IP: ip, MAC: mac, Hostname: name, Scope: scopeID, Reservation: true})
	}
	for _, l := range ll.Leases {
		if a, err := netip.ParseAddr(l.IP); err != nil || !a.Is4() || reserved[l.IP] {
			continue // DHCPv6 leases, and static leases already listed as reservations
		}
		le := dhcp.Lease{IP: l.IP, MAC: dhcp.NormMAC(l.HWAddr), Hostname: strings.TrimSpace(strings.TrimPrefix(l.Name, "*")), Scope: scopeID, State: "Active"}
		if l.Expires > 0 {
			t := time.Unix(l.Expires, 0).UTC()
			le.Expires = &t
		}
		inv.Leases = append(inv.Leases, le)
	}
	return inv, nil
}

// Release implements dhcp.Releaser: DELETE /api/dhcp/leases/{ip}.
func (Provider) Release(ctx context.Context, s dhcp.Server, creds map[string]string, leases []dhcp.Lease) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(leases))
	c, err := login(ctx, s, creds)
	if err != nil {
		for _, l := range leases {
			out = append(out, dhcp.Result{IP: l.IP, Error: err.Error()})
		}
		return out
	}
	defer c.logout(context.WithoutCancel(ctx))
	for _, l := range leases {
		err := c.do(ctx, http.MethodDelete, "/dhcp/leases/"+url.PathEscape(l.IP), nil, nil)
		r := dhcp.Result{IP: l.IP, OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

// Reserve implements dhcp.Reserver: PUT /api/config/dhcp/hosts/{mac,ip,name} adds a static
// lease to Pi-hole's list.
func (Provider) Reserve(ctx context.Context, s dhcp.Server, creds map[string]string, rs []dhcp.Reservation) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(rs))
	c, err := login(ctx, s, creds)
	if err != nil {
		for _, r := range rs {
			out = append(out, dhcp.Result{IP: r.IP, Error: err.Error()})
		}
		return out
	}
	defer c.logout(context.WithoutCancel(ctx))
	for _, r := range rs {
		host := r.MAC + "," + r.IP
		if r.Hostname != "" {
			host += "," + r.Hostname
		}
		err := c.do(ctx, http.MethodPut, "/config/dhcp/hosts/"+url.PathEscape(host), nil, nil)
		res := dhcp.Result{IP: r.IP, OK: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		out = append(out, res)
	}
	return out
}

// parseHost reads a dnsmasq dhcp-host line: MAC, IP and name in any order, comma separated.
func parseHost(h string) (mac, ip, name string) {
	for _, f := range strings.Split(h, ",") {
		f = strings.TrimSpace(f)
		if a, err := netip.ParseAddr(f); err == nil && a.Is4() {
			ip = f
		} else if len(dhcp.NormMAC(f)) == 17 && strings.Count(dhcp.NormMAC(f), ":") == 5 {
			mac = dhcp.NormMAC(f)
		} else if f != "" && !strings.HasPrefix(f, "set:") && !strings.HasPrefix(f, "id:") && name == "" && !strings.ContainsAny(f, "[]") {
			name = f
		}
	}
	return
}

// subnetOf is the subnet of start under netmask (Pi-hole's default is the interface's).
func subnetOf(start, mask string) string {
	a, err := netip.ParseAddr(start)
	if err != nil || !a.Is4() {
		return ""
	}
	bits := 24
	if m, err := netip.ParseAddr(mask); err == nil && m.Is4() && mask != "0.0.0.0" {
		b := m.As4()
		bits = 0
		for _, x := range b {
			for i := 7; i >= 0; i-- {
				if x&(1<<i) != 0 {
					bits++
				}
			}
		}
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// leaseDuration turns Pi-hole's lease time ("24h", "1d", "45m", "" = 1h) into a Go duration.
func leaseDuration(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "1h"
	case strings.HasSuffix(s, "d"):
		var n int
		if _, err := fmt.Sscanf(s, "%dd", &n); err == nil {
			return fmt.Sprintf("%dh", n*24)
		}
	case strings.HasSuffix(s, "w"):
		var n int
		if _, err := fmt.Sscanf(s, "%dw", &n); err == nil {
			return fmt.Sprintf("%dh", n*24*7)
		}
	case strings.Trim(s, "0123456789") == "":
		return s + "s"
	}
	return s
}
