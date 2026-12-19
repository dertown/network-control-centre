// Package kea implements the NCC DHCP provider for ISC Kea DHCPv4, over its JSON control API:
// the Control Agent (Kea 2.x) or the DHCPv4 server's own HTTP control socket (Kea 3.x). Leases
// need the lease_cmds hook library, which every packaged Kea ships.
package kea

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/netutil"
)

// init registers the Kea provider and its setup form.
func init() {
	dhcp.Register(Provider{}, catalog.Vendor{
		Label: "ISC Kea", Groups: []string{catalog.GroupDHCP}, Order: 30,
		Summary: "Kea DHCPv4 over its control API: subnets, pools, leases, release a lease.",
		Help: "Use the Kea Control Agent's address (http-host/http-port in kea-ctrl-agent.conf, usually port 8000), or on Kea 3 the " +
			"DHCPv4 server's http control socket. Load the lease_cmds hook (libdhcp_lease_cmds.so) so leases can be listed and released. " +
			"Give the user name and password if the API has basic authentication on.",
		NameDefault: "kea", AddressDefault: "http://192.168.1.2:8000",
		Fields: []catalog.Field{
			{Key: "username", Label: "Username (if basic auth is on)", Type: catalog.Text, Store: catalog.StoreSecret},
			{Key: "password", Label: "Password", Type: catalog.Password, Store: catalog.StoreSecret},
			catalog.TLSField("verify"),
		},
	})
}

// Provider implements dhcp.Provider for Kea.
type Provider struct{}

// Kind implements dhcp.Provider.
func (Provider) Kind() string { return "kea" }

// answer is one entry of Kea's reply: a result code, a message and the command's arguments.
type answer struct {
	Result    int             `json:"result"`
	Text      string          `json:"text"`
	Arguments json.RawMessage `json:"arguments"`
}

// Kea result codes.
const (
	resultOK    = 0
	resultEmpty = 3 // command succeeded, nothing found
)

// call sends one command to the Kea control API (POST /) and returns the arguments of the
// answer. It accepts both the Control Agent's list reply and the DHCPv4 socket's single object,
// and turns Kea's error codes and a missing lease_cmds hook into readable errors.
func call(ctx context.Context, s dhcp.Server, creds map[string]string, command string, args any) (json.RawMessage, error) {
	body := map[string]any{"command": command, "service": []string{"dhcp4"}}
	if args != nil {
		body["arguments"] = args
	}
	b, _ := json.Marshal(body)
	addr := strings.TrimRight(strings.TrimSpace(s.Address), "/")
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		return nil, errors.New("kea: the address must be a URL, e.g. http://192.168.1.2:8000")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr+"/", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if creds["username"] != "" {
		req.SetBasicAuth(creds["username"], creds["password"])
	}
	hc, _ := netutil.NewClient(s.Options["tls"], s.Options["tls_fingerprint"], 20*time.Second)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kea: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("kea: the control API refused the user name or password")
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("kea: %s: HTTP %d", command, resp.StatusCode)
	}
	// the Control Agent answers with a list (one entry per service); the DHCPv4 server's own
	// socket with a single object
	var list []answer
	if err := json.Unmarshal(raw, &list); err != nil {
		var one answer
		if err2 := json.Unmarshal(raw, &one); err2 != nil {
			return nil, fmt.Errorf("kea: unexpected answer to %s", command)
		}
		list = []answer{one}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("kea: empty answer to %s", command)
	}
	a := list[0]
	switch a.Result {
	case resultOK, resultEmpty:
		return a.Arguments, nil
	}
	if strings.Contains(a.Text, "not supported") && strings.HasPrefix(command, "lease4") {
		return nil, fmt.Errorf("kea: %s is not available; load the lease_cmds hook library (libdhcp_lease_cmds.so) in kea-dhcp4.conf", command)
	}
	return nil, fmt.Errorf("kea: %s: %s", command, a.Text)
}

// rawSubnet is a subnet4 entry of Kea's config as config-get returns it.
type rawSubnet struct {
	ID       int    `json:"id"`
	Subnet   string `json:"subnet"`
	ValidLft int    `json:"valid-lifetime"`
	Pools    []struct {
		Pool string `json:"pool"`
	} `json:"pools"`
	OptionData  []rawOption `json:"option-data"`
	UserContext struct {
		Name string `json:"name"`
	} `json:"user-context"`
	Reservations []struct {
		HWAddress string `json:"hw-address"`
		IPAddress string `json:"ip-address"`
		Hostname  string `json:"hostname"`
	} `json:"reservations"`
}

// rawOption is one DHCP option (name and data) set on a subnet.
type rawOption struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

// rawConfig is the part of config-get that NCC reads: subnets, directly and in shared networks.
type rawConfig struct {
	Dhcp4 struct {
		ValidLft      int         `json:"valid-lifetime"`
		Subnet4       []rawSubnet `json:"subnet4"`
		SharedNetwork []struct {
			Name    string      `json:"name"`
			Subnet4 []rawSubnet `json:"subnet4"`
		} `json:"shared-networks"`
	} `json:"Dhcp4"`
}

// Read implements dhcp.Provider.
func (Provider) Read(ctx context.Context, s dhcp.Server, creds map[string]string) (*dhcp.Inventory, error) {
	rawCfg, err := call(ctx, s, creds, "config-get", nil)
	if err != nil {
		return nil, err
	}
	var cfg rawConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, fmt.Errorf("kea: unexpected config-get answer: %w", err)
	}
	subnets := cfg.Dhcp4.Subnet4
	names := map[int]string{}
	for _, sn := range cfg.Dhcp4.SharedNetwork {
		for _, x := range sn.Subnet4 {
			names[x.ID] = sn.Name
		}
		subnets = append(subnets, sn.Subnet4...)
	}
	inv := &dhcp.Inventory{CanRelease: true, CanRenew: true, Scopes: []dhcp.Scope{}, Leases: []dhcp.Lease{}}
	reserved := map[string]bool{}
	for _, sn := range subnets {
		p, err := netip.ParsePrefix(sn.Subnet)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		id := strconv.Itoa(sn.ID)
		sc := dhcp.Scope{ID: id, Subnet: p.Masked().String(), Active: true, LeaseSecs: sn.ValidLft, Name: sn.UserContext.Name}
		if sc.Name == "" {
			sc.Name = names[sn.ID]
		}
		if sc.LeaseSecs == 0 {
			sc.LeaseSecs = cfg.Dhcp4.ValidLft
		}
		for _, pl := range sn.Pools {
			if r, err := dhcp.PoolRange(pl.Pool); err == nil {
				sc.Pools = append(sc.Pools, r)
			} else {
				inv.Warnings = append(inv.Warnings, fmt.Sprintf("subnet %s: %v", sc.Subnet, err))
			}
		}
		for _, o := range sn.OptionData {
			if o.Name == "routers" {
				sc.Gateway = strings.TrimSpace(strings.Split(o.Data, ",")[0])
			}
		}
		for _, r := range sn.Reservations {
			if r.IPAddress == "" {
				continue
			}
			reserved[r.IPAddress] = true
			inv.Leases = append(inv.Leases, dhcp.Lease{IP: r.IPAddress, MAC: dhcp.NormMAC(r.HWAddress), Hostname: r.Hostname, Scope: id, Reservation: true})
		}
		inv.Scopes = append(inv.Scopes, sc)
	}
	rawLeases, err := call(ctx, s, creds, "lease4-get-all", nil)
	if err != nil {
		inv.CanRelease, inv.CanRenew = false, false
		inv.Warnings = append(inv.Warnings, err.Error())
		return inv, nil
	}
	var ll struct {
		Leases []struct {
			IP       string `json:"ip-address"`
			HW       string `json:"hw-address"`
			Hostname string `json:"hostname"`
			SubnetID int    `json:"subnet-id"`
			ValidLft int64  `json:"valid-lft"`
			CLTT     int64  `json:"cltt"`
			State    int    `json:"state"`
		} `json:"leases"`
	}
	if len(rawLeases) > 0 {
		if err := json.Unmarshal(rawLeases, &ll); err != nil {
			return nil, fmt.Errorf("kea: unexpected lease4-get-all answer: %w", err)
		}
	}
	for _, l := range ll.Leases {
		if reserved[l.IP] {
			continue
		}
		le := dhcp.Lease{IP: l.IP, MAC: dhcp.NormMAC(l.HW), Hostname: strings.TrimSuffix(l.Hostname, "."), Scope: strconv.Itoa(l.SubnetID), State: stateWord(l.State)}
		if l.ValidLft > 0 && l.ValidLft < 0xffffffff {
			t := time.Unix(l.CLTT+l.ValidLft, 0).UTC()
			le.Expires = &t
		}
		inv.Leases = append(inv.Leases, le)
	}
	return inv, nil
}

// stateWord names a Kea lease state code (0 active, 1 declined, 2 expired, 3 released).
func stateWord(s int) string {
	switch s {
	case 0:
		return "Active"
	case 1:
		return "Declined"
	case 2:
		return "Expired"
	case 3:
		return "Released"
	}
	return ""
}

// Release implements dhcp.Releaser with lease4-del.
func (Provider) Release(ctx context.Context, s dhcp.Server, creds map[string]string, leases []dhcp.Lease) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(leases))
	for _, l := range leases {
		_, err := call(ctx, s, creds, "lease4-del", map[string]any{"ip-address": l.IP})
		r := dhcp.Result{IP: l.IP, OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

// Renew implements dhcp.Renewer: it reads the lease with lease4-get and writes it back with
// lease4-update and a fresh client-last-transmission time, so the whole valid lifetime runs
// again from now. Every other field is kept as the server had it.
func (Provider) Renew(ctx context.Context, s dhcp.Server, creds map[string]string, leases []dhcp.Lease) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(leases))
	for _, l := range leases {
		err := renewOne(ctx, s, creds, l.IP)
		r := dhcp.Result{IP: l.IP, OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

// renewOne renews one active lease: fetch it, stamp it with the current time and write it back.
func renewOne(ctx context.Context, s dhcp.Server, creds map[string]string, ip string) error {
	raw, err := call(ctx, s, creds, "lease4-get", map[string]any{"ip-address": ip})
	if err != nil {
		return err
	}
	var lease map[string]any
	if err := json.Unmarshal(raw, &lease); err != nil || lease == nil {
		return fmt.Errorf("kea: unexpected lease4-get answer for %s", ip)
	}
	if st, _ := lease["state"].(float64); st != 0 {
		return fmt.Errorf("%s is not an active lease", ip)
	}
	lease["cltt"] = time.Now().Unix()
	_, err = call(ctx, s, creds, "lease4-update", lease)
	return err
}
