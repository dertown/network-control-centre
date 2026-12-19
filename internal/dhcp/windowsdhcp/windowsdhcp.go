// Package windowsdhcp implements the NCC DHCP provider for the Windows Server DHCP role. It runs
// the DhcpServer PowerShell module's cmdlets over WinRM, so it sees the scopes, leases,
// reservations and exclusions the DHCP console shows, and releases a lease the way "Delete" in
// the console's Address Leases does (Remove-DhcpServerv4Lease).
package windowsdhcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/dhcp"
	"github.com/dertown/network-control-centre/internal/winps"
)

// init registers the Windows DHCP provider and its setup form.
func init() {
	dhcp.Register(Provider{}, catalog.Vendor{
		Label: "Windows DHCP Server", Groups: []string{catalog.GroupDHCP}, Order: 10,
		Summary: "Scopes, leases, reservations and exclusions on a Windows DHCP server, over WinRM.",
		Help: "Use the DHCP server (often a domain controller) and an account in the DHCP Administrators group; to only read, " +
			"DHCP Users is enough. " + winps.Help,
		NameDefault: "win-dhcp", AddressKind: catalog.AddressHost, AddressDefault: "dc01.corp.example", AddressLabel: "Server (host name or address)",
		Fields: winps.Fields(`CORP\ncc-dhcp`),
	})
}

// Provider implements dhcp.Provider for Windows DHCP.
type Provider struct{}

// Kind implements dhcp.Provider.
func (Provider) Kind() string { return "windowsdhcp" }

// readScript lists every IPv4 scope with its exclusions, gateway (option 3), leases and
// reservations in one round trip, as one compact JSON document.
const readScript = `$ErrorActionPreference='Stop'
$out = @(Get-DhcpServerv4Scope | ForEach-Object {
  $s = $_; $id = [string]$s.ScopeId
  $gw = ''
  try { $gw = [string](@((Get-DhcpServerv4OptionValue -ScopeId $id -OptionId 3 -ErrorAction Stop).Value)[0]) } catch {}
  [pscustomobject]@{
    id=$id; name=[string]$s.Name; mask=[string]$s.SubnetMask; start=[string]$s.StartRange; end=[string]$s.EndRange
    state=[string]$s.State; lease=[int]$s.LeaseDuration.TotalSeconds; gw=$gw
    ex=@(Get-DhcpServerv4ExclusionRange -ScopeId $id | ForEach-Object { [pscustomobject]@{s=[string]$_.StartRange;e=[string]$_.EndRange} })
    res=@(Get-DhcpServerv4Reservation -ScopeId $id | ForEach-Object { [pscustomobject]@{ip=[string]$_.IPAddress;mac=[string]$_.ClientId;n=[string]$_.Name} })
    leases=@(Get-DhcpServerv4Lease -ScopeId $id | ForEach-Object { [pscustomobject]@{ip=[string]$_.IPAddress;mac=[string]$_.ClientId;n=[string]$_.HostName;st=[string]$_.AddressState;exp=$(if ($_.LeaseExpiryTime) { $_.LeaseExpiryTime.ToUniversalTime().ToString('o') } else { '' })} })
  }
})
ConvertTo-Json -Compress -Depth 5 -InputObject $out`

type rawScope struct {
	ID, Name, Mask, Start, End, State, GW string
	Lease                                 int
	Ex                                    []struct{ S, E string }
	Res                                   []struct{ IP, MAC, N string }
	Leases                                []struct{ IP, MAC, N, St, Exp string }
}

// Read implements dhcp.Provider.
func (Provider) Read(ctx context.Context, s dhcp.Server, creds map[string]string) (*dhcp.Inventory, error) {
	sh, err := winps.Dial(ctx, s.Address, s.Options, creds)
	if err != nil {
		return nil, fmt.Errorf("windows dhcp: %w", err)
	}
	defer sh.Close()
	raw, err := sh.Run(ctx, readScript)
	if err != nil {
		if strings.Contains(err.Error(), "Get-DhcpServerv4Scope") && strings.Contains(err.Error(), "not recognized") {
			return nil, fmt.Errorf("windows dhcp: %s has no DHCP Server role (the DhcpServer PowerShell module is missing)", s.Address)
		}
		return nil, fmt.Errorf("windows dhcp: %w", err)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = "[]"
	}
	var scopes []rawScope
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return nil, fmt.Errorf("windows dhcp: unexpected answer from PowerShell: %w", err)
	}
	return parse(scopes), nil
}

// parse converts the scope, lease and reservation data read over PowerShell into an inventory.
func parse(scopes []rawScope) *dhcp.Inventory {
	inv := &dhcp.Inventory{CanRelease: true, CanReserve: true, Scopes: []dhcp.Scope{}, Leases: []dhcp.Lease{}}
	for _, r := range scopes {
		sc := dhcp.Scope{ID: r.ID, Name: r.Name, Pools: []dhcp.Range{{Start: r.Start, End: r.End}}, Gateway: r.GW,
			LeaseSecs: r.Lease, Active: strings.EqualFold(r.State, "Active")}
		if a, err := netip.ParseAddr(r.ID); err == nil {
			if m, err := netip.ParseAddr(r.Mask); err == nil {
				ones := 0
				for _, b := range m.As4() {
					for i := 7; i >= 0; i-- {
						if b&(1<<i) != 0 {
							ones++
						}
					}
				}
				p, _ := a.Prefix(ones)
				sc.Subnet = p.String()
			}
		}
		for _, x := range r.Ex {
			sc.Exclusions = append(sc.Exclusions, dhcp.Range{Start: x.S, End: x.E})
		}
		reserved := map[string]bool{}
		for _, x := range r.Res {
			reserved[x.IP] = true
			inv.Leases = append(inv.Leases, dhcp.Lease{IP: x.IP, MAC: dhcp.NormMAC(x.MAC), Hostname: x.N, Scope: r.ID, Reservation: true})
		}
		for _, x := range r.Leases {
			if reserved[x.IP] {
				continue // a reserved address in use shows up as a lease too
			}
			l := dhcp.Lease{IP: x.IP, MAC: dhcp.NormMAC(x.MAC), Hostname: x.N, Scope: r.ID, State: x.St}
			if t, err := time.Parse(time.RFC3339Nano, x.Exp); err == nil {
				t = t.UTC()
				l.Expires = &t
			}
			inv.Leases = append(inv.Leases, l)
		}
		inv.Scopes = append(inv.Scopes, sc)
	}
	return inv
}

// Release implements dhcp.Releaser with Remove-DhcpServerv4Lease, one lease at a time so one
// failure doesn't stop the rest.
func (Provider) Release(ctx context.Context, s dhcp.Server, creds map[string]string, leases []dhcp.Lease) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(leases))
	sh, err := winps.Dial(ctx, s.Address, s.Options, creds)
	if err != nil {
		for _, l := range leases {
			out = append(out, dhcp.Result{IP: l.IP, Error: "windows dhcp: " + err.Error()})
		}
		return out
	}
	defer sh.Close()
	for _, l := range leases {
		if _, err := netip.ParseAddr(l.IP); err != nil {
			out = append(out, dhcp.Result{IP: l.IP, Error: "not an IP address"})
			continue
		}
		_, err := sh.Run(ctx, "$ErrorActionPreference='Stop'; Remove-DhcpServerv4Lease -IPAddress "+winps.Quote(l.IP)+" -Confirm:$false")
		r := dhcp.Result{IP: l.IP, OK: err == nil}
		if err != nil {
			r.Error = "windows dhcp: " + err.Error()
		}
		out = append(out, r)
	}
	return out
}

// Reserve implements dhcp.Reserver with Add-DhcpServerv4Reservation, like "New Reservation" in
// the console.
func (Provider) Reserve(ctx context.Context, s dhcp.Server, creds map[string]string, rs []dhcp.Reservation) []dhcp.Result {
	out := make([]dhcp.Result, 0, len(rs))
	sh, err := winps.Dial(ctx, s.Address, s.Options, creds)
	if err != nil {
		for _, r := range rs {
			out = append(out, dhcp.Result{IP: r.IP, Error: "windows dhcp: " + err.Error()})
		}
		return out
	}
	defer sh.Close()
	for _, r := range rs {
		name := r.Hostname
		if name == "" {
			name = r.IP
		}
		// the console wants the MAC without separators or with dashes; dashes are accepted
		cmd := "$ErrorActionPreference='Stop'; Add-DhcpServerv4Reservation -ScopeId " + winps.Quote(r.Scope) +
			" -IPAddress " + winps.Quote(r.IP) + " -ClientId " + winps.Quote(strings.ReplaceAll(r.MAC, ":", "-")) +
			" -Name " + winps.Quote(name) + " -Description " + winps.Quote("Reserved by NCC")
		_, err := sh.Run(ctx, cmd)
		res := dhcp.Result{IP: r.IP, OK: err == nil}
		if err != nil {
			res.Error = "windows dhcp: " + err.Error()
		}
		out = append(out, res)
	}
	return out
}
