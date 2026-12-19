package fwplan

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// DeletePlan describes what deleting a network will do: the network itself, the clients
// currently on it and the warnings to show before the person confirms.
type DeletePlan struct {
	Network  inventory.Network `json:"network"`
	Clients  []string          `json:"clients"`
	Warnings []string          `json:"warnings"`
}

// DeleteNetwork refuses networks that must not be deleted (WAN/VPN, the untagged default, or one
// a Wi-Fi network still uses) and otherwise returns the plan with its warnings.
func DeleteNetwork(snap *inventory.Snapshot, id string) (*DeletePlan, error) {
	var n *inventory.Network
	for i := range snap.Networks {
		if snap.Networks[i].ID == id {
			n = &snap.Networks[i]
		}
	}
	if n == nil {
		return nil, errors.New("that network is not in the last poll of the router; refresh and try again")
	}
	if n.Purpose == "wan" || strings.Contains(n.Purpose, "vpn") {
		return nil, errors.New(n.Name + " is a WAN or VPN network; change it in UniFi Network")
	}
	if n.VLAN == 0 {
		return nil, errors.New(n.Name + " is the router's default untagged network and cannot be deleted")
	}
	if len(n.SSIDs) > 0 {
		return nil, fmt.Errorf("the Wi-Fi network %s still uses %s; move it to another network first", strings.Join(n.SSIDs, ", "), n.Name)
	}
	p := &DeletePlan{Network: *n, Clients: []string{}, Warnings: []string{
		"Deleting cannot be undone from NCC. The VLAN, its subnet and its DHCP settings are removed from the router at once.",
	}}
	for _, c := range snap.Clients {
		if c.NetworkID == id {
			p.Clients = append(p.Clients, c.Name)
		}
	}
	if len(p.Clients) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%d client%s %s on this network and will lose connectivity until moved: %s.",
			len(p.Clients), map[bool]string{true: "", false: "s"}[len(p.Clients) == 1], map[bool]string{true: "is", false: "are"}[len(p.Clients) == 1], sample(p.Clients, 6)))
	}
	p.Warnings = append(p.Warnings, "Switch ports that use it as their native network, firewall policies for it and any DNS zone or reservations for its subnet are not cleaned up.")
	return p, nil
}

// sample joins up to n names and adds an ellipsis when the list was cut.
func sample(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + "…"
}
