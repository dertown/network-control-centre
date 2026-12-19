package core

import (
	"strings"
	"testing"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

var existingNets = []inventory.Network{
	{ID: "n1", Name: "LAN", VLAN: 1, Subnet: "192.168.1.0/24"},
	{ID: "n2", Name: "IoT", VLAN: 20, Subnet: "192.168.20.0/24"},
}

func TestValidateNetworkFillsDefaults(t *testing.T) {
	s := drivers.NetworkSpec{Name: " Guests ", VLAN: 30, Gateway: "192.168.30.1/24", DHCP: true}
	if err := ValidateNetwork(&s, existingNets); err != nil {
		t.Fatal(err)
	}
	// default mode, trimmed name, and a DHCP range leaving four addresses at the bottom
	if s.Mode != "gateway" || s.Name != "Guests" || s.DHCPStart != "192.168.30.6" || s.DHCPStop != "192.168.30.254" {
		t.Errorf("spec = %+v", s)
	}
}

func TestValidateNetworkVLANOnlyAndNoDHCP(t *testing.T) {
	s := drivers.NetworkSpec{Name: "Trunk", VLAN: 40, Mode: "vlan-only", Gateway: "10.0.0.1/24", DHCP: true, DHCPStart: "x"}
	if err := ValidateNetwork(&s, nil); err != nil || s.Gateway != "" || s.DHCP || s.DHCPStart != "" {
		t.Errorf("vlan-only should drop addressing: %+v %v", s, err)
	}
	s = drivers.NetworkSpec{Name: "Static", VLAN: 41, Gateway: "10.41.0.1/24", DHCPStart: "10.41.0.5"}
	if err := ValidateNetwork(&s, nil); err != nil || s.DHCPStart != "" {
		t.Errorf("without DHCP the range is cleared: %+v %v", s, err)
	}
}

func TestValidateNetworkErrors(t *testing.T) {
	ok := func() drivers.NetworkSpec {
		return drivers.NetworkSpec{Name: "New", VLAN: 50, Gateway: "192.168.50.1/24", DHCP: true}
	}
	for name, tc := range map[string]struct {
		mut  func(*drivers.NetworkSpec)
		want string
	}{
		"no name":      {func(s *drivers.NetworkSpec) { s.Name = " " }, "name"},
		"long name":    {func(s *drivers.NetworkSpec) { s.Name = strings.Repeat("x", 33) }, "name"},
		"vlan low":     {func(s *drivers.NetworkSpec) { s.VLAN = 1 }, "between 2 and 4009"},
		"vlan high":    {func(s *drivers.NetworkSpec) { s.VLAN = 4010 }, "between 2 and 4009"},
		"mode":         {func(s *drivers.NetworkSpec) { s.Mode = "bridge" }, "mode must be"},
		"dup name":     {func(s *drivers.NetworkSpec) { s.Name = "iot" }, "already exists"},
		"dup vlan":     {func(s *drivers.NetworkSpec) { s.VLAN = 20 }, "already used by IoT"},
		"bad gateway":  {func(s *drivers.NetworkSpec) { s.Gateway = "nope" }, "gateway must be"},
		"prefix":       {func(s *drivers.NetworkSpec) { s.Gateway = "192.168.50.1/8" }, "/16 and /30"},
		"net address":  {func(s *drivers.NetworkSpec) { s.Gateway = "192.168.50.0/24" }, "network or broadcast"},
		"broadcast":    {func(s *drivers.NetworkSpec) { s.Gateway = "192.168.50.255/24" }, "network or broadcast"},
		"public":       {func(s *drivers.NetworkSpec) { s.Gateway = "8.8.8.1/24" }, "not a private"},
		"overlap":      {func(s *drivers.NetworkSpec) { s.Gateway = "192.168.20.1/22" }, "overlaps IoT"},
		"range syntax": {func(s *drivers.NetworkSpec) { s.DHCPStart, s.DHCPStop = "a", "b" }, "two IPv4"},
		"outside":      {func(s *drivers.NetworkSpec) { s.DHCPStart, s.DHCPStop = "192.168.51.5", "192.168.51.9" }, "inside"},
		"reversed":     {func(s *drivers.NetworkSpec) { s.DHCPStart, s.DHCPStop = "192.168.50.9", "192.168.50.5" }, "first address before last"},
		"has gateway":  {func(s *drivers.NetworkSpec) { s.DHCPStart, s.DHCPStop = "192.168.50.1", "192.168.50.9" }, "must not include the gateway"},
		"edge":         {func(s *drivers.NetworkSpec) { s.DHCPStart, s.DHCPStop = "192.168.50.10", "192.168.50.255" }, "network or broadcast"},
	} {
		s := ok()
		tc.mut(&s)
		if err := ValidateNetwork(&s, existingNets); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestSuggestNetwork(t *testing.T) {
	s := SuggestNetwork(existingNets)
	// VLAN 10 is free and 192.168.10.0/24 does not overlap anything
	if s.VLAN != 10 || s.Gateway != "192.168.10.1/24" || !s.DHCP || !s.InternetAccess || s.Mode != "gateway" {
		t.Errorf("suggestion = %+v", s)
	}
	taken := append([]inventory.Network{{ID: "x", Name: "X", VLAN: 10, Subnet: "192.168.10.0/24"}}, existingNets...)
	s = SuggestNetwork(taken)
	if s.VLAN != 30 || s.Gateway != "192.168.30.1/24" {
		t.Errorf("next suggestion = %+v", s)
	}
	// the suggestion must itself validate
	if err := ValidateNetwork(&drivers.NetworkSpec{Name: "S", VLAN: s.VLAN, Gateway: s.Gateway, DHCP: true}, taken); err != nil {
		t.Errorf("suggestion does not validate: %v", err)
	}
}

func TestStaleAddress(t *testing.T) {
	c := inventory.Client{IP: "192.168.20.5", NetworkID: "n2"}
	if StaleAddress(c, existingNets) {
		t.Error("address inside the subnet is not stale")
	}
	c.IP = "192.168.1.5"
	if !StaleAddress(c, existingNets) {
		t.Error("address from the old subnet is stale")
	}
	if StaleAddress(inventory.Client{IP: "", NetworkID: "n2"}, existingNets) || StaleAddress(inventory.Client{IP: "1.1.1.1", NetworkID: "zz"}, existingNets) {
		t.Error("no address or unknown network is never stale")
	}
}

func TestPortLabel(t *testing.T) {
	d := &inventory.Device{Ports: []inventory.Port{{Index: 3, Name: "Uplink"}, {Index: 4}}}
	if portLabel(d, 3) != "Uplink" || portLabel(d, 4) != "Port 4" || portLabel(d, 9) != "Port 9" {
		t.Error("portLabel")
	}
}
