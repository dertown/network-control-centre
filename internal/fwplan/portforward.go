package fwplan

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dertown/network-control-centre/internal/inventory"
)

// Port forwards share the firewall plan and apply calls: the request carries either
// forward (create, or change forward_id) or forward_id with delete.

var protoNames = map[string]string{"tcp": "TCP", "udp": "UDP", "tcp_udp": "TCP/UDP"}
var ifaceNames = map[string]string{"wan": "WAN", "wan2": "WAN2", "both": "Both WANs", "all": "All WANs"}

// riskyPorts are services that should rarely face the internet.
var riskyPorts = map[int]string{21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "Remote Desktop", 5900: "VNC"}

// portBounds parses "80" or "8000-8100" into its lowest and highest port and checks 1-65535.
func portBounds(p string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(p, "-")
	if lo, err = strconv.Atoi(a); err != nil {
		return
	}
	hi = lo
	if isRange {
		if hi, err = strconv.Atoi(b); err != nil {
			return
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		err = errors.New("ports run from 1 to 65535")
	}
	return
}

// validForwardPort accepts one port (443) or one range (27015-27030); a forward cannot use a list.
func validForwardPort(p string) (int, error) {
	if !portList.MatchString(p) || strings.Contains(p, ",") {
		return 0, errors.New("a port forward takes one port such as 443 or one range such as 27015-27030")
	}
	lo, hi, err := portBounds(p)
	return hi - lo + 1, err
}

// planPortForward checks creating, changing or deleting a port forward (ports, target address,
// WAN interface) and warns about services that rarely belong on the internet.
func planPortForward(fw *inventory.Firewall, in Request) (*Plan, error) {
	var old *inventory.PortForward
	if in.ForwardID != "" {
		for i := range fw.Forwards {
			if fw.Forwards[i].ID == in.ForwardID {
				old = &fw.Forwards[i]
			}
		}
		if old == nil {
			return nil, errors.New("that port forward is not in the last poll of the router; refresh and try again")
		}
	}
	if in.Delete {
		if old == nil {
			return nil, errors.New("pick the port forward to delete")
		}
		p := &Plan{Kind: "delete", Summary: "Delete port forward “" + old.Name + "”", Warnings: []string{"Deleting cannot be undone from NCC. The port stops being forwarded at once."},
			Changes: []Change{{"Port forward", old.Name + " (" + old.Protocol + " " + old.ExternalPort + " → " + old.ForwardIP + ":" + old.ForwardPort + ")", "deleted"}}}
		return p, nil
	}
	f := in.Forward
	if f == nil {
		return nil, errors.New("nothing to change")
	}
	f.Name = strings.TrimSpace(f.Name)
	if f.Name == "" || len(f.Name) > 128 {
		return nil, errors.New("the name must be 1 to 128 characters")
	}
	f.Protocol = strings.ToLower(f.Protocol)
	if _, ok := protoNames[f.Protocol]; !ok {
		return nil, errors.New("protocol must be tcp, udp or tcp_udp")
	}
	if f.Interface == "" {
		f.Interface = "wan"
	}
	if _, ok := ifaceNames[f.Interface]; !ok {
		return nil, errors.New("the WAN must be wan, wan2, both or all")
	}
	f.ExternalPort = strings.ReplaceAll(f.ExternalPort, " ", "")
	f.ForwardPort = strings.ReplaceAll(f.ForwardPort, " ", "")
	if f.ForwardPort == "" {
		f.ForwardPort = f.ExternalPort
	}
	n1, err := validForwardPort(f.ExternalPort)
	if err != nil {
		return nil, err
	}
	n2, err := validForwardPort(f.ForwardPort)
	if err != nil {
		return nil, err
	}
	if n1 != n2 {
		return nil, errors.New("the external and forwarded ports must cover the same number of ports")
	}
	f.ForwardIP = strings.TrimSpace(f.ForwardIP)
	if a, err := netip.ParseAddr(f.ForwardIP); err != nil || !a.Is4() {
		return nil, errors.New("forward to a LAN address such as 192.168.1.50")
	}
	if f.Source != nil {
		s := strings.TrimSpace(*f.Source)
		if s != "" && !strings.EqualFold(s, "any") {
			if _, err := netip.ParsePrefix(s); err != nil {
				if _, err := netip.ParseAddr(s); err != nil {
					return nil, errors.New("allowed-from must be Any, an address such as 203.0.113.7 or a range such as 203.0.113.0/24")
				}
			}
		} else {
			s = "any"
		}
		f.Source = &s
	}
	// the same external port on the same WAN and protocol twice is a clash
	for _, o := range fw.Forwards {
		if (old != nil && o.ID == old.ID) || !o.Enabled || !f.Enabled || o.ExternalPort != f.ExternalPort || o.InterfaceKey != f.Interface {
			continue
		}
		if strings.EqualFold(o.Protocol, protoNames[f.Protocol]) || o.Protocol == "TCP/UDP" || f.Protocol == "tcp_udp" {
			return nil, fmt.Errorf("“%s” already forwards %s port %s on that WAN", o.Name, o.Protocol, o.ExternalPort)
		}
	}
	p := &Plan{Changes: []Change{}, Warnings: []string{}}
	add := func(setting, from, to string) {
		if old == nil || from != to {
			p.Changes = append(p.Changes, Change{setting, from, to})
		}
	}
	var o inventory.PortForward
	if old != nil {
		o = *old
		p.Kind, p.Summary = "edit", "Change port forward “"+o.Name+"”"
	} else {
		p.Kind, p.Summary = "create", "Add port forward “"+f.Name+"”"
	}
	add("Name", o.Name, f.Name)
	add("WAN", o.Interface, ifaceNames[f.Interface])
	add("Protocol", o.Protocol, protoNames[f.Protocol])
	add("External port", o.ExternalPort, f.ExternalPort)
	add("Forward to", joinAddr(o.ForwardIP, o.ForwardPort), joinAddr(f.ForwardIP, f.ForwardPort))
	if f.Source != nil {
		to := *f.Source
		if to == "any" {
			to = "Any"
		}
		add("Allowed from", o.Source, to)
	}
	add("Enabled", onOffIf(old != nil, o.Enabled), onOff(f.Enabled))
	add("Logging", onOffIf(old != nil, o.Logging), onOff(f.Logging))
	if old != nil && len(p.Changes) == 0 {
		return nil, errors.New("nothing to change")
	}
	anyone := (f.Source != nil && *f.Source == "any") || (f.Source == nil && (old == nil || old.Source == "Any"))
	if f.Enabled && anyone {
		p.Warnings = append(p.Warnings, fmt.Sprintf("This opens %s port %s to anyone on the internet and sends it to %s.", protoNames[f.Protocol], f.ExternalPort, f.ForwardIP))
		lo, hi, _ := portBounds(f.ForwardPort)
		for port, name := range riskyPorts {
			if port >= lo && port <= hi {
				p.Warnings = append(p.Warnings, fmt.Sprintf("Port %d is %s, which is attacked constantly when exposed. Limit who may connect, or use a VPN instead.", port, name))
			}
		}
	}
	return p, nil
}

// joinAddr joins ip and port as ip:port, or "" when there is no ip.
func joinAddr(ip, port string) string {
	if ip == "" {
		return ""
	}
	return ip + ":" + port
}

// onOffIf describes b as on or off, or "" when the setting is not present (have is false).
func onOffIf(have bool, b bool) string {
	if !have {
		return ""
	}
	return onOff(b)
}
