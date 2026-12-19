package unifi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/vault"
)

// Changing port forwards: rest/portforward. Like zone policies, a PUT wants the whole object,
// so the current one is read, changed and sent back, which keeps what NCC does not know about.

var _ drivers.PortForwardWriter = Driver{}

// applyForward fills o with the controller's fields for a port forward, defaulting the interface to wan and keeping source limits consistent.
func applyForward(o map[string]any, f drivers.PortForwardSpec) {
	iface := f.Interface
	if iface == "" {
		iface = "wan"
	}
	o["name"], o["enabled"], o["pfwd_interface"], o["proto"] = f.Name, f.Enabled, iface, f.Protocol
	o["dst_port"], o["fwd"], o["fwd_port"], o["log"] = f.ExternalPort, f.ForwardIP, f.ForwardPort, f.Logging
	if f.Source != nil {
		src := strings.TrimSpace(*f.Source)
		if src == "" || strings.EqualFold(src, "any") {
			o["src"] = "any"
			o["src_limiting_enabled"] = false
			delete(o, "src_limiting_type")
			delete(o, "src_firewall_group_id")
		} else {
			o["src"] = src
			o["src_limiting_enabled"] = true
			o["src_limiting_type"] = "ip"
			delete(o, "src_firewall_group_id")
		}
	}
	if _, ok := o["src"]; !ok {
		o["src"] = "any"
	}
}

// CreatePortForward implements drivers.PortForwardWriter.
func (d Driver) CreatePortForward(ctx context.Context, t drivers.Target, creds vault.Secret, f drivers.PortForwardSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		o := map[string]any{"destination_ip": "any"}
		applyForward(o, f)
		_, err := write[map[string]any](ctx, c, http.MethodPost, "rest/portforward", o)
		return err
	})
}

// UpdatePortForward implements drivers.PortForwardWriter.
func (d Driver) UpdatePortForward(ctx context.Context, t drivers.Target, creds vault.Secret, id string, f drivers.PortForwardSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		list, err := getList[map[string]any](ctx, c, "rest/portforward")
		if err != nil {
			return err
		}
		for _, o := range list {
			if oid, _ := o["_id"].(string); oid == id {
				applyForward(o, f)
				_, err = write[map[string]any](ctx, c, http.MethodPut, "rest/portforward/"+url.PathEscape(id), o)
				return err
			}
		}
		return fmt.Errorf("unifi: the port forward %s no longer exists", id)
	})
}

// DeletePortForward implements drivers.PortForwardWriter.
func (d Driver) DeletePortForward(ctx context.Context, t drivers.Target, creds vault.Secret, id string) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		_, err := write[map[string]any](ctx, c, http.MethodDelete, "rest/portforward/"+url.PathEscape(id), nil)
		return err
	})
}
