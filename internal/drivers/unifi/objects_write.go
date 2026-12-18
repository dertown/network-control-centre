package unifi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/vault"
)

// Address and port objects (rest/firewallgroup) and static routes (rest/routing).
// Changes read the current object, change it and send it back whole.

var (
	_ drivers.FirewallGroupWriter = Driver{}
	_ drivers.RouteWriter         = Driver{}
)

func groupBody(o map[string]any, g drivers.FirewallGroupSpec) map[string]any {
	o["name"] = g.Name
	o["group_type"] = map[string]string{"address": "address-group", "port": "port-group"}[g.Type]
	o["group_members"] = g.Members
	return o
}

func (d Driver) CreateFirewallGroup(ctx context.Context, t drivers.Target, creds vault.Secret, g drivers.FirewallGroupSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		_, err := write[map[string]any](ctx, c, http.MethodPost, "rest/firewallgroup", groupBody(map[string]any{}, g))
		return err
	})
}

func (d Driver) UpdateFirewallGroup(ctx context.Context, t drivers.Target, creds vault.Secret, id string, g drivers.FirewallGroupSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		return putByID(ctx, c, "rest/firewallgroup", id, "firewall group", func(o map[string]any) { groupBody(o, g) })
	})
}

func (d Driver) DeleteFirewallGroup(ctx context.Context, t drivers.Target, creds vault.Secret, id string) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		_, err := write[map[string]any](ctx, c, http.MethodDelete, "rest/firewallgroup/"+url.PathEscape(id), nil)
		return err
	})
}

func routeBody(o map[string]any, r drivers.StaticRouteSpec) map[string]any {
	o["name"], o["enabled"], o["type"] = r.Name, r.Enabled, "static-route"
	o["static-route_network"], o["static-route_distance"] = r.Network, r.Distance
	if r.Type == "blackhole" {
		o["static-route_type"] = "blackhole"
		delete(o, "static-route_nexthop")
	} else {
		o["static-route_type"], o["static-route_nexthop"] = "nexthop-route", r.NextHop
	}
	return o
}

func (d Driver) CreateRoute(ctx context.Context, t drivers.Target, creds vault.Secret, r drivers.StaticRouteSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		_, err := write[map[string]any](ctx, c, http.MethodPost, "rest/routing", routeBody(map[string]any{}, r))
		return err
	})
}

func (d Driver) UpdateRoute(ctx context.Context, t drivers.Target, creds vault.Secret, id string, r drivers.StaticRouteSpec) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		return putByID(ctx, c, "rest/routing", id, "static route", func(o map[string]any) { routeBody(o, r) })
	})
}

func (d Driver) DeleteRoute(ctx context.Context, t drivers.Target, creds vault.Secret, id string) error {
	return d.writeSession(ctx, t, creds, func(c *client) error {
		_, err := write[map[string]any](ctx, c, http.MethodDelete, "rest/routing/"+url.PathEscape(id), nil)
		return err
	})
}

// putByID reads the list at path, changes the object with this id and sends it back.
func putByID(ctx context.Context, c *client, path, id, what string, change func(map[string]any)) error {
	list, err := getList[map[string]any](ctx, c, path)
	if err != nil {
		return err
	}
	for _, o := range list {
		if oid, _ := o["_id"].(string); oid == id {
			change(o)
			_, err = write[map[string]any](ctx, c, http.MethodPut, path+"/"+url.PathEscape(id), o)
			return err
		}
	}
	return fmt.Errorf("unifi: the %s %s no longer exists", what, id)
}
