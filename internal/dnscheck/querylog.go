package dnscheck

import (
	"fmt"
	"strings"
)

// KindQueryLog checks that a DNS server sends its query logs to NCC.
const KindQueryLog = "query-log"

// ActionRecursorQueryLog turns on the PowerDNS Recursor's protobuf query logging to NCC's
// receiver, over SSH and after a preview (the "Fix" button on a "no query logs" check).
const ActionRecursorQueryLog = "recursor-query-log"

// QueryLog is NCC's DNS query log receiver as the checks see it.
type QueryLog struct {
	On     bool
	Listen string // e.g. "[::]:4242"
	// Senders are the resolver addresses that have sent logs since NCC started.
	Senders []string
	// Allows reports whether an address may send (dns_log.allow).
	Allows func(ip string) bool
}

// QueryLogChecks reports, per DNS server, whether its query logs reach NCC. They only add
// to Checks: query logging feeds NCC's own Traffic and Data flow views, so it does not
// change whether the router's DNS setup passes.
func QueryLogChecks(servers []Resolver, q QueryLog) []Check {
	var out []Check
	sent := set{}
	sent.add(q.Senders...)
	for _, s := range servers {
		c := Check{ID: fmt.Sprintf("qlog-%d", s.ID), Kind: KindQueryLog, Subject: s.Name + " · query log"}
		addrs := strings.Join(s.Addresses, ", ")
		switch {
		case !q.On:
			c.Status = Skip
			c.Title = "DNS query logging is off in NCC"
			c.Detail = "Without it NCC can't show which sites each device looks up (Traffic) or which devices talk to which servers by name (Data flow)."
			c.Fix = "Add a dns_log section to NCC's config.yaml (listen \":4242\", allow: the resolver's address) and restart NCC, then press Fix here to point the Recursor at it. With deploy/proxmox, set ncc_dns_log in terraform.tfvars instead."
		case anyIn(sent, s.Addresses):
			c.Status = Pass
			c.Title = s.Name + " sends its query logs to NCC"
		case s.NoResolver && len(s.Addresses) == 0:
			continue
		default:
			c.Status = Unknown
			c.Title = "No query logs from " + s.Name + " yet"
			c.Detail = "NCC listens on " + q.Listen + ", but nothing from " + addrsOr(addrs, s.Name) + " has arrived since NCC started."
			if q.Allows != nil && len(s.Addresses) > 0 && !anyAllowed(q.Allows, s.Addresses) {
				c.Detail += " Its address isn't in dns_log.allow either, so NCC would refuse the logs: add " + s.Addresses[0] + " there and restart NCC."
			}
			c.Fix = "Press Fix to have NCC add protobuf query logging (queries only) to the PowerDNS Recursor's settings over SSH; you see the change before it is made. dnsdist: newRemoteLogger(\"<NCC>:" + port(q.Listen) + "\") with RemoteLogAction."
			c.Action, c.Target = ActionRecursorQueryLog, s.ID
		}
		out = append(out, c)
	}
	return out
}

// anyIn reports whether any address in list is in the set.
func anyIn(s set, list []string) bool {
	for _, a := range list {
		if s.has(a) {
			return true
		}
	}
	return false
}

// anyAllowed reports whether allows accepts any address in list.
func anyAllowed(allows func(string) bool, list []string) bool {
	for _, a := range list {
		if allows(a) {
			return true
		}
	}
	return false
}

// port returns the port part of a listen address, or 4242 when it has none.
func port(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return "4242"
}

// addrsOr returns a, or b when a is empty.
func addrsOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
