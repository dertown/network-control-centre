package api

// The "Fix" buttons on the DNS check's "clients bypass the internal DNS server" results
// (set the DHCP DNS servers on the router) and "forwards to servers that aren't your ISP's"
// results (change the Recursor's forwarders over SSH). The assistant uses the same code, so a
// fix made from a plan is checked and audited exactly like one made from the DNS page.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/certdeploy"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dnscheck"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/recursorfix"
)

// findFix looks up the check that offers a fix: action is dnscheck.ActionDHCPDNS (router and
// network name the network) or dnscheck.ActionForwarders (target is the DNS server).
func (s *Server) findFix(ctx context.Context, action string, target int64, network string) (*dnscheck.Check, error) {
	rep, err := core.DNSChain(ctx, s.Store.DB, s.Targets)
	if err != nil {
		return nil, err
	}
	for i := range rep.Checks {
		c := rep.Checks[i]
		if c.Action == action && c.Target == target && c.Network == network {
			return &c, nil
		}
	}
	return nil, errors.New("the DNS check no longer reports this problem; there is nothing to fix")
}

// freshPoll re-reads a connection, waiting out a poll that is already running.
func (s *Server) freshPoll(ctx context.Context, id int64) error {
	for i := 0; i < 10; i++ {
		_, err := s.Poller.PollOne(ctx, id)
		if err == nil || err.Error() != "poll already running" {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("could not re-read the router")
}

// applyDHCPDNS makes a router network hand out the DNS servers the check proposes. The router is
// read again first and the proposal worked out from that read; expect, when set, is what the
// person looked at, and a different proposal is refused so nothing is applied unseen.
func (s *Server) applyDHCPDNS(ctx context.Context, who, via string, routerID int64, networkID string, expect []string) (string, error) {
	t, err := s.Targets.Get(ctx, routerID)
	if err != nil {
		return "", err
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		return "", fmt.Errorf("%s is not an enabled router connection", t.Name)
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return "", err
	}
	ds, ok := d.(drivers.NetworkDNSSetter)
	if !ok {
		return "", fmt.Errorf("%s connections can't change the DNS servers DHCP hands out yet: set them in the router's own settings", t.Kind)
	}
	if err := s.freshPoll(ctx, t.ID); err != nil {
		return "", err
	}
	c, err := s.findFix(ctx, dnscheck.ActionDHCPDNS, t.ID, networkID)
	if err != nil {
		return "", err
	}
	if expect != nil && strings.Join(expect, ",") != strings.Join(c.Servers, ",") {
		return "", errors.New("the network's DNS settings changed since the preview; look at it again")
	}
	creds, err := s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err = ds.SetNetworkDNS(cctx, devTarget(t), creds, networkID, c.Servers)
	_ = s.Audit.Record(ctx, who, "dns.dhcp.set", "network/"+t.Name+"/"+c.Subject,
		map[string]any{"was": c.Actual, "servers": c.Servers, "result": errText(err), "via": via})
	if err != nil {
		return "", err
	}
	s.refreshTarget(t.ID, 0, 10*time.Second)
	return c.Subject + " now hands out " + strings.Join(c.Servers, ", ") + " as its DNS servers (it handed out " + c.Actual + ")", nil
}

type dhcpFixIn struct {
	Router  int64    `json:"router_id"`
	Network string   `json:"network_id"`
	Servers []string `json:"servers"`
}

// dhcpFixPreview says what Fix would change on a router network. Nothing is changed.
func (s *Server) dhcpFixPreview(w http.ResponseWriter, r *http.Request) {
	var in dhcpFixIn
	if !readJSON(w, r, &in) {
		return
	}
	c, err := s.findFix(r.Context(), dnscheck.ActionDHCPDNS, in.Router, in.Network)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"subject": c.Subject, "was": c.Actual, "servers": c.Servers})
}

// dhcpFixApply carries the fix out (admins only; audited).
func (s *Server) dhcpFixApply(w http.ResponseWriter, r *http.Request) {
	var in dhcpFixIn
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Servers) == 0 {
		writeErr(w, 400, "preview the change first")
		return
	}
	msg, err := s.applyDHCPDNS(r.Context(), actor(r), "dns check", in.Router, in.Network, in.Servers)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": msg})
}

// applyForwarders makes the Recursor behind DNS connection id forward internet queries to the
// ISP's servers, using the SSH login saved by an earlier Fix (and its pinned host key). It
// plans, applies and audits the change like the Fix dialog; the assistant has no way to ask
// for a password, so without a saved login it says to press Fix on the DNS page once.
func (s *Server) applyForwarders(ctx context.Context, who, via string, id int64) (string, error) {
	t, err := s.Targets.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if t.Category != core.CategoryDNS {
		return "", core.ErrNoTarget
	}
	c, err := s.findFix(ctx, dnscheck.ActionForwarders, t.ID, "")
	if err != nil {
		return "", err
	}
	creds, err := s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return "", err
	}
	saved := savedSSH(t, creds, fixHosts(t))
	if t.Options[optSSHHost] == "" || t.Options[optSSHHostKey] == "" || (!saved.HasPassword && !saved.HasKey) {
		return "", errors.New("NCC has no saved SSH login for " + t.Name + ": press Fix on the DNS check page once and tick “remember the login”, then this can run on its own")
	}
	o := certdeploy.SSHOptions{Host: saved.Host, Port: saved.Port, User: saved.User, Sudo: saved.Sudo,
		Password: creds[secSSHPass], PrivateKey: creds[secSSHKey], Passphrase: creds[secSSHPhrase],
		HostKey: t.Options[optSSHHostKey], Timeout: 15 * time.Second}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	conn, _, err := fixDialSSH(ctx, o)
	if err != nil {
		return "", errors.New("SSH to " + o.Host + ": " + err.Error())
	}
	if cl, ok := conn.(interface{ Close() error }); ok {
		defer cl.Close()
	}
	plan, err := recursorfix.Inspect(ctx, conn, recursorfix.Options{Host: o.Host, NCCAddress: sourceAddress(o.Host), Forwarders: c.Servers})
	if err != nil {
		return "", err
	}
	if plan.Blocked != "" {
		return "", errors.New(plan.Blocked)
	}
	if len(plan.Steps) == 0 {
		return "The Recursor on " + o.Host + " already forwards to " + strings.Join(c.Servers, ", "), nil
	}
	_ = s.Audit.Record(ctx, who, "dns.recursor.fix.start", "target/"+t.Name,
		map[string]any{"host": plan.Host, "mode": plan.Mode, "steps": plan.Steps, "via": via})
	res := recursorfix.Apply(ctx, conn, plan, recursorfix.Checks{
		API: func(ctx context.Context, url, key string) error { return nil },
		DNS: func(ctx context.Context, host, zone string) error { return nil },
	})
	_ = s.Audit.Record(ctx, who, "dns.recursor.fix", "target/"+t.Name,
		map[string]any{"host": plan.Host, "mode": plan.Mode, "ok": res.OK, "rolled_back": res.RolledBack, "error": res.Error, "via": via})
	if !res.OK {
		msg := res.Error
		if res.RolledBack {
			msg += " (everything was put back as it was)"
		}
		return "", errors.New(msg)
	}
	if s.Poller != nil {
		_, _ = s.Poller.PollOne(ctx, t.ID)
	}
	return "The Recursor on " + o.Host + " now forwards internet queries to " + strings.Join(c.Servers, ", "), nil
}
