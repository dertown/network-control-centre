package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/inventory"
)

// Deleting a network (VLAN): previewed first, then applied. The WAN, VPN and the untagged
// default network are never deleted from NCC, and a network a Wi-Fi network still uses must
// be left by the Wi-Fi network first.

type deleteNetIn struct {
	TargetID  int64  `json:"target_id"`
	NetworkID string `json:"network_id"`
}

type deleteNetPlan struct {
	Network  inventory.Network `json:"network"`
	Clients  []string          `json:"clients"`
	Warnings []string          `json:"warnings"`
}

func planDeleteNetwork(snap *inventory.Snapshot, id string) (*deleteNetPlan, error) {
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
	p := &deleteNetPlan{Network: *n, Clients: []string{}, Warnings: []string{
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

func sample(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + "…"
}

func (s *Server) deleteNetPlanFor(w http.ResponseWriter, r *http.Request, in deleteNetIn) (*core.Target, *deleteNetPlan, bool) {
	t, err := s.Targets.Get(r.Context(), in.TargetID)
	if err != nil {
		s.fail(w, err)
		return nil, nil, false
	}
	snap, err := s.snapshotFor(r.Context(), t)
	if err != nil {
		s.fail(w, err)
		return nil, nil, false
	}
	if snap == nil {
		writeErr(w, 409, "NCC has not read "+t.Name+" yet; wait for the first refresh")
		return nil, nil, false
	}
	plan, err := planDeleteNetwork(snap, in.NetworkID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, nil, false
	}
	return t, plan, true
}

func (s *Server) planDeleteVLAN(w http.ResponseWriter, r *http.Request) {
	var in deleteNetIn
	if !readJSON(w, r, &in) {
		return
	}
	if _, plan, ok := s.deleteNetPlanFor(w, r, in); ok {
		writeJSON(w, 200, plan)
	}
}

func (s *Server) deleteVLAN(w http.ResponseWriter, r *http.Request) {
	var in deleteNetIn
	if !readJSON(w, r, &in) {
		return
	}
	t, plan, ok := s.deleteNetPlanFor(w, r, in)
	if !ok {
		return
	}
	_, nw, creds, code, err := s.vlanWriter(r, in.TargetID)
	if err != nil {
		s.vmFail(w, code, err)
		return
	}
	nd, ok := nw.(drivers.NetworkDeleter)
	if !ok {
		writeErr(w, 501, t.Kind+" connections cannot delete networks yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	err = nd.DeleteNetwork(ctx, devTarget(t), creds, in.NetworkID)
	_ = s.Audit.Record(r.Context(), actor(r), "vlan.delete", "network/"+t.Name+"/"+plan.Network.Name,
		map[string]any{"id": in.NetworkID, "vlan": plan.Network.VLAN, "clients": len(plan.Clients), "result": errText(err)})
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	s.refreshTarget(t.ID, 0, 10*time.Second)
	writeJSON(w, 200, map[string]any{"ok": true, "name": plan.Network.Name})
}
