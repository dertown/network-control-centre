package api

import (
	"context"
	"net/http"
	"time"

	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/fwplan"
)

// Deleting a network (VLAN): previewed first, then applied. The WAN, VPN and the untagged
// default network are never deleted from NCC, and a network a Wi-Fi network still uses must
// be left by the Wi-Fi network first.

type deleteNetIn struct {
	TargetID  int64  `json:"target_id"`
	NetworkID string `json:"network_id"`
}

// deleteNetPlanFor loads the target and its snapshot and works out what deleting the network would remove or leave
// behind. On failure it has already written the error response and returns false.
func (s *Server) deleteNetPlanFor(w http.ResponseWriter, r *http.Request, in deleteNetIn) (*core.Target, *fwplan.DeletePlan, bool) {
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
	plan, err := fwplan.DeleteNetwork(snap, in.NetworkID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, nil, false
	}
	return t, plan, true
}

// planDeleteVLAN previews deleting a network without changing anything.
func (s *Server) planDeleteVLAN(w http.ResponseWriter, r *http.Request) {
	var in deleteNetIn
	if !readJSON(w, r, &in) {
		return
	}
	if _, plan, ok := s.deleteNetPlanFor(w, r, in); ok {
		writeJSON(w, 200, plan)
	}
}

// deleteVLAN deletes a network from the router after the plan allows it, audits it, and schedules a refresh.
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
