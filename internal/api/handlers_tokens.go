package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dertown/network-control-centre/internal/auth"
)

// listTokens returns the API tokens without their secrets (admin only).
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Auth.ListTokens(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, ts)
}

// createToken makes an API token and returns its secret once (admin only). The caller picks
// the role and a lifetime in days (default 90, at most 365).
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
		Days int    `json:"days"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Days == 0 {
		in.Days = 90
	}
	t, secret, err := s.Auth.CreateToken(r.Context(), in.Name, in.Role, actor(r), time.Duration(in.Days)*24*time.Hour)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "token.create", "token/"+t.Name, map[string]any{"role": t.Role, "expires": t.ExpiresAt})
	writeJSON(w, 201, map[string]any{"token": t, "secret": secret})
}

// deleteToken revokes a token (admin only).
func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad token id")
		return
	}
	t, err := s.Auth.DeleteToken(r.Context(), id)
	switch {
	case errors.Is(err, auth.ErrNoToken):
		writeErr(w, 404, err.Error())
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "token.revoke", "token/"+t.Name, map[string]string{"role": t.Role})
	writeJSON(w, 200, map[string]bool{"ok": true})
}
