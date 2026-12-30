package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/dertown/network-control-centre/internal/auth"
	"github.com/dertown/network-control-centre/internal/core"
)

// OptWriters is the connection option that restricts who may change a connection: a
// comma-separated list of NCC user names (or API token names written as token:<name>). Empty or
// missing means anyone whose role allows the change. Admins are never restricted.
const OptWriters = "restrict_writers"

const needKey ctxKey = 3

// needFrom returns the role the endpoint that is handling this request demands ("" outside a
// request, for example in a background job).
func needFrom(ctx context.Context) string {
	n, _ := ctx.Value(needKey).(string)
	return n
}

// writers splits a connection's list of permitted writers.
func writers(opts map[string]string) []string {
	var out []string
	for _, w := range strings.Split(opts[OptWriters], ",") {
		if w = strings.TrimSpace(w); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// errRestricted is returned when a connection is limited to named people and the caller is
// not one of them.
var errRestricted = errors.New("this connection can only be changed by the people named on it; you can still view it")

// getTarget loads a connection for a request. Every handler loads its connection through it,
// so one rule covers every change: when the endpoint needs operator rights or more (a change)
// and the connection lists its writers, anyone not listed (admins excepted) is refused. Reads
// and background work are never restricted. A refusal is also marked on the request so the
// answer is a 403 with a clear message whatever the handler would have said.
func (s *Server) getTarget(ctx context.Context, id int64) (*core.Target, error) {
	t, err := s.Targets.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	need := needFrom(ctx)
	if need == "" || !auth.Allows(need, auth.RoleOperator) {
		return t, nil
	}
	list := writers(t.Options)
	sess, _ := ctx.Value(sessKey).(*auth.Session)
	if sess == nil || auth.Allows(sess.User.Role, auth.RoleAdmin) {
		return t, nil
	}
	grants := s.teamGrantCount(ctx, t.ID)
	if len(list) == 0 && grants == 0 {
		return t, nil // nobody limited this connection
	}
	for _, w := range list {
		if strings.EqualFold(w, sess.User.Username) {
			return t, nil
		}
	}
	if s.teamCanChange(ctx, sess.User.Username, t.ID) {
		return t, nil
	}
	if i, _ := ctx.Value(infoKey).(*reqInfo); i != nil {
		i.denied = errRestricted.Error()
	}
	if s.Audit != nil {
		_ = s.Audit.Record(ctx, sess.User.Username, "access.denied", "target/"+t.Name, map[string]string{"reason": "not a listed writer or team member"})
	}
	return nil, errRestricted
}

// setWriters lists who may change a connection (admin only); an empty list lifts the limit.
func (s *Server) setWriters(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, "bad id")
		return
	}
	var in struct {
		Users []string `json:"users"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Targets.Get(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var clean []string
	for _, u := range in.Users {
		if u = strings.TrimSpace(u); u != "" && !strings.ContainsAny(u, ",\n") && len(u) <= 128 {
			clean = append(clean, u)
		}
	}
	val := strings.Join(clean, ",")
	if len(val) > 2048 {
		writeErr(w, 400, "too many names")
		return
	}
	if val == "" {
		delete(t.Options, OptWriters)
	} else {
		t.Options[OptWriters] = val
	}
	if err := s.Targets.Update(r.Context(), t); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "target.writers", "target/"+t.Name, map[string]any{"users": clean})
	writeJSON(w, 200, map[string]any{"users": clean})
}
