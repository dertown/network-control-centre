package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/dertown/network-control-centre/internal/auth"
)

// Teams are named groups of people (NCC user names, or token:<name> for API tokens) with a
// role on chosen connections. They sit on top of the global role, which stays the ceiling:
// a team grant can let an operator change one connection that is otherwise limited, but never
// lifts anyone above their own role. A connection counts as limited once it has a writer
// list or any team grant; then only admins, listed writers and members of a team with an
// operator (or admin) grant on it can change it. A viewer grant records read-only intent and
// changes nothing by itself.

// teamGrantCount is how many teams hold a grant on the connection (0 on any error, which
// leaves the connection as open as the writer list alone makes it).
func (s *Server) teamGrantCount(ctx context.Context, targetID int64) int {
	var n int
	_ = s.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_grants WHERE target_id = ?`, targetID).Scan(&n)
	return n
}

// teamCanChange reports whether the user belongs to a team with an operator or admin grant on the connection.
func (s *Server) teamCanChange(ctx context.Context, username string, targetID int64) bool {
	var n int
	_ = s.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_members m JOIN team_grants g ON g.team_id = m.team_id
		WHERE m.username = ? AND g.target_id = ? AND g.role IN ('operator','admin')`, username, targetID).Scan(&n)
	return n > 0
}

type teamGrant struct {
	TargetID int64  `json:"target_id"`
	Role     string `json:"role"`
}

type teamOut struct {
	ID      int64       `json:"id"`
	Name    string      `json:"name"`
	Members []string    `json:"members"`
	Grants  []teamGrant `json:"grants"`
}

// listTeams returns every team with its members and grants (admin only).
func (s *Server) listTeams(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT id, name FROM teams ORDER BY name`)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []teamOut{}
	byID := map[int64]int{}
	for rows.Next() {
		var t teamOut
		if err := rows.Scan(&t.ID, &t.Name); err != nil {
			rows.Close()
			s.fail(w, err)
			return
		}
		t.Members, t.Grants = []string{}, []teamGrant{}
		byID[t.ID] = len(out)
		out = append(out, t)
	}
	rows.Close()
	mrows, err := s.Store.DB.QueryContext(ctx, `SELECT team_id, username FROM team_members ORDER BY username`)
	if err != nil {
		s.fail(w, err)
		return
	}
	for mrows.Next() {
		var id int64
		var u string
		if mrows.Scan(&id, &u) == nil {
			if i, ok := byID[id]; ok {
				out[i].Members = append(out[i].Members, u)
			}
		}
	}
	mrows.Close()
	grows, err := s.Store.DB.QueryContext(ctx, `SELECT team_id, target_id, role FROM team_grants ORDER BY target_id`)
	if err != nil {
		s.fail(w, err)
		return
	}
	for grows.Next() {
		var id int64
		var g teamGrant
		if grows.Scan(&id, &g.TargetID, &g.Role) == nil {
			if i, ok := byID[id]; ok {
				out[i].Grants = append(out[i].Grants, g)
			}
		}
	}
	grows.Close()
	writeJSON(w, 200, out)
}

// createTeam adds an empty team (admin only).
func (s *Server) createTeam(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 64 {
		writeErr(w, 400, "give the team a name of 1 to 64 characters")
		return
	}
	res, err := s.Store.DB.ExecContext(r.Context(), `INSERT INTO teams (name) VALUES (?)`, name)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeErr(w, 409, "a team with that name already exists")
			return
		}
		s.fail(w, err)
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Audit.Record(r.Context(), actor(r), "team.create", "team/"+name, nil)
	writeJSON(w, 201, teamOut{ID: id, Name: name, Members: []string{}, Grants: []teamGrant{}})
}

func (s *Server) teamName(r *http.Request, id int64) (string, bool) {
	var name string
	err := s.Store.DB.QueryRowContext(r.Context(), `SELECT name FROM teams WHERE id = ?`, id).Scan(&name)
	return name, err == nil
}

func teamID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad team id")
		return 0, false
	}
	return id, true
}

// deleteTeam removes a team; its members and grants go with it (admin only).
func (s *Server) deleteTeam(w http.ResponseWriter, r *http.Request) {
	id, ok := teamID(w, r)
	if !ok {
		return
	}
	name, found := s.teamName(r, id)
	if !found {
		writeErr(w, 404, "no such team")
		return
	}
	if _, err := s.Store.DB.ExecContext(r.Context(), `DELETE FROM teams WHERE id = ?`, id); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "team.delete", "team/"+name, nil)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// setTeamMembers replaces a team's members (admin only).
func (s *Server) setTeamMembers(w http.ResponseWriter, r *http.Request) {
	id, ok := teamID(w, r)
	if !ok {
		return
	}
	var in struct {
		Users []string `json:"users"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name, found := s.teamName(r, id)
	if !found {
		writeErr(w, 404, "no such team")
		return
	}
	var clean []string
	seen := map[string]bool{}
	for _, u := range in.Users {
		u = strings.TrimSpace(u)
		if u == "" || len(u) > 128 || seen[strings.ToLower(u)] {
			continue
		}
		seen[strings.ToLower(u)] = true
		clean = append(clean, u)
	}
	tx, err := s.Store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.Context(), `DELETE FROM team_members WHERE team_id = ?`, id); err != nil {
		s.fail(w, err)
		return
	}
	for _, u := range clean {
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO team_members (team_id, username) VALUES (?,?)`, id, u); err != nil {
			s.fail(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "team.members", "team/"+name, map[string]any{"users": clean})
	writeJSON(w, 200, map[string]any{"users": clean})
}

// setTeamGrants replaces a team's per-connection roles (admin only). A role is viewer or operator.
func (s *Server) setTeamGrants(w http.ResponseWriter, r *http.Request) {
	id, ok := teamID(w, r)
	if !ok {
		return
	}
	var in struct {
		Grants []teamGrant `json:"grants"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name, found := s.teamName(r, id)
	if !found {
		writeErr(w, 404, "no such team")
		return
	}
	for _, g := range in.Grants {
		if g.Role != auth.RoleViewer && g.Role != auth.RoleOperator {
			writeErr(w, 400, "a team's role on a connection is viewer or operator")
			return
		}
		if _, err := s.Targets.Get(r.Context(), g.TargetID); err != nil {
			writeErr(w, 400, "unknown connection "+strconv.FormatInt(g.TargetID, 10))
			return
		}
	}
	tx, err := s.Store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.Context(), `DELETE FROM team_grants WHERE team_id = ?`, id); err != nil {
		s.fail(w, err)
		return
	}
	for _, g := range in.Grants {
		if _, err := tx.ExecContext(r.Context(), `INSERT OR REPLACE INTO team_grants (team_id, target_id, role) VALUES (?,?,?)`, id, g.TargetID, g.Role); err != nil {
			s.fail(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "team.grants", "team/"+name, map[string]any{"grants": in.Grants})
	writeJSON(w, 200, map[string]any{"grants": in.Grants})
}
