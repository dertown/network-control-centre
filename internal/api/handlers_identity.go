package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// identitySource is one identity connection as the Identity page shows it.
type identitySource struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Vendor    string     `json:"vendor"`
	Address   string     `json:"address"`
	Enabled   bool       `json:"enabled"`
	LastPoll  *time.Time `json:"last_poll,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	Info      string     `json:"info,omitempty"`
	Users     int        `json:"users"`
	Disabled  int        `json:"disabled"`
	Groups    int        `json:"groups"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	Truncated bool       `json:"truncated,omitempty"`
	// SignIn is true when this directory's people can sign in to NCC; RedirectURI is the address an
	// OpenID Connect provider sends them back to, to be registered there.
	SignIn      bool   `json:"signin,omitempty"`
	RedirectURI string `json:"redirect_uri,omitempty"`
	// UserList and GroupList are only filled for the connection asked for with ?id=.
	UserList  []identity.User  `json:"user_list,omitempty"`
	GroupList []identity.Group `json:"group_list,omitempty"`
}

// listIdentity is the Identity page: every identity connection with its counts; with ?id=N the
// users and groups of that connection too.
func (s *Server) listIdentity(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Targets.List(r.Context(), core.CategoryIdentity)
	if err != nil {
		s.fail(w, err)
		return
	}
	want := r.URL.Query().Get("id")
	out := struct {
		Sources []identitySource `json:"sources"`
	}{Sources: []identitySource{}}
	for i := range ts {
		t := &ts[i]
		label := t.Kind
		if v, ok := catalog.ForTarget(t.Kind, t.Options); ok {
			label = v.Label
		}
		src := identitySource{ID: t.ID, Name: t.Name, Kind: t.Kind, Vendor: label, Address: t.Address, Enabled: t.Enabled,
			LastPoll: t.LastPoll, LastError: t.LastError, SignIn: sso.Enabled(t.Options)}
		if sso.IsOIDC(t.Kind) {
			src.RedirectURI = ssoRedirect(s.redirectBase(r), t.ID)
		}
		d, info, err := core.IdentityInfoFor(r.Context(), s.Store.DB, t.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if d != nil {
			src.Info, src.Users, src.Disabled, src.Groups, src.Truncated = info, len(d.Users), d.Disabled(), len(d.Groups), d.Truncated
			at := d.TakenAt
			src.ReadAt = &at
			if want != "" && want == strconv.FormatInt(t.ID, 10) {
				src.UserList, src.GroupList = d.Users, d.Groups
			}
		}
		out.Sources = append(out.Sources, src)
	}
	writeJSON(w, 200, out)
}
