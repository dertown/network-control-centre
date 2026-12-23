package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/dertown/network-control-centre/internal/auth"
	"github.com/dertown/network-control-centre/internal/catalog"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/identity"
	"github.com/dertown/network-control-centre/internal/sso"
)

// errNoRole is a valid sign-in by a person no group maps to a role.
var errNoRole = errors.New("you signed in, but your account is not in a group that may use NCC; ask an admin")

// ssoTargets lists the enabled identity connections that let their people sign in to NCC.
func (s *Server) ssoTargets(ctx context.Context) []core.Target {
	ts, err := s.Targets.List(ctx, core.CategoryIdentity)
	if err != nil {
		return nil
	}
	var out []core.Target
	for _, t := range ts {
		if t.Enabled && sso.Enabled(t.Options) {
			out = append(out, t)
		}
	}
	return out
}

// ssoChoice is a sign-in button on the login page.
type ssoChoice struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Vendor string `json:"vendor"`
}

// ssoLogin describes how people can sign in besides NCC's own accounts: the providers with a
// sign-in page of their own, and whether a directory checks passwords typed into NCC.
func (s *Server) ssoLogin(ctx context.Context) (choices []ssoChoice, directory bool) {
	choices = []ssoChoice{}
	for _, t := range s.ssoTargets(ctx) {
		if sso.IsOIDC(t.Kind) {
			label := t.Kind
			if v, ok := catalog.ForTarget(t.Kind, t.Options); ok {
				label = v.Label
			}
			choices = append(choices, ssoChoice{ID: t.ID, Name: t.Name, Vendor: label})
			continue
		}
		if p, err := identity.Get(t.Kind); err == nil {
			if _, ok := p.(identity.Authenticator); ok {
				directory = true
			}
		}
	}
	return choices, directory
}

// redirectBase is the address people reach NCC at, as the provider will send them back to it.
func (s *Server) redirectBase(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || s.SecureCookies || (len(s.TrustedProxies) > 0 && r.Header.Get("X-Forwarded-Proto") == "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// ssoRedirect is the address a connection's provider sends people back to; register it there.
func ssoRedirect(base string, id int64) string {
	return base + "/api/sso/" + strconv.FormatInt(id, 10) + "/callback"
}

func (s *Server) warn(msg string, args ...any) {
	if s.Log != nil {
		s.Log.LogAttrs(context.Background(), slog.LevelWarn, msg, slogArgs(args)...)
	}
}

func slogArgs(args []any) []slog.Attr {
	var out []slog.Attr
	for i := 0; i+1 < len(args); i += 2 {
		if k, ok := args[i].(string); ok {
			out = append(out, slog.Any(k, args[i+1]))
		}
	}
	return out
}

// externalUser maps the person's groups to a role and records the account.
func (s *Server) externalUser(ctx context.Context, t *core.Target, acct *identity.Account) (*auth.User, error) {
	role := sso.MappingFrom(t.Options).Role(acct.Groups)
	if role == "" {
		return nil, errNoRole
	}
	return s.Auth.UpsertExternal(ctx, "target:"+strconv.FormatInt(t.ID, 10), acct.Name, acct.Email, role)
}

// directoryLogin checks a name and password against the LDAP directories that let their people
// sign in. It returns nil, nil when none knows the person.
func (s *Server) directoryLogin(ctx context.Context, username, password string) (*auth.User, string, error) {
	for _, t := range s.ssoTargets(ctx) {
		prov, err := identity.Get(t.Kind)
		if err != nil {
			continue
		}
		a, ok := prov.(identity.Authenticator)
		if !ok {
			continue
		}
		creds, err := s.Vault.Get(ctx, t.SecretPath)
		if err != nil {
			s.warn("directory sign-in skipped: the vault would not give the credentials", "target", t.Name, "error", err.Error())
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		acct, err := a.Authenticate(cctx, core.IdentityTarget(&t), creds, username, password)
		cancel()
		if errors.Is(err, identity.ErrRejected) {
			continue
		}
		if err != nil {
			s.warn("directory sign-in failed", "target", t.Name, "error", err.Error())
			continue
		}
		u, err := s.externalUser(ctx, &t, acct)
		return u, t.Name, err
	}
	return nil, "", nil
}

// ssoStart sends the person to the provider's sign-in page.
func (s *Server) ssoStart(w http.ResponseWriter, r *http.Request) {
	t, ok := s.ssoTarget(w, r)
	if !ok {
		return
	}
	if !s.limiter.allow(clientIP(r)) {
		s.ssoFail(w, r, "too many sign-in attempts; wait a few minutes")
		return
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		s.ssoFail(w, r, "NCC's vault is sealed, so provider sign-in is not available yet; sign in with an NCC account")
		return
	}
	next, err := s.ssoFlow.Begin(r.Context(), core.IdentityTarget(t), creds, ssoRedirect(s.redirectBase(r), t.ID))
	if err != nil {
		s.ssoFail(w, r, err.Error())
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// ssoCallback is where the provider sends the person back: it checks the sign-in, maps groups
// to a role and starts the session.
func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	t, ok := s.ssoTarget(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		msg := "the provider refused the sign-in: " + e
		if d := q.Get("error_description"); d != "" {
			msg += " (" + d + ")"
		}
		_ = s.Audit.Record(r.Context(), "anonymous", "login.failed", "ncc", map[string]string{"ip": clientIP(r), "via": t.Name})
		s.ssoFail(w, r, msg)
		return
	}
	creds, err := s.Vault.Get(r.Context(), t.SecretPath)
	if err != nil {
		s.ssoFail(w, r, "NCC's vault is sealed; sign in with an NCC account")
		return
	}
	acct, err := s.ssoFlow.Finish(r.Context(), core.IdentityTarget(t), creds, q.Get("state"), q.Get("code"))
	if err != nil {
		_ = s.Audit.Record(r.Context(), "anonymous", "login.failed", "ncc", map[string]string{"ip": clientIP(r), "via": t.Name})
		s.ssoFail(w, r, err.Error())
		return
	}
	u, err := s.externalUser(r.Context(), t, acct)
	if err != nil {
		who := acct.Name
		_ = s.Audit.Record(r.Context(), who, "login.denied", "ncc", map[string]string{"ip": clientIP(r), "via": t.Name})
		if errors.Is(err, auth.ErrNameTaken) {
			err = errors.New("an NCC account named " + who + " already exists; ask an admin")
		}
		s.ssoFail(w, r, err.Error())
		return
	}
	tok, _, err := s.Auth.StartSession(r.Context(), u)
	if err != nil {
		s.ssoFail(w, r, "could not start the session")
		return
	}
	s.setCookie(w, tok, int(s.Auth.SessionTTL/time.Second))
	_ = s.Audit.Record(r.Context(), u.Username, "login", "ncc", map[string]string{"ip": clientIP(r), "via": t.Name, "role": u.Role})
	http.Redirect(w, r, "/", http.StatusFound)
}

// ssoTarget loads the connection named in the path when it lets people sign in; it writes the error itself.
func (s *Server) ssoTarget(w http.ResponseWriter, r *http.Request) (*core.Target, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		var t *core.Target
		if t, err = s.Targets.Get(r.Context(), id); err == nil && t.Category == core.CategoryIdentity && t.Enabled && sso.Enabled(t.Options) && sso.IsOIDC(t.Kind) {
			return t, true
		}
	}
	s.ssoFail(w, r, "that sign-in is not available")
	return nil, false
}

// ssoFail sends the person back to the login page with a message.
func (s *Server) ssoFail(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/?sso_error="+url.QueryEscape(msg), http.StatusFound)
}
