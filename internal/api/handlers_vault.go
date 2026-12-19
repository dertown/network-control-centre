package api

import (
	"net/http"
	"strings"

	"github.com/dertown/network-control-centre/internal/ca"

	"github.com/dertown/network-control-centre/internal/vault"
)

// vaultStatus reports whether the vault is initialised and unsealed.
func (s *Server) vaultStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Vault.Status(r.Context()))
}

// vaultUnseal unseals the vault with the passphrase (for backends NCC unseals itself), audits success and failure,
// and starts a poll of all targets now that credentials are readable.
func (s *Server) vaultUnseal(w http.ResponseWriter, r *http.Request) {
	u, ok := s.Vault.(vault.Unsealer)
	if !ok {
		writeErr(w, 400, "this vault backend is not unsealed through NCC")
		return
	}
	var in struct {
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := u.Unseal(r.Context(), in.Passphrase); err != nil {
		_ = s.Audit.Record(r.Context(), actor(r), "vault.unseal.failed", "vault", nil)
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "vault.unseal", "vault", nil)
	go s.Poller.PollAll(s.bg())
	writeJSON(w, 200, s.Vault.Status(r.Context()))
}

// vaultSeal seals the vault again, so secrets are unreadable until the next unseal, and audits it.
func (s *Server) vaultSeal(w http.ResponseWriter, r *http.Request) {
	u, ok := s.Vault.(vault.Unsealer)
	if !ok {
		writeErr(w, 400, "this vault backend is not sealed through NCC")
		return
	}
	u.Seal()
	_ = s.Audit.Record(r.Context(), actor(r), "vault.seal", "vault", nil)
	writeJSON(w, 200, s.Vault.Status(r.Context()))
}

// vaultList lists secret paths under the optional ?prefix=. Only paths are returned, never values.
func (s *Server) vaultList(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Vault.List(r.Context(), r.URL.Query().Get("prefix"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if ps == nil {
		ps = []string{}
	}
	writeJSON(w, 200, ps)
}

// vaultGet returns the keys of a secret with values hidden.
func (s *Server) vaultGet(w http.ResponseWriter, r *http.Request) {
	sec, err := s.Vault.Get(r.Context(), r.PathValue("path"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"path": r.PathValue("path"), "values": vault.Redact(sec)})
}

// caKeyPath reports (and refuses) a path holding an internal CA's private key: those keys
// never leave NCC, and replacing or deleting one would break the CA.
func (s *Server) caKeyPath(w http.ResponseWriter, r *http.Request, path, what string) bool {
	p, err := vault.CleanPath(path)
	if err != nil || !strings.HasPrefix(p+"/", ca.SecretPrefix) {
		return false
	}
	_ = s.Audit.Record(r.Context(), actor(r), "vault."+what+".refused", "secret/"+p, map[string]string{"why": "internal CA private key"})
	writeErr(w, 403, "this is an internal CA private key; NCC never reveals, replaces or deletes it here (delete the CA on the Certificate Authority page instead)")
	return true
}

// vaultReveal returns secret values; every call is audited.
func (s *Server) vaultReveal(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path string `json:"path"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if s.caKeyPath(w, r, in.Path, "reveal") {
		return
	}
	sec, err := s.Vault.Get(r.Context(), in.Path)
	if err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "vault.reveal", "secret/"+in.Path, nil)
	writeJSON(w, 200, map[string]any{"path": in.Path, "values": sec})
}

// vaultPut stores a secret at the path in the URL and returns its new version. CA key paths are refused, and the
// audit record lists key names but never values.
func (s *Server) vaultPut(w http.ResponseWriter, r *http.Request) {
	if s.caKeyPath(w, r, r.PathValue("path"), "put") {
		return
	}
	var in vault.Secret
	if !readJSON(w, r, &in) {
		return
	}
	v, err := s.Vault.Put(r.Context(), r.PathValue("path"), in)
	if err != nil {
		s.fail(w, err)
		return
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	_ = s.Audit.Record(r.Context(), actor(r), "vault.put", "secret/"+r.PathValue("path"), map[string]any{"keys": keys, "version": v})
	writeJSON(w, 200, map[string]int{"version": v})
}

// vaultDelete deletes the secret at the path in the URL and audits it. CA key paths are refused.
func (s *Server) vaultDelete(w http.ResponseWriter, r *http.Request) {
	if s.caKeyPath(w, r, r.PathValue("path"), "delete") {
		return
	}
	if err := s.Vault.Delete(r.Context(), r.PathValue("path")); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "vault.delete", "secret/"+r.PathValue("path"), nil)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
