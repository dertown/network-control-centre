// Package api is the NCC HTTP API and static UI server.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dertown/network-control-centre/internal/assistant"
	"github.com/dertown/network-control-centre/internal/audit"
	"github.com/dertown/network-control-centre/internal/auth"
	"github.com/dertown/network-control-centre/internal/ca"
	"github.com/dertown/network-control-centre/internal/certdeploy"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dnslog"
	"github.com/dertown/network-control-centre/internal/pki"
	"github.com/dertown/network-control-centre/internal/sso"
	"github.com/dertown/network-control-centre/internal/store"
	"github.com/dertown/network-control-centre/internal/vault"
)

// Server holds every dependency the handlers need.
type Server struct {
	Store   *store.Store
	Auth    *auth.Service
	Audit   *audit.Log
	Vault   vault.Store
	Targets *core.Targets
	Poller  *core.Poller
	Hub     *core.Hub
	Certs   *pki.Inventory
	CA      *ca.Service         // internal certificate authority; nil makes one on Store, Vault and Certs
	Deploy  *certdeploy.Service // certificate deployment to servers; nil disables it
	Traffic *core.Traffic       // per-client traffic; nil disables the Traffic page data
	DNSLog  *dnslog.Collector   // DNS query log receiver; nil when dns_log is not configured
	// SIEM forwards the audit log and network events to SIEM connections; nil makes one on
	// the server's database and vault (the API still works, nothing forwards in the background).
	SIEM *core.SIEMForwarder
	// Assistant is the AI assistant; nil makes one on the server's database and vault.
	Assistant *assistant.Service
	UI        fs.FS // built web UI; nil serves a placeholder
	Log       *slog.Logger
	// SecureCookies sets the Secure flag; true unless running plain HTTP in development.
	SecureCookies bool
	// SelfIPs lists NCC's own addresses (so Wi-Fi changes can't cut NCC off); nil reads the
	// network interfaces.
	SelfIPs func() []string
	// TrustedProxies are reverse proxies whose X-Forwarded-For is believed (see realIP).
	TrustedProxies []netip.Prefix
	// Version is reported by /api/health and /metrics.
	Version string
	// MetricsEnabled serves Prometheus metrics at /metrics; MetricsToken, when set, is the
	// bearer token scrapers must send.
	MetricsEnabled bool
	MetricsToken   string

	limiter *loginLimiter
	locks   *accountLocks
	ssoFlow sso.Flow
	caOnce  sync.Once
	aiState assistantState
}

const cookieName = "ncc_session"

type ctxKey int

const sessKey ctxKey = 1

// sessionFrom returns the signed-in session attached to the request, or nil.
func sessionFrom(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessKey).(*auth.Session)
	return s
}

// actor names who made the request for the audit log: the signed-in user, or "anonymous".
func actor(r *http.Request) string {
	if s := sessionFrom(r); s != nil {
		return s.User.Username
	}
	return "anonymous"
}

// Handler builds the HTTP handler.
func (s *Server) Handler() http.Handler {
	s.limiter = &loginLimiter{hits: map[string][]time.Time{}}
	s.locks = newAccountLocks()
	mux := http.NewServeMux()

	// public
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/ready", s.ready)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !s.MetricsEnabled {
			http.NotFound(w, r) // off unless metrics.enabled is set
			return
		}
		s.serveMetrics(w, r)
	})
	mux.HandleFunc("GET /api/setup", s.getSetup)
	mux.HandleFunc("POST /api/setup", s.postSetup)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/sso/{id}/start", s.ssoStart)
	mux.HandleFunc("GET /api/sso/{id}/callback", s.ssoCallback)
	// the internal CA's root certificates, CRLs and install guide are public by design
	mux.HandleFunc("GET /pki/ca/{file}", s.pkiFile)

	// any logged-in user
	v := func(h http.HandlerFunc) http.Handler { return s.authed(auth.RoleViewer, h) }
	o := func(h http.HandlerFunc) http.Handler { return s.authed(auth.RoleOperator, h) }
	a := func(h http.HandlerFunc) http.Handler { return s.authed(auth.RoleAdmin, h) }

	mux.Handle("GET /api/me", v(s.me))
	mux.Handle("POST /api/me/mfa/start", v(s.mfaStart))
	mux.Handle("POST /api/me/mfa/confirm", v(s.mfaConfirm))
	mux.Handle("POST /api/me/password", v(s.changePassword))
	mux.Handle("GET /api/events", v(s.events))
	mux.Handle("GET /api/drivers", v(s.listDrivers))
	mux.Handle("GET /api/catalog", v(s.listCatalog))
	mux.Handle("GET /api/about", v(s.about))

	mux.Handle("GET /api/vault/status", v(s.vaultStatus))
	mux.Handle("POST /api/vault/unseal", a(s.vaultUnseal))
	mux.Handle("POST /api/vault/seal", a(s.vaultSeal))
	mux.Handle("GET /api/vault/secrets", a(s.vaultList))
	mux.Handle("GET /api/vault/secrets/{path...}", a(s.vaultGet))
	mux.Handle("PUT /api/vault/secrets/{path...}", a(s.vaultPut))
	mux.Handle("DELETE /api/vault/secrets/{path...}", a(s.vaultDelete))
	mux.Handle("POST /api/vault/reveal", a(s.vaultReveal))

	mux.Handle("GET /api/targets", v(s.listTargets))
	mux.Handle("POST /api/targets", a(s.createTarget))
	mux.Handle("PATCH /api/targets/{id}", a(s.updateTarget))
	mux.Handle("DELETE /api/targets/{id}", a(s.deleteTarget))
	mux.Handle("PUT /api/targets/{id}/credentials", a(s.setTargetCredentials))
	mux.Handle("PUT /api/targets/{id}/writers", a(s.setWriters))
	mux.Handle("POST /api/targets/{id}/poll", o(s.pollTarget))

	mux.Handle("GET /api/devices", v(s.listDevices))
	mux.Handle("GET /api/devices/{id}/ports", v(s.devicePorts))
	mux.Handle("GET /api/clients", v(s.listClients))
	mux.Handle("GET /api/topology", v(s.topology))
	mux.Handle("PUT /api/topology/identity/{id}", o(s.setNodeIdentity))
	mux.Handle("DELETE /api/topology/identity/{id}", o(s.clearNodeIdentity))
	mux.Handle("GET /api/loops", v(s.loops))
	mux.Handle("GET /api/firewall", v(s.firewall))
	mux.Handle("POST /api/firewall/plan", v(s.planFirewall))
	mux.Handle("POST /api/firewall/apply", a(s.applyFirewall))
	mux.Handle("GET /api/traffic", v(s.traffic))
	mux.Handle("GET /api/flows", v(s.flows))
	mux.Handle("GET /api/vlans", v(s.listVLANs))
	mux.Handle("POST /api/vlans/networks", a(s.createVLAN))
	mux.Handle("POST /api/vlans/networks/delete/plan", v(s.planDeleteVLAN))
	mux.Handle("POST /api/vlans/networks/delete", a(s.deleteVLAN))
	mux.Handle("POST /api/vlans/plan", v(s.planVLANMove))
	mux.Handle("POST /api/vlans/move", a(s.moveVLANClients))
	mux.Handle("POST /api/vlans/reconnect", a(s.reconnectVLANClients))
	mux.Handle("GET /api/wifi", v(s.listWiFi))
	mux.Handle("POST /api/wifi/plan", v(s.planWiFi))
	mux.Handle("POST /api/wifi/apply", a(s.applyWiFi))
	mux.Handle("POST /api/wifi/passphrase", a(s.wifiPassphrase))
	mux.Handle("POST /api/wifi/ap/plan", v(s.planAP))
	mux.Handle("POST /api/wifi/ap/apply", a(s.applyAP))
	mux.Handle("GET /api/vms", v(s.listVMs))
	mux.Handle("POST /api/vms/power", o(s.vmPower))
	mux.Handle("POST /api/vms/settings", a(s.vmSettings))
	mux.Handle("POST /api/vms/delete", a(s.vmDelete))
	mux.Handle("GET /api/storage", v(s.listStorage))
	mux.Handle("GET /api/storage/{id}/history", v(s.storageHistory))
	mux.Handle("POST /api/storage/power", a(s.storagePower))
	mux.Handle("POST /api/storage/shares", a(s.storageCreateShare))
	mux.Handle("POST /api/storage/folders", o(s.storageCreateFolder))
	mux.Handle("POST /api/storage/snapshots", o(s.storageCreateSnapshot))
	mux.Handle("POST /api/storage/snapshots/delete", a(s.storageDeleteSnapshot))

	mux.Handle("GET /api/iot", v(s.listIoT))
	mux.Handle("POST /api/iot/devices", o(s.addIoT))
	mux.Handle("PUT /api/iot/devices", o(s.updateIoT))
	mux.Handle("DELETE /api/iot/devices/{mac}", a(s.deleteIoT))
	mux.Handle("PUT /api/iot/networks", a(s.setIoTNetworks))

	mux.Handle("GET /api/smarthome", v(s.listSmartHome))
	mux.Handle("POST /api/smarthome/plan", o(s.smartHomePlan))
	mux.Handle("POST /api/smarthome/control", o(s.smartHomeControl))
	mux.Handle("POST /api/smarthome/matter/check", a(s.matterCheck))
	mux.Handle("POST /api/smarthome/matter/pair", a(s.matterPair))

	mux.Handle("GET /api/dhcp", v(s.listDHCP))
	mux.Handle("POST /api/dhcp/release/plan", o(s.dhcpReleasePlan))
	mux.Handle("POST /api/dhcp/release", a(s.dhcpRelease))
	mux.Handle("POST /api/dhcp/renew", a(s.dhcpRenew))
	mux.Handle("POST /api/dhcp/reserve/plan", o(s.dhcpReservePlan))
	mux.Handle("POST /api/dhcp/reserve", a(s.dhcpReserve))
	mux.Handle("GET /api/hosts", v(s.listHosts))
	mux.Handle("GET /api/hosts/events", v(s.hostEvents))
	mux.Handle("POST /api/hosts/approve", o(s.approveHosts))
	mux.Handle("DELETE /api/hosts/{mac}", a(s.forgetHost))
	mux.Handle("POST /api/hosts/scan", a(s.scanSubnet))

	mux.Handle("GET /api/dns/check", v(s.dnsCheck))
	mux.Handle("POST /api/dns/recursor-fix/{id}/discover", a(s.fixDiscover))
	mux.Handle("POST /api/dns/recursor-fix/{id}/use", a(s.fixUse))
	mux.Handle("POST /api/dns/recursor-fix/{id}/plan", a(s.fixPlan))
	mux.Handle("POST /api/dns/recursor-fix/{id}/apply", a(s.fixApply))
	mux.Handle("POST /api/dns/dhcp-fix/preview", a(s.dhcpFixPreview))
	mux.Handle("POST /api/dns/dhcp-fix/apply", a(s.dhcpFixApply))
	mux.Handle("GET /api/dns/zonemap", v(s.dnsZoneMap))
	mux.Handle("POST /api/dns/zoneplan", a(s.dnsZonePlan))
	mux.Handle("DELETE /api/dns/zonemap/{id}", a(s.dnsZoneUnassign))
	mux.Handle("GET /api/dns/{server}/zones", v(s.dnsZones))
	mux.Handle("DELETE /api/dns/{server}/zones/{zone}", a(s.dnsZoneDelete))
	mux.Handle("GET /api/dns/{server}/zones/{zone}/records", v(s.dnsRecords))
	mux.Handle("POST /api/dns/{server}/zones/{zone}/changes", o(s.dnsChanges))

	mux.Handle("GET /api/assistant", v(s.assistantHome))
	mux.Handle("GET /api/assistant/picture", v(s.aiPicture))
	mux.Handle("PUT /api/assistant/providers/{kind}", a(s.aiUpdateProvider))
	mux.Handle("POST /api/assistant/providers/{kind}/signin", a(s.aiSignIn))
	mux.Handle("POST /api/assistant/providers/{kind}/paste", a(s.aiPaste))
	mux.Handle("DELETE /api/assistant/providers/{kind}/credentials", a(s.aiSignOut))
	mux.Handle("POST /api/assistant/providers/{kind}/test", a(s.aiTest))
	mux.Handle("GET /api/assistant/providers/{kind}/install", a(s.aiInstallPlan))
	mux.Handle("POST /api/assistant/providers/{kind}/install", a(s.aiInstall))
	mux.Handle("GET /api/assistant/install/{id}", a(s.aiInstallView))
	mux.Handle("GET /api/assistant/signin/{id}", a(s.aiSignInView))
	mux.Handle("POST /api/assistant/signin/{id}/input", a(s.aiSignInInput))
	mux.Handle("DELETE /api/assistant/signin/{id}", a(s.aiSignInCancel))
	mux.Handle("POST /api/assistant/plans", o(s.aiMakePlan))
	mux.Handle("GET /api/assistant/plans/{id}", v(s.aiPlan))
	mux.Handle("POST /api/assistant/plans/{id}/discard", o(s.aiDiscard))
	mux.Handle("POST /api/assistant/plans/{id}/chat", o(s.aiChat))
	mux.Handle("POST /api/assistant/plans/{id}/deploy", a(s.aiDeploy))

	mux.Handle("GET /api/certs", v(s.listCerts))
	mux.Handle("POST /api/certs", a(s.importCert))
	mux.Handle("GET /api/certs/{id}/pem", v(s.certPEM))
	mux.Handle("DELETE /api/certs/{id}", a(s.deleteCert))
	mux.Handle("PUT /api/certs/{id}/chain", a(s.setCertChain))

	mux.Handle("GET /api/ca", v(s.listCAs))
	mux.Handle("POST /api/ca", a(s.createCA))
	mux.Handle("PATCH /api/ca/{id}", a(s.updateCA))
	mux.Handle("DELETE /api/ca/{id}", a(s.deleteCA))
	mux.Handle("POST /api/ca/{id}/intermediate", a(s.createIntermediate))
	mux.Handle("GET /api/ca/{id}/install", v(s.caInstall))
	mux.Handle("GET /api/ca/issued", v(s.listIssued))
	mux.Handle("POST /api/ca/issue", a(s.issueCert))
	mux.Handle("POST /api/ca/issued/{id}/renew", a(s.renewIssued))
	mux.Handle("POST /api/ca/issued/{id}/revoke", a(s.revokeIssued))
	mux.Handle("GET /api/ca/suggestions", v(s.caSuggestions))

	mux.Handle("GET /api/certdeploy/kinds", v(s.deployKinds))
	mux.Handle("GET /api/certdeploy/targets", v(s.deployTargets))
	mux.Handle("POST /api/certdeploy/targets", a(s.createDeployTarget))
	mux.Handle("PATCH /api/certdeploy/targets/{id}", a(s.updateDeployTarget))
	mux.Handle("DELETE /api/certdeploy/targets/{id}", a(s.deleteDeployTarget))
	mux.Handle("GET /api/certdeploy/targets/{id}/served", v(s.deployServed))
	mux.Handle("POST /api/certdeploy/plan", a(s.deployPlan))
	mux.Handle("POST /api/certdeploy/deploy", a(s.deployRun))
	mux.Handle("GET /api/certdeploy/deployments", v(s.deployHistory))
	mux.Handle("GET /api/certdeploy/deployments/{id}", v(s.deployment))

	mux.Handle("GET /api/identity", a(s.listIdentity))
	mux.Handle("GET /api/siem", a(s.listSIEM))
	mux.Handle("POST /api/siem/{id}/test", a(s.siemTest))

	mux.Handle("GET /api/audit", a(s.listAudit))
	mux.Handle("GET /api/audit/verify", a(s.verifyAudit))
	mux.Handle("GET /api/audit/export", a(s.exportAudit))
	mux.Handle("GET /api/users", a(s.listUsers))
	mux.Handle("POST /api/users", a(s.createUser))
	mux.Handle("GET /api/tokens", a(s.listTokens))
	mux.Handle("POST /api/tokens", a(s.createToken))
	mux.Handle("DELETE /api/tokens/{id}", a(s.deleteToken))
	mux.Handle("GET /api/teams", a(s.listTeams))
	mux.Handle("POST /api/teams", a(s.createTeam))
	mux.Handle("DELETE /api/teams/{id}", a(s.deleteTeam))
	mux.Handle("PUT /api/teams/{id}/members", a(s.setTeamMembers))
	mux.Handle("PUT /api/teams/{id}/grants", a(s.setTeamGrants))
	mux.Handle("PUT /api/users/{id}/password", a(s.resetPassword))
	mux.Handle("DELETE /api/users/{id}", a(s.deleteUser))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, 404, "no such endpoint") })
	mux.Handle("/", s.static())
	return s.observe(s.secHeaders(withGzip(mux)))
}

// secHeaders adds browser security headers (no sniffing, no framing, strict content policy, no referrer) to every
// response, and HSTS when served over TLS.
func (s *Server) secHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// authed checks the session cookie, the role and (for writes) the CSRF header.
func (s *Server) authed(role string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sess *auth.Session
		if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			// API token: sent explicitly, so it needs no CSRF header, but it can never manage
			// accounts, tokens or its own credentials.
			if p := r.URL.Path; strings.HasPrefix(p, "/api/users") || strings.HasPrefix(p, "/api/tokens") || strings.HasPrefix(p, "/api/teams") || strings.HasPrefix(p, "/api/me") {
				writeErr(w, 403, "an API token cannot manage accounts, tokens or sign-in settings")
				return
			}
			t, err := s.Auth.LookupToken(r.Context(), strings.TrimSpace(bearer))
			if err != nil {
				writeErr(w, 401, "invalid, expired or revoked API token")
				return
			}
			sess = &auth.Session{User: auth.User{Username: "token:" + t.Name, Role: t.Role, Source: "token"}, Token: true}
		} else {
			c, err := r.Cookie(cookieName)
			if err != nil {
				writeErr(w, 401, "log in first")
				return
			}
			sess, err = s.Auth.Lookup(r.Context(), c.Value)
			if err != nil {
				writeErr(w, 401, "session expired")
				return
			}
		}
		if !sess.Token && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if got := r.Header.Get("X-CSRF-Token"); got == "" || got != sess.CSRF {
				writeErr(w, 403, "missing or wrong CSRF token")
				return
			}
		}
		if !auth.Allows(sess.User.Role, role) {
			writeErr(w, 403, "your role ("+sess.User.Role+") cannot do this; needs "+role)
			return
		}
		if i := infoFrom(r); i != nil {
			i.user = sess.User.Username
		}
		ctx := context.WithValue(r.Context(), sessKey, sess)
		ctx = context.WithValue(ctx, needKey, role)
		h(w, r.WithContext(ctx))
	})
}

// static serves the built web UI. Known files are served directly (hashed assets are cached for a year),
// a missing asset is a 404, and any other path gets index.html so client-side routes work.
// Without a built UI it serves a short page explaining how to build it.
func (s *Server) static() http.Handler {
	if s.UI == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>NCC</title><p>The web UI was not built into this binary. Run <code>make web</code> then rebuild.</p>`))
		})
	}
	files := http.FileServer(http.FS(s.UI))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if _, err := fs.Stat(s.UI, p); err == nil {
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		// a missing build file is a 404, never the app page: a tab opened before an upgrade asks
		// for the old build's page code, and answering with HTML would fail as a broken module
		// instead of a plain miss the browser can recover from (see App.tsx)
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		// single-page app: unknown paths get index.html
		b, err := fs.ReadFile(s.UI, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	})
}

// ---- helpers ----

// writeJSON writes v as a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr writes {"error": msg} with the given status code.
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// readJSON decodes the request body (at most 1 MiB, no unknown fields) into v. On bad input it writes a
// 400 and returns false.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, "bad JSON: "+err.Error())
		return false
	}
	return true
}

// errCode maps well-known errors to HTTP codes.
func (s *Server) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vault.ErrSealed):
		writeErr(w, 423, "the vault is sealed; unseal it first")
	case errors.Is(err, vault.ErrNotFound), errors.Is(err, core.ErrNoTarget):
		writeErr(w, 404, err.Error())
	default:
		s.Log.Warn("request failed", "err", err)
		writeErr(w, 502, err.Error())
	}
}

// ---- login rate limiting: 10 attempts per IP per 5 minutes ----

type loginLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// allow reports whether ip may attempt a login: at most 10 attempts per 5 minutes. A refused attempt is
// not counted, and stale addresses are pruned so the map stays bounded.
func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-5 * time.Minute)
	keep := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 10 {
		l.hits[ip] = keep
		return false
	}
	l.hits[ip] = append(keep, time.Now())
	if len(l.hits) > 10000 { // forget addresses with no recent attempts, so the map can't grow without bound
		for k, ts := range l.hits {
			if len(ts) == 0 || ts[len(ts)-1].Before(cut) {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// clientIP is the client's address, through trusted reverse proxies (see realIP).
func clientIP(r *http.Request) string {
	if i := infoFrom(r); i != nil && i.ip != "" {
		return i.ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// accountLocks locks a sign-in name after repeated failures from anywhere, so a spread-out
// guessing attack (many addresses, one account) is stopped as well as a single noisy one. It
// counts failures per name, whether or not the account exists, so the answer never reveals
// which names are real. A success clears the count; a locked name is refused until it expires.
type accountLocks struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	now   func() time.Time
}

const (
	lockAfter  = 8
	lockWindow = 15 * time.Minute
)

func newAccountLocks() *accountLocks {
	return &accountLocks{fails: map[string][]time.Time{}, now: time.Now}
}

func (a *accountLocks) recent(name string) []time.Time {
	cut := a.now().Add(-lockWindow)
	keep := a.fails[name][:0]
	for _, t := range a.fails[name] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(a.fails, name)
		return nil
	}
	a.fails[name] = keep
	return keep
}

// locked reports whether name is locked now.
func (a *accountLocks) locked(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.recent(strings.ToLower(name))) >= lockAfter
}

// fail records a failed sign-in and reports whether it just locked the name.
func (a *accountLocks) fail(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	name = strings.ToLower(name)
	n := len(a.recent(name))
	if n >= lockAfter {
		return false
	}
	a.fails[name] = append(a.fails[name], a.now())
	if len(a.fails) > 10000 {
		for k := range a.fails {
			a.recent(k)
		}
	}
	return n+1 >= lockAfter
}

// ok clears the failures for name after a good sign-in.
func (a *accountLocks) ok(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.fails, strings.ToLower(name))
}
