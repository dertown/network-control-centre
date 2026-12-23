package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dertown/network-control-centre/internal/assistant"
	"github.com/dertown/network-control-centre/internal/core"
	"github.com/dertown/network-control-centre/internal/dns"
	"github.com/dertown/network-control-centre/internal/dnscheck"
	"github.com/dertown/network-control-centre/internal/dnszones"
	"github.com/dertown/network-control-centre/internal/drivers"
	"github.com/dertown/network-control-centre/internal/fwplan"
	"github.com/dertown/network-control-centre/internal/inventory"
	"github.com/dertown/network-control-centre/internal/vault"
)

// AI assistant: providers (signed in with the person's own subscriptions), plans made from the
// whole network, and deploying the steps a person picked.

type assistantState struct {
	once      sync.Once
	signIns   *assistant.SignIns
	installs  *assistant.Installs
	deploying sync.Mutex
	busy      bool
	// planMu keeps a conversation from saving a revised plan over one that is being deployed,
	// and a deploy from starting on steps a conversation has just replaced.
	planMu sync.Mutex
}

// ai returns the assistant service, built on first use (with its sign-in and install trackers)
// and its database tables created.
func (s *Server) ai() *assistant.Service {
	s.aiState.once.Do(func() {
		if s.Assistant == nil {
			s.Assistant = &assistant.Service{DB: s.Store.DB, Vault: s.Vault}
		}
		if err := assistant.Migrate(s.Store.DB); err != nil {
			s.Log.Error("assistant tables", "err", err)
		}
		s.aiState.signIns = &assistant.SignIns{Service: s.Assistant}
		s.aiState.installs = &assistant.Installs{Service: s.Assistant}
	})
	return s.Assistant
}

type aiProviderView struct {
	*assistant.Kind
	assistant.Settings
	Installed bool   `json:"installed"`
	Connected bool   `json:"connected"`
	Problem   string `json:"problem,omitempty"`
	// Path is where the tool was found; NCCVersion is the version NCC installed itself.
	Path       string `json:"path,omitempty"`
	NCCVersion string `json:"ncc_version,omitempty"`
	CanInstall bool   `json:"can_install"`
}

// aiProviders lists every AI provider kind with its saved settings, whether its program is
// installed (HTTP providers need none) and where it was found.
func (s *Server) aiProviders(ctx context.Context) ([]aiProviderView, error) {
	svc := s.ai()
	sts, err := svc.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out := []aiProviderView{}
	for i, k := range assistant.Kinds {
		v := aiProviderView{Kind: k, Settings: sts[i], Installed: true}
		if !k.HTTP {
			if p, err := svc.BinaryPath(k, sts[i]); err != nil {
				v.Installed, v.Problem = false, err.Error()
			} else {
				v.Path = p
			}
			v.NCCVersion = svc.InstalledVersion(k)
			v.CanInstall = svc.CanInstall(k)
		}
		c, err := svc.Connected(ctx, k)
		if err != nil && !errors.Is(err, vault.ErrSealed) {
			return nil, err
		}
		v.Connected = c
		out = append(out, v)
	}
	return out, nil
}

// assistantHome returns what the Assistant page opens with: the providers and the latest plans.
func (s *Server) assistantHome(w http.ResponseWriter, r *http.Request) {
	ps, err := s.aiProviders(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	plans, err := s.ai().Plans(r.Context(), 10)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"providers": ps, "plans": plans})
}

// aiKind finds the provider kind named in the path; it writes the 404 itself and returns nil
// when there is none.
func (s *Server) aiKind(w http.ResponseWriter, r *http.Request) *assistant.Kind {
	k, err := assistant.KindByID(r.PathValue("kind"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return nil
	}
	return k
}

// aiUpdateProvider changes a provider's settings (enabled, model, program path, address); only
// the fields sent are changed.
func (s *Server) aiUpdateProvider(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	var in struct {
		Enabled *bool   `json:"enabled"`
		Model   *string `json:"model"`
		Binary  *string `json:"binary"`
		Address *string `json:"address"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	st, err := s.ai().Get(r.Context(), k.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if in.Enabled != nil {
		st.Enabled = *in.Enabled
	}
	if in.Model != nil {
		st.Model = strings.TrimSpace(*in.Model)
	}
	if in.Binary != nil {
		b := strings.TrimSpace(*in.Binary)
		if strings.ContainsAny(b, " \t\n;|&$`") {
			writeErr(w, 400, "give the path to the tool, without arguments")
			return
		}
		st.Binary = b
	}
	if in.Address != nil {
		a := strings.TrimSpace(*in.Address)
		if a != "" && !strings.HasPrefix(a, "http://") && !strings.HasPrefix(a, "https://") {
			writeErr(w, 400, "the address must start with http:// or https://")
			return
		}
		st.Address = a
	}
	if err := s.ai().Save(r.Context(), st); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.provider", "ai/"+k.ID,
		map[string]any{"enabled": st.Enabled, "model": st.Model, "binary": st.Binary, "address": st.Address})
	writeJSON(w, 200, st)
}

// aiSignIn starts a sign-in for a provider's program and returns its view; a sealed vault is
// reported as such and a sign-in already running as a conflict.
func (s *Server) aiSignIn(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	s.ai()
	v, err := s.aiState.signIns.Start(k.ID)
	if err != nil {
		if errors.Is(err, vault.ErrSealed) {
			s.fail(w, err)
			return
		}
		writeErr(w, 409, err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.signin", "ai/"+k.ID, map[string]any{"started": true})
	writeJSON(w, 200, v)
}

// aiSignInView returns the current output and state of a sign-in.
func (s *Server) aiSignInView(w http.ResponseWriter, r *http.Request) {
	s.ai()
	v, err := s.aiState.signIns.View(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, v)
}

// aiSignInInput sends text (such as a code the person pasted) to a running sign-in.
func (s *Server) aiSignInInput(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text string `json:"text"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	s.ai()
	v, err := s.aiState.signIns.Input(r.PathValue("id"), in.Text)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, v)
}

// aiSignInCancel stops a running sign-in.
func (s *Server) aiSignInCancel(w http.ResponseWriter, r *http.Request) {
	s.ai()
	s.aiState.signIns.Cancel(r.PathValue("id"))
	w.WriteHeader(204)
}

// aiInstallPlan shows exactly what installing a provider's tool will do.
func (s *Server) aiInstallPlan(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	p, err := s.ai().PlanInstall(k.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, p)
}

// aiInstall installs (or updates) a provider's tool in NCC's own folder, once the person has
// seen the plan and confirmed it.
func (s *Server) aiInstall(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Confirm {
		writeErr(w, 400, "confirm the install first")
		return
	}
	plan, err := s.ai().PlanInstall(k.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.aiState.installs.Start(k.ID)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.install", "ai/"+k.ID, map[string]any{
		"package": plan.Package, "location": plan.Location, "node": plan.Node,
		"download_node": plan.DownloadNode, "previous": plan.Installed, "install": v.ID})
	writeJSON(w, 200, v)
}

// aiInstallView returns the progress of a provider install.
func (s *Server) aiInstallView(w http.ResponseWriter, r *http.Request) {
	s.ai()
	v, err := s.aiState.installs.View(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, v)
}

// aiPaste saves a credential the person pasted for a provider, into the vault.
func (s *Server) aiPaste(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	var in struct {
		Value string `json:"value"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.ai().SavePasted(r.Context(), k, in.Value); err != nil {
		if errors.Is(err, vault.ErrSealed) {
			s.fail(w, err)
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.signin", "ai/"+k.ID, map[string]any{"pasted": true})
	writeJSON(w, 200, map[string]bool{"connected": true})
}

// aiSignOut removes a provider's saved sign-in and records it in the audit log.
func (s *Server) aiSignOut(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	if err := s.ai().SignOut(r.Context(), k); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.signout", "ai/"+k.ID, nil)
	w.WriteHeader(204)
}

// aiTest asks the provider a trivial question to prove it works, and reports the answer and
// how long it took (or the error) without failing the request.
func (s *Server) aiTest(w http.ResponseWriter, r *http.Request) {
	k := s.aiKind(w, r)
	if k == nil {
		return
	}
	start := time.Now()
	ans, err := s.ai().Ask(r.Context(), k.ID, "Reply with the single word OK.")
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if len(ans) > 200 {
		ans = ans[:200] + "…"
	}
	writeJSON(w, 200, map[string]any{"ok": true, "answer": ans, "seconds": time.Since(start).Seconds()})
}

// picture gathers the whole network for the assistant.
func (s *Server) picture(ctx context.Context) (*assistant.Picture, error) {
	ts, err := s.Targets.List(ctx, core.CategoryDevice)
	if err != nil {
		return nil, err
	}
	snaps, err := core.LatestSnapshots(ctx, s.Store.DB)
	if err != nil {
		return nil, err
	}
	in := assistant.Inputs{DNSFixes: s.dnsFixes(ctx)}
	for _, t := range ts {
		if !t.Enabled {
			continue
		}
		ri := assistant.RouterInput{ID: t.ID, Name: t.Name}
		if d, err := drivers.Get(t.Kind); err == nil {
			_, ri.CanChange = d.(drivers.NetworkWriter)
			_, ri.CanSetDomain = d.(drivers.NetworkDomainSetter)
			_, canRules := d.(drivers.FirewallWriter)
			_, canZone := d.(drivers.NetworkZoneSetter)
			ri.CanFirewall = canRules
			ri.CanSetZone = canZone
			_, ri.CanForward = d.(drivers.PortForwardWriter)
			_, ri.CanObjects = d.(drivers.FirewallGroupWriter)
			_, ri.CanRoute = d.(drivers.RouteWriter)
			_, ri.CanDeleteNetwork = d.(drivers.NetworkDeleter)
		}
		for i := range snaps {
			if snaps[i].Target == t.Name {
				ri.Snapshot = &snaps[i]
			}
		}
		in.Routers = append(in.Routers, ri)
	}
	view, _, err := s.iotState(ctx)
	if err != nil {
		return nil, err
	}
	in.IoT = view.Devices
	in.IoTNetworks = map[string]bool{}
	for _, n := range view.Networks {
		if n.IoT {
			in.IoTNetworks[n.ID] = true
		}
	}
	dts, err := s.Targets.List(ctx, core.CategoryDNS)
	if err != nil {
		return nil, err
	}
	for _, t := range dts {
		if !t.Enabled {
			continue
		}
		ds := assistant.DNSServer{ID: t.ID, Name: t.Name, Kind: t.Kind, Zones: []string{}}
		p, err := dns.Get(t.Kind)
		if err == nil {
			_, ds.CanCreateZones = p.(dns.ZoneManager)
			var creds vault.Secret
			if creds, err = s.Vault.Get(ctx, t.SecretPath); err == nil {
				zctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				var zs []dns.Zone
				zs, err = p.ListZones(zctx, dns.Server{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Options: t.Options}, creds)
				cancel()
				for _, z := range zs {
					ds.Zones = append(ds.Zones, z.Name)
				}
			}
		}
		if err != nil {
			ds.Error = err.Error()
		}
		in.DNS = append(in.DNS, ds)
	}
	if err := s.pictureExtras(ctx, &in); err != nil {
		return nil, err
	}
	return assistant.BuildPicture(in), nil
}

// pictureExtras adds what NCC knows besides routers and DNS: DHCP, scanned hosts, virtual
// machines, storage, certificates and recent network events.
func (s *Server) pictureExtras(ctx context.Context, in *assistant.Inputs) error {
	names := func(cat string) (map[int64]*core.Target, error) {
		ts, err := s.Targets.List(ctx, cat)
		m := map[int64]*core.Target{}
		for i := range ts {
			m[ts[i].ID] = &ts[i]
		}
		return m, err
	}
	dts, err := names(core.CategoryDHCP)
	if err != nil {
		return err
	}
	dhcpEntries, err := core.LatestDHCP(ctx, s.Store.DB)
	if err != nil {
		return err
	}
	for i := range dhcpEntries {
		if t := dts[dhcpEntries[i].TargetID]; t != nil && t.Enabled {
			in.DHCP = append(in.DHCP, assistant.DHCPSource{Name: t.Name, Kind: t.Kind, Inventory: &dhcpEntries[i].Inventory})
		}
	}
	scan, err := s.hostsView(ctx)
	if err != nil {
		return err
	}
	for _, h := range scan.Hosts {
		in.Hosts = append(in.Hosts, assistant.HostView{MAC: h.MAC, IP: h.IP, Name: h.Name, Vendor: h.Vendor, Network: h.Network, VLAN: h.VLAN,
			Wired: h.Wired, Source: h.Source, FirstSeen: h.FirstSeen, LastSeen: h.LastSeen, IPs: h.IPs, Approved: h.Approved, Note: h.Note,
			Online: h.Online, Flags: h.Flags})
	}
	in.Findings = scan.Findings
	invs, err := core.LatestVMInventories(ctx, s.Store.DB)
	if err != nil {
		return err
	}
	for _, inv := range invs {
		in.VMHosts = append(in.VMHosts, inv.Hosts...)
		in.VMs = append(in.VMs, inv.VMs...)
	}
	sts, err := names(core.CategoryStorage)
	if err != nil {
		return err
	}
	stEntries, err := core.LatestStorage(ctx, s.Store.DB)
	if err != nil {
		return err
	}
	for i := range stEntries {
		if t := sts[stEntries[i].TargetID]; t != nil && t.Enabled {
			in.Storage = append(in.Storage, assistant.StorageSource{Name: t.Name, Kind: t.Kind, Inventory: &stEntries[i].Inventory})
		}
	}
	if s.Certs != nil {
		if in.Certs, err = s.Certs.List(ctx); err != nil {
			return err
		}
	}
	if in.Events, err = core.RecentNetworkEvents(ctx, s.Store.DB, 50); err != nil {
		return err
	}
	return nil
}

// aiPicture returns the picture of the network the assistant is given (and its size).
func (s *Server) aiPicture(w http.ResponseWriter, r *http.Request) {
	p, err := s.picture(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"picture": p, "size": p.Size()})
}

// aiMakePlan asks a provider to turn a goal into a plan of steps, checks it and stores it for
// the person to review before anything is deployed.
func (s *Server) aiMakePlan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Provider string `json:"provider"`
		Goal     string `json:"goal"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Goal) > 2000 {
		writeErr(w, 400, "keep the goal under 2000 characters")
		return
	}
	if in.Provider != "" {
		k, err := assistant.KindByID(in.Provider)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		st, err := s.ai().Get(r.Context(), k.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !st.Enabled {
			writeErr(w, 409, k.Label+" is not switched on; switch it on under AI providers")
			return
		}
	}
	pic, err := s.picture(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	plan, err := s.ai().MakePlan(r.Context(), pic, in.Provider, in.Goal, actor(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.plan", "plan/"+plan.ID,
		map[string]any{"provider": in.Provider, "source": plan.Source, "steps": len(plan.Steps), "ai_error": plan.AIError})
	writeJSON(w, 201, plan)
}

// aiPlan returns one stored plan.
func (s *Server) aiPlan(w http.ResponseWriter, r *http.Request) {
	p, err := s.ai().LoadPlan(r.Context(), r.PathValue("id"))
	if errors.Is(err, assistant.ErrNoPlan) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, p)
}

// aiDiscard marks a plan that has not been deployed as discarded.
func (s *Server) aiDiscard(w http.ResponseWriter, r *http.Request) {
	p, err := s.ai().LoadPlan(r.Context(), r.PathValue("id"))
	if errors.Is(err, assistant.ErrNoPlan) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Status != assistant.PlanProposed {
		writeErr(w, 409, "only a plan that has not been deployed can be discarded")
		return
	}
	p.Status = assistant.PlanDiscarded
	if err := s.ai().SavePlan(r.Context(), p); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, p)
}

// aiChat is the conversation about a plan that has not been deployed: the person asks about it
// or asks for changes, and the model answers and, when asked, sends back a revised plan that
// replaces the steps in place. Nothing is applied; the person still reviews and confirms the
// latest plan.
func (s *Server) aiChat(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Message  string `json:"message"`
		Provider string `json:"provider"`
		Revision *int   `json:"revision"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	svc := s.ai()
	p, err := svc.LoadPlan(r.Context(), r.PathValue("id"))
	if errors.Is(err, assistant.ErrNoPlan) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Status != assistant.PlanProposed {
		writeErr(w, 409, assistant.ErrPlanClosed.Error())
		return
	}
	if in.Provider == "" {
		in.Provider = p.Provider
	}
	k, err := assistant.KindByID(in.Provider)
	if err != nil {
		writeErr(w, 400, "choose an AI model to talk to; NCC's rules can't discuss a plan")
		return
	}
	st, err := svc.Get(r.Context(), k.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !st.Enabled {
		writeErr(w, 409, k.Label+" is not switched on; switch it on under AI providers")
		return
	}
	pic, err := s.picture(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	before := p.Revision
	if in.Revision != nil && *in.Revision != before {
		writeErr(w, 409, "the plan changed; reload it and ask again")
		return
	}
	if err := svc.Discuss(r.Context(), pic, p, k.ID, in.Message, actor(r)); err != nil {
		if errors.Is(err, assistant.ErrPlanClosed) {
			writeErr(w, 409, err.Error())
		} else if strings.HasPrefix(err.Error(), "write a message") || strings.HasPrefix(err.Error(), "keep the message") {
			writeErr(w, 400, err.Error())
		} else {
			writeErr(w, 502, k.Label+" could not answer: "+err.Error())
		}
		return
	}
	// the model may have taken minutes: save only onto the plan as it still is
	s.aiState.planMu.Lock()
	defer s.aiState.planMu.Unlock()
	cur, err := svc.LoadPlan(r.Context(), p.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if cur.Status != assistant.PlanProposed || cur.Revision != before {
		writeErr(w, 409, "the plan changed while the assistant was answering; reload it and ask again")
		return
	}
	if err := svc.SavePlan(r.Context(), p); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Audit.Record(r.Context(), actor(r), "assistant.chat", "plan/"+p.ID,
		map[string]any{"provider": k.ID, "revised": p.Revision != before, "revision": p.Revision, "steps": len(p.Steps)})
	writeJSON(w, 200, p)
}

// aiDeploy applies the steps a person picked. It needs confirm: true, so nothing is ever
// applied by the assistant on its own; the deploy runs in the background and the page follows
// it by reading the plan.
func (s *Server) aiDeploy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Steps   []string `json:"steps"`
		Confirm bool     `json:"confirm"`
		// Revision is the revision of the plan the person looked at and confirmed.
		Revision *int `json:"revision"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Confirm {
		writeErr(w, 400, "confirm the deployment first")
		return
	}
	svc := s.ai()
	s.aiState.planMu.Lock()
	planLocked := true
	unlockPlan := func() {
		if planLocked {
			planLocked = false
			s.aiState.planMu.Unlock()
		}
	}
	defer unlockPlan()
	p, err := svc.LoadPlan(r.Context(), r.PathValue("id"))
	if errors.Is(err, assistant.ErrNoPlan) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Status != assistant.PlanProposed {
		writeErr(w, 409, "this plan was already "+p.Status+"; make a new plan")
		return
	}
	// only the plan the person confirmed is deployed: a plan changed by the conversation since
	// needs another look
	if (in.Revision == nil && p.Revision > 0) || (in.Revision != nil && *in.Revision != p.Revision) {
		writeErr(w, 409, "the plan was changed since you looked at it; review the latest plan and confirm again")
		return
	}
	if time.Since(p.CreatedAt) > 24*time.Hour {
		writeErr(w, 409, "this plan is more than a day old and the network may have changed; make a new plan")
		return
	}
	picked := map[string]bool{}
	for _, id := range in.Steps {
		found := false
		for _, st := range p.Steps {
			if st.ID == id {
				found = true
				if st.Problem != "" {
					writeErr(w, 400, "step "+id+" can't be applied: "+st.Problem)
					return
				}
			}
		}
		if !found {
			writeErr(w, 400, "the plan has no step "+id)
			return
		}
		picked[id] = true
	}
	if len(picked) == 0 {
		writeErr(w, 400, "pick at least one step")
		return
	}
	s.aiState.deploying.Lock()
	if s.aiState.busy {
		s.aiState.deploying.Unlock()
		writeErr(w, 409, "another plan is being deployed; wait for it to finish")
		return
	}
	s.aiState.busy = true
	s.aiState.deploying.Unlock()

	who := actor(r)
	now := time.Now().UTC()
	p.Status, p.DeployedBy, p.DeployedAt = assistant.PlanDeploying, who, &now
	if err := svc.SavePlan(r.Context(), p); err != nil {
		s.aiState.deploying.Lock()
		s.aiState.busy = false
		s.aiState.deploying.Unlock()
		s.fail(w, err)
		return
	}
	unlockPlan()
	_ = s.Audit.Record(r.Context(), who, "assistant.deploy", "plan/"+p.ID, map[string]any{"steps": in.Steps, "revision": p.Revision})
	go func() {
		defer func() {
			s.aiState.deploying.Lock()
			s.aiState.busy = false
			s.aiState.deploying.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		env := &aiEnv{s: s, actor: who}
		assistant.Deploy(ctx, env, p, picked, func(p *assistant.Plan) {
			if p.Status == assistant.PlanDeploying || p.Status == assistant.PlanProposed {
				p.Status = assistant.PlanDeploying
			}
			_ = svc.SavePlan(context.Background(), p)
		})
		_ = svc.SavePlan(context.Background(), p)
		res := map[string]any{"status": p.Status}
		for _, st := range p.Steps {
			if st.Result != nil {
				res[st.ID] = st.Result.State + ": " + st.Result.Message
			}
		}
		_ = s.Audit.Record(context.Background(), who, "assistant.deployed", "plan/"+p.ID, res)
		s.Hub.Publish("assistant", map[string]any{"plan": p.ID, "status": p.Status})
	}()
	writeJSON(w, 202, p)
}

// aiEnv deploys plan steps with the same code paths as the VLANs and DNS pages.
type aiEnv struct {
	s     *Server
	actor string
}

// router resolves a router connection by id and returns it with its driver (which must be able
// to change networks) and its credentials from the vault.
func (e *aiEnv) router(ctx context.Context, id int64) (*core.Target, drivers.NetworkWriter, vault.Secret, error) {
	t, err := e.s.Targets.Get(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		return nil, nil, nil, fmt.Errorf("%s is not an enabled router connection", t.Name)
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return nil, nil, nil, err
	}
	nw, ok := d.(drivers.NetworkWriter)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%s connections cannot change networks", t.Kind)
	}
	creds, err := e.s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return nil, nil, nil, err
	}
	return t, nw, creds, nil
}

// fresh polls a router again and returns its new snapshot.
func (e *aiEnv) fresh(ctx context.Context, t *core.Target) error {
	for i := 0; i < 10; i++ {
		_, err := e.s.Poller.PollOne(ctx, t.ID)
		if err == nil {
			return nil
		}
		if err.Error() != "poll already running" {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("could not re-read " + t.Name)
}

// CreateNetwork makes a network on a router and returns its id.
func (e *aiEnv) CreateNetwork(ctx context.Context, routerID int64, spec drivers.NetworkSpec) (string, error) {
	t, nw, creds, err := e.router(ctx, routerID)
	if err != nil {
		return "", err
	}
	if err := e.fresh(ctx, t); err != nil {
		return "", err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return "", err
	}
	if snap == nil {
		return "", errors.New("NCC has not read " + t.Name + " yet")
	}
	if err := core.ValidateNetwork(&spec, snap.Networks); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	id, err := nw.CreateNetwork(cctx, devTarget(t), creds, spec)
	_ = e.s.Audit.Record(ctx, e.actor, "vlan.create", "network/"+t.Name+"/"+spec.Name,
		map[string]any{"spec": spec, "id": id, "result": errText(err), "via": "assistant"})
	return id, err
}

// FindNetwork returns the id of the router's network with this name (case-insensitive), or an
// empty string when it has none.
func (e *aiEnv) FindNetwork(ctx context.Context, routerID int64, name string) (string, error) {
	t, err := e.s.Targets.Get(ctx, routerID)
	if err != nil {
		return "", err
	}
	if err := e.fresh(ctx, t); err != nil {
		return "", err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil || snap == nil {
		return "", err
	}
	for _, n := range snap.Networks {
		if strings.EqualFold(n.Name, name) {
			return n.ID, nil
		}
	}
	return "", nil
}

// MoveClients plans and applies moving clients (by MAC) to a network and returns a summary.
func (e *aiEnv) MoveClients(ctx context.Context, routerID int64, networkID string, macs []string) (string, error) {
	t, nw, creds, err := e.router(ctx, routerID)
	if err != nil {
		return "", err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return "", err
	}
	if snap == nil {
		return "", errors.New("NCC has not read " + t.Name + " yet")
	}
	plan, err := core.PlanMove(snap, networkID, macs)
	if err != nil {
		return "", err
	}
	moves := plan.Moves()
	if len(moves) == 0 {
		return "Nothing to move: the devices are already there or can't be moved", nil
	}
	mctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	results, err := nw.MoveClients(mctx, devTarget(t), creds, plan.Network.ID, moves, true)
	okN, failed, stuck := 0, []string{}, []string{}
	for _, res := range results {
		detail := map[string]any{"network": plan.Network.Name, "vlan": plan.Network.VLAN, "result": "ok", "via": "assistant"}
		for _, st := range plan.Steps {
			if st.MAC == res.MAC {
				detail["from"], detail["method"] = st.FromName, st.Method
			}
		}
		switch {
		case res.OK && res.Warning != "":
			detail["result"] = "saved, not applied: " + res.Warning
			stuck = append(stuck, res.Name+": "+res.Warning)
		case res.OK:
			okN++
		default:
			detail["result"] = "failed: " + res.Error
			failed = append(failed, res.Name+" ("+res.Error+")")
		}
		_ = e.s.Audit.Record(ctx, e.actor, "vlan.move", "client/"+t.Name+"/"+res.Name+" ("+res.MAC+")", detail)
	}
	e.s.refreshTarget(t.ID, 3*time.Second, 15*time.Second)
	if err != nil {
		return "", err
	}
	msg := fmt.Sprintf("Moved %d device%s to %s", okN, map[bool]string{true: "", false: "s"}[okN == 1], plan.Network.Name)
	if len(stuck) > 0 {
		msg += "; not moved yet: " + strings.Join(stuck, "; ")
	}
	if len(failed) > 0 {
		return "", fmt.Errorf("%s; failed: %s", msg, strings.Join(failed, ", "))
	}
	return msg, nil
}

// zonePlan builds and applies a plan with the DNS page's zone planner (internal/dnszones), so
// the assistant's zones get the same delegations, checks and audit records as zones made there.
func (e *aiEnv) zonePlan(ctx context.Context, req dnszones.PlanRequest) error {
	env := zonesEnv{e.s}
	plan, err := dnszones.BuildPlan(ctx, env, req)
	if err != nil {
		return err
	}
	if len(plan.Steps) == 0 {
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	routers := map[int64]bool{}
	_, err = dnszones.Apply(actx, env, e.s.Store.DB, e.actor, plan, func(res dnszones.StepResult) {
		action := "dnszone." + res.Kind
		if !res.OK {
			action += ".failed"
		}
		target := "dns/" + res.Server + "/" + res.Zone
		if res.Kind == dnszones.StepDHCPDomain {
			target = "network/" + res.Router + "/" + res.Network
			routers[res.RouterID] = true
		}
		_ = e.s.Audit.Record(ctx, e.actor, action, target, map[string]any{"step": res.Step, "error": res.Error, "via": "assistant"})
	})
	for id := range routers {
		e.s.refreshTarget(id, 0)
	}
	e.s.Hub.Publish("dns", map[string]any{"via": "assistant"})
	return err
}

// CreateZone creates a zone, delegated from its parent zone when the server has one.
func (e *aiEnv) CreateZone(ctx context.Context, serverID int64, zone string) error {
	return e.zonePlan(ctx, dnszones.PlanRequest{ServerID: serverID,
		Zones: []dnszones.NewZone{{Name: dns.FQDN(zone), ServerID: serverID, Delegate: true}}})
}

// AssignZone assigns a zone to a VLAN and makes the router hand it out as the network's DHCP
// domain. The zone's DNS server is the one that holds it.
func (e *aiEnv) AssignZone(ctx context.Context, routerID int64, networkID, zone string) error {
	zone = dns.FQDN(zone)
	servers, err := e.s.Targets.List(ctx, core.CategoryDNS)
	if err != nil {
		return err
	}
	var serverID int64
	for _, t := range servers {
		if !t.Enabled {
			continue
		}
		p, srv, creds, err := zonesEnv{e.s}.DNSServer(ctx, t.ID)
		if err != nil {
			continue
		}
		zs, err := p.ListZones(ctx, srv, creds)
		if err != nil {
			continue
		}
		for _, z := range zs {
			if dns.FQDN(z.Name) == zone {
				serverID = t.ID
			}
		}
		if serverID != 0 {
			break
		}
	}
	if serverID == 0 {
		return errors.New("no DNS server has the zone " + strings.TrimSuffix(zone, "."))
	}
	return e.zonePlan(ctx, dnszones.PlanRequest{ServerID: serverID,
		Assign: []dnszones.AssignSpec{{Zone: zone, ServerID: serverID, RouterID: routerID, NetworkID: networkID, SetDHCPDomain: true}}})
}

// AddFirewallPolicy adds a zone policy with the Firewall page's checks and audit record. The
// policy is checked again against a fresh read, so zones that changed since the plan was made
// are caught.
func (e *aiEnv) AddFirewallPolicy(ctx context.Context, routerID int64, pol drivers.NewFirewallPolicy) error {
	t, err := e.s.Targets.Get(ctx, routerID)
	if err != nil {
		return err
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		return fmt.Errorf("%s is not an enabled router connection", t.Name)
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return err
	}
	fwr, ok := d.(drivers.FirewallWriter)
	if !ok {
		return fmt.Errorf("%s connections cannot change firewall rules yet", t.Kind)
	}
	if err := e.fresh(ctx, t); err != nil {
		return err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return err
	}
	if snap == nil || snap.Firewall == nil {
		return errors.New("NCC has not read the firewall of " + t.Name + " yet")
	}
	plan, err := fwplan.NewPolicy(snap.Firewall, pol)
	if err != nil {
		return err
	}
	creds, err := e.s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err = fwr.CreateFirewallPolicy(cctx, devTarget(t), creds, pol)
	_ = e.s.Audit.Record(ctx, e.actor, "firewall.create", "firewall/"+t.Name+"/"+plan.Summary,
		map[string]any{"changes": plan.Changes, "result": errText(err), "via": "assistant"})
	if err != nil {
		return err
	}
	e.s.refreshTarget(t.ID, 0, 10*time.Second)
	return nil
}

// SetNetworkZone puts a network in a firewall zone, after checking a fresh read of the router
// (the network and the zone must still exist and the router must use zone-based firewalling).
func (e *aiEnv) SetNetworkZone(ctx context.Context, routerID int64, networkID, zoneID string) error {
	t, err := e.s.Targets.Get(ctx, routerID)
	if err != nil {
		return err
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		return fmt.Errorf("%s is not an enabled router connection", t.Name)
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return err
	}
	zs, ok := d.(drivers.NetworkZoneSetter)
	if !ok {
		return fmt.Errorf("%s connections cannot change firewall zones yet", t.Kind)
	}
	if err := e.fresh(ctx, t); err != nil {
		return err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return err
	}
	if snap == nil || snap.Firewall == nil || snap.Firewall.Mode != inventory.FirewallZones {
		return errors.New(t.Name + " has no zone-based firewall that NCC has read")
	}
	var netName, zoneName, from string
	for _, n := range snap.Networks {
		if n.ID == networkID {
			netName = n.Name
		}
	}
	if netName == "" {
		return errors.New("that network no longer exists on " + t.Name)
	}
	for _, z := range snap.Firewall.Zones {
		if z.ID == zoneID {
			zoneName = z.Name
		}
		for _, n := range z.Networks {
			if n == netName {
				from = z.Name
			}
		}
	}
	if zoneName == "" {
		return errors.New("that firewall zone no longer exists on " + t.Name)
	}
	creds, err := e.s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err = zs.SetNetworkZone(cctx, devTarget(t), creds, networkID, zoneID)
	_ = e.s.Audit.Record(ctx, e.actor, "firewall.network_zone", "network/"+t.Name+"/"+netName,
		map[string]any{"from": from, "to": zoneName, "result": errText(err), "via": "assistant"})
	if err != nil {
		return err
	}
	e.s.refreshTarget(t.ID, 0, 10*time.Second)
	return nil
}

// ApplyFirewall sends a firewall change from a plan. It is checked again against a fresh read
// with the Firewall page's rules, so a rule or object that changed since the plan was made is
// caught, and it gets the same audit record as the page's.
func (e *aiEnv) ApplyFirewall(ctx context.Context, routerID int64, req fwplan.Request) (string, error) {
	t, err := e.s.Targets.Get(ctx, routerID)
	if err != nil {
		return "", err
	}
	if err := e.fresh(ctx, t); err != nil {
		return "", err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return "", err
	}
	if snap == nil || snap.Firewall == nil {
		return "", errors.New("NCC has not read the firewall of " + t.Name + " yet")
	}
	plan, err := fwplan.Make(snap.Firewall, req)
	if err != nil {
		return "", err
	}
	if _, err := e.s.sendFirewall(ctx, t, snap.Firewall, plan, req, e.actor, "assistant"); err != nil {
		return "", err
	}
	return plan.Summary, nil
}

// SetDHCPDNS makes a router network hand out the DNS servers the DNS check proposes, with the
// DNS page's Fix button's code (a fresh read first, audited).
func (e *aiEnv) SetDHCPDNS(ctx context.Context, routerID int64, networkID string, expect []string) (string, error) {
	return e.s.applyDHCPDNS(ctx, e.actor, "assistant", routerID, networkID, expect)
}

// SetForwarders makes a Recursor forward internet queries to the ISP's DNS servers over SSH.
func (e *aiEnv) SetForwarders(ctx context.Context, serverID int64) (string, error) {
	return e.s.applyForwarders(ctx, e.actor, "assistant", serverID)
}

// dnsFixes lists the DNS check findings NCC can fix, for the assistant to propose.
func (s *Server) dnsFixes(ctx context.Context) []assistant.DNSFix {
	rep, err := core.DNSChain(ctx, s.Store.DB, s.Targets)
	if err != nil {
		return nil
	}
	var out []assistant.DNSFix
	for _, c := range rep.Checks {
		switch c.Action {
		case dnscheck.ActionDHCPDNS:
			name := c.Subject
			if _, n, ok := strings.Cut(c.Subject, " · "); ok {
				name = n
			}
			out = append(out, assistant.DNSFix{Kind: assistant.StepDHCPDNS, RouterID: c.Target, Network: c.Network, NetworkName: name,
				Problem: c.Title, Now: c.Actual, Servers: c.Servers})
		case dnscheck.ActionForwarders:
			f := assistant.DNSFix{Kind: assistant.StepDNSForwarders, DNSServerID: c.Target, DNSServer: c.Subject,
				Problem: c.Title, Now: c.Actual, Servers: c.Servers}
			if t, err := s.Targets.Get(ctx, c.Target); err == nil {
				if creds, err := s.Vault.Get(ctx, t.SecretPath); err == nil {
					sv := savedSSH(t, creds, nil)
					f.SSHSaved = t.Options[optSSHHost] != "" && t.Options[optSSHHostKey] != "" && (sv.HasPassword || sv.HasKey)
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// DeleteNetwork deletes a network after checking a fresh read, with the VLANs page's rules.
func (e *aiEnv) DeleteNetwork(ctx context.Context, routerID int64, networkID string) error {
	t, err := e.s.Targets.Get(ctx, routerID)
	if err != nil {
		return err
	}
	if t.Category != core.CategoryDevice || !t.Enabled {
		return fmt.Errorf("%s is not an enabled router connection", t.Name)
	}
	d, err := drivers.Get(t.Kind)
	if err != nil {
		return err
	}
	nd, ok := d.(drivers.NetworkDeleter)
	if !ok {
		return fmt.Errorf("%s connections cannot delete networks yet", t.Kind)
	}
	if err := e.fresh(ctx, t); err != nil {
		return err
	}
	snap, err := e.s.snapshotFor(ctx, t)
	if err != nil {
		return err
	}
	if snap == nil {
		return errors.New("NCC has not read " + t.Name + " yet")
	}
	plan, err := fwplan.DeleteNetwork(snap, networkID)
	if err != nil {
		return err
	}
	creds, err := e.s.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err = nd.DeleteNetwork(cctx, devTarget(t), creds, networkID)
	_ = e.s.Audit.Record(ctx, e.actor, "vlan.delete", "network/"+t.Name+"/"+plan.Network.Name,
		map[string]any{"id": networkID, "vlan": plan.Network.VLAN, "clients": len(plan.Clients), "result": errText(err), "via": "assistant"})
	if err != nil {
		return err
	}
	e.s.refreshTarget(t.ID, 0, 10*time.Second)
	return nil
}
