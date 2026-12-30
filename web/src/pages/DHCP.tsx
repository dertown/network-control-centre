// DHCP page: every DHCP server NCC reads (Windows DHCP, Kea, Pi-hole) and the networks a router
// hands out addresses on itself, with each scope's leases and free addresses. Leases can be
// released, and addresses reserved for a device's MAC (where the server allows it), through a
// preview that says what will happen.
import { useMemo, useState } from "react";
import { api, DHCPLease, DHCPScope, DHCPSource, ReleasePlan, ReleaseResult, ReservePlan, User } from "../api";
import { ago } from "../format";
import { Icon } from "../icons";
import { Meter } from "../charts";
import { Modal, PageHeader, PageLoading, SourceBanners, Tile } from "../ui";
import { ConnectionPicker, RefreshButton, useConnectionAdder, useSourceData } from "../connections";

const addGroup = "dhcp";
const kindLabel: Record<string, string> = { windowsdhcp: "Windows DHCP", kea: "ISC Kea", pihole: "Pi-hole", router: "Router" };

function leaseLeft(iso?: string): string {
  if (!iso) return "";
  const s = (new Date(iso).getTime() - Date.now()) / 1000;
  if (s <= 0) return "expired";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min left`;
  if (s < 86400 * 2) return `${Math.round(s / 3600)} h left`;
  return `${Math.round(s / 86400)} days left`;
}

export function DHCP({ tick, user }: { tick: number; user: User }) {
  const { data: sources, err, busy, refetch, refresh } = useSourceData<{ sources: DHCPSource[] }, DHCPSource[]>(
    "/api/dhcp", tick, (d) => d.filter((s) => !s.router), (r) => r.sources);
  const adder = useConnectionAdder(addGroup, user, refetch);
  const [pick, setPick] = useState<string>("all");
  const isAdmin = user.role === "admin";

  const live = useMemo(() => (sources ?? []).filter((s) => s.enabled && s.taken_at), [sources]);
  const scopes = live.flatMap((s) => s.scopes);
  const size = scopes.reduce((n, s) => n + s.usage.size, 0);
  const free = scopes.reduce((n, s) => n + s.usage.free, 0);
  const leases = live.flatMap((s) => s.leases.filter((l) => !l.reservation));
  const reservations = live.reduce((n, s) => n + s.leases.filter((l) => l.reservation).length, 0);
  const unleased = scopes.reduce((n, s) => n + (s.unleased?.length ?? 0), 0);
  const tight = scopes.filter((s) => s.usage.size > 0 && s.usage.free / s.usage.size < 0.1);

  if (!sources) return <PageLoading title="DHCP" err={err} />;

  if (live.length === 0 && sources.filter((s) => !s.router).length === 0) {
    return (
      <>
        <h1>DHCP</h1>
        <p className="muted lede">See every lease and free address on your DHCP servers, and release leases you no longer need.</p>
        <section className="card">
          <div className="empty" style={{ alignItems: "flex-start", textAlign: "left", padding: 0 }}>
            <span className="tile-icon"><Icon name="dhcp" size={17} /></span>
            <p style={{ margin: "4px 0 10px" }}>
              No DHCP server connected yet. Windows DHCP Server (over WinRM), ISC Kea (its control API) and Pi-hole (v6 API) can be read
              and their leases released from here. A UniFi router's own DHCP shows up here on its own once the router is connected.
            </p>
          </div>
          {isAdmin ? <ConnectionPicker group={addGroup} onDone={refetch} primary /> : <p className="muted small">Ask an admin to add your DHCP server.</p>}
        </section>
      </>
    );
  }

  const key = (s: DHCPSource) => `${s.router ? "r" : "d"}${s.id}-${s.name}`;
  const shown = pick === "all" ? live : live.filter((s) => key(s) === pick);

  return (
    <>
      <PageHeader title="DHCP">
        {adder.button}
        <RefreshButton user={user} busy={busy} onClick={refresh} />
      </PageHeader>
      {adder.panel}
      <p className="muted lede">
        {live.length} server{live.length === 1 ? "" : "s"} · {scopes.length} scope{scopes.length === 1 ? "" : "s"}
        {live[0]?.taken_at && <> · updated {ago(live[0].taken_at)}</>}
      </p>
      {err && <div role="alert" className="error block">{err}</div>}
      <SourceBanners sources={sources.filter((s) => !s.router)} warnings={(s) => (s.enabled ? s.warnings : undefined)} />

      <div className="tiles">
        <Tile label="Free addresses" icon="dhcp" iconTone="c1" tone={tight.length ? "warn" : undefined}
          value={<>{free}<small> of {size}</small></>}
          sub={tight.length ? `${tight.map((s) => s.name || s.subnet).join(", ")} almost full` : "across every pool"}>
          {size > 0 && <Meter value={(size - free) / size} />}
        </Tile>
        <Tile label="Leases" icon="client" iconTone="c2" value={leases.length}
          sub={`${leases.filter((l) => l.online).length} online now`} />
        <Tile label="Reservations" icon="lock" iconTone="c3" value={reservations} sub="fixed addresses" />
        <Tile label="Static in a pool" icon="alert" tone={unleased ? "warn" : undefined} value={unleased}
          sub={unleased ? "could be handed out twice" : "no conflicts seen"} />
      </div>

      {live.length > 1 && (
        <div className="toolbar">
          <div className="seg" role="group" aria-label="Server">
            <button className={pick === "all" ? "on" : ""} onClick={() => setPick("all")}>All servers</button>
            {live.map((s) => <button key={key(s)} className={pick === key(s) ? "on" : ""} onClick={() => setPick(key(s))}>{s.name}</button>)}
          </div>
        </div>
      )}

      {shown.map((s) => <Server key={key(s)} src={s} user={user} onChanged={refetch} />)}
    </>
  );
}

function Server({ src, user, onChanged }: { src: DHCPSource; user: User; onChanged: () => void }) {
  const canRelease = src.can_release && !src.router && user.role !== "viewer";
  const canReserve = !!src.can_reserve && user.role !== "viewer";
  const canRenew = !!src.can_renew && !src.router && user.role !== "viewer";
  // a router's own DHCP can't extend a lease; kicking the device makes it ask again
  const canReconnect = !!src.router && !!src.router_id && user.role !== "viewer";
  return (
    <section className="card dhcp-server">
      <div className="st-head">
        <span className="kind-chip st-chip"><Icon name={src.router ? "gateway" : "server"} size={18} /></span>
        <div className="grow-col">
          <h2 style={{ margin: 0 }}>{src.name}</h2>
          <div className="muted small">
            {kindLabel[src.kind] ?? src.kind}{src.address && <> · <span className="mono">{src.address}</span></>}
            {src.router && " · the router's own DHCP: leases are read-only (its API has no lease table), addresses can be reserved"}
          </div>
        </div>
      </div>
      {src.scopes.map((sc) => (
        <Scope key={sc.id} sc={sc} src={src} leases={src.leases.filter((l) => l.scope === sc.id)} canRelease={canRelease} canReserve={canReserve} canRenew={canRenew} canReconnect={canReconnect} isAdmin={user.role === "admin"} onChanged={onChanged} />
      ))}
      {src.scopes.length === 0 && <p className="muted">This server has no IPv4 scopes.</p>}
    </section>
  );
}

function Scope({ sc, src, leases, canRelease, canReserve, canRenew, canReconnect, isAdmin, onChanged }: {
  sc: DHCPScope; src: DHCPSource; leases: DHCPLease[]; canRelease: boolean; canReserve: boolean; canRenew: boolean; canReconnect: boolean; isAdmin: boolean; onChanged: () => void;
}) {
  const [view, setView] = useState<"leases" | "free">("leases");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [plan, setPlan] = useState<ReleasePlan | null>(null);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState<{ ip: string; mac: string; hostname: string } | null>(null);
  const [rplan, setRplan] = useState<ReservePlan | null>(null);
  const [formErr, setFormErr] = useState("");
  const used = sc.usage.size ? (sc.usage.size - sc.usage.free) / sc.usage.size : 0;
  const s = q.trim().toLowerCase();
  const rows = leases.filter((l) => !s || [l.ip, l.mac, l.hostname, l.known_as].some((v) => v?.toLowerCase().includes(s)));
  const freeRows = sc.free.filter((ip) => !s || ip.includes(s));
  const toggle = (ip: string) => setSel((old) => { const n = new Set(old); n.has(ip) ? n.delete(ip) : n.add(ip); return n; });

  const preview = async (ips: string[]) => {
    setNote(null);
    try {
      setPlan(await api<ReleasePlan>("POST", "/api/dhcp/release/plan", { id: src.id, ips }));
    } catch (e) {
      setNote({ ok: false, text: (e as Error).message });
    }
  };
  const openReserve = (ip: string, mac: string, hostname: string) => {
    setNote(null); setFormErr(""); setRplan(null);
    setForm({ ip, mac, hostname: hostname.replace(/[^A-Za-z0-9._-]/g, "-") });
  };
  const previewReserve = async () => {
    if (!form) return;
    setFormErr("");
    try {
      setRplan(await api<ReservePlan>("POST", "/api/dhcp/reserve/plan", { id: src.router ? src.router_id : src.id, router: !!src.router, scope: sc.id, ...form }));
    } catch (e) {
      setFormErr((e as Error).message);
    }
  };
  const reserve = async () => {
    if (!rplan) return;
    setBusy(true);
    try {
      const r = await api<{ ok: boolean; results: ReleaseResult[] }>("POST", "/api/dhcp/reserve", { id: src.router ? src.router_id : src.id, router: !!src.router, ...rplan.reservation, confirm: true });
      setNote(r.ok
        ? { ok: true, text: `Reserved ${rplan.reservation.ip} for ${rplan.reservation.mac} on ${rplan.server}. The device keeps that address from now on.` }
        : { ok: false, text: r.results.map((x) => `${x.ip}: ${x.error}`).join("; ") });
      setForm(null);
      setRplan(null);
      onChanged();
    } catch (e) {
      setFormErr((e as Error).message);
      setRplan(null);
    }
    setBusy(false);
  };
  const [rc, setRc] = useState<DHCPLease | null>(null);
  const reconnect = async () => {
    if (!rc) return;
    setBusy(true);
    try {
      const r = await api<{ results: ReleaseResult[] }>("POST", "/api/vlans/reconnect", { target_id: src.router_id, macs: [rc.mac] });
      const bad = r.results.filter((x) => !x.ok);
      setNote(bad.length
        ? { ok: false, text: bad.map((b) => b.error).join("; ") }
        : { ok: true, text: `Reconnected ${rc.known_as || rc.hostname || rc.ip}. It asks for its lease again straight away; the new lease shows after the next refresh.` });
      setRc(null);
      onChanged();
    } catch (e) {
      setNote({ ok: false, text: (e as Error).message });
      setRc(null);
    }
    setBusy(false);
  };
  const renew = async (ips: string[]) => {
    setBusy(true);
    setNote(null);
    try {
      const r = await api<{ ok: boolean; results: ReleaseResult[] }>("POST", "/api/dhcp/renew", { id: src.id, ips });
      const bad = r.results.filter((x) => !x.ok);
      setNote(bad.length
        ? { ok: false, text: `${r.results.length - bad.length} renewed; ${bad.map((b) => `${b.ip}: ${b.error}`).join("; ")}` }
        : { ok: true, text: `Renewed ${r.results.length} lease${r.results.length === 1 ? "" : "s"}: ${r.results.map((x) => x.ip).join(", ")}. The full lease time runs again from now.` });
      setSel(new Set());
      onChanged();
    } catch (e) {
      setNote({ ok: false, text: (e as Error).message });
    }
    setBusy(false);
  };
  const release = async () => {
    if (!plan) return;
    setBusy(true);
    try {
      const r = await api<{ ok: boolean; results: ReleaseResult[] }>("POST", "/api/dhcp/release", { id: src.id, ips: plan.leases.map((l) => l.ip), confirm: true });
      const bad = r.results.filter((x) => !x.ok);
      setNote(bad.length
        ? { ok: false, text: `${r.results.length - bad.length} released; ${bad.map((b) => `${b.ip}: ${b.error}`).join("; ")}` }
        : { ok: true, text: `Released ${r.results.length} lease${r.results.length === 1 ? "" : "s"}: ${r.results.map((x) => x.ip).join(", ")}. The address${r.results.length === 1 ? " is" : "es are"} free to hand out again.` });
      setSel(new Set());
      setPlan(null);
      onChanged();
    } catch (e) {
      setNote({ ok: false, text: (e as Error).message });
      setPlan(null);
    }
    setBusy(false);
  };

  return (
    <div className="dhcp-scope">
      <div className="dhcp-scope-head">
        <div className="grow-col">
          <h3>{sc.name || sc.subnet} {sc.name && <span className="mono muted small">{sc.subnet}</span>}
            {!sc.active && <span className="pill warn">inactive</span>}</h3>
          <div className="muted small">
            Pool {(sc.pools ?? []).map((p) => `${p.start} – ${p.end}`).join(", ") || "none"}
            {sc.exclusions?.length ? <> · excluded {sc.exclusions.map((x) => x.start === x.end ? x.start : `${x.start} – ${x.end}`).join(", ")}</> : null}
            {sc.gateway && <> · gateway <span className="mono">{sc.gateway}</span></>}
          </div>
        </div>
        <div className="dhcp-usage">
          <div className="small"><strong>{sc.usage.free}</strong> free of {sc.usage.size}</div>
          <Meter value={used} />
          <div className="muted small">{sc.usage.leased} leased · {sc.usage.reserved} reserved{sc.usage.seen ? ` · ${sc.usage.seen} static` : ""}</div>
        </div>
      </div>

      {sc.unleased && sc.unleased.length > 0 && (
        <div className="banner warn small">
          <Icon name="alert" size={15} />
          <span>
            {sc.unleased.map((u) => `${u.name || u.mac} (${u.ip})`).join(", ")} {sc.unleased.length === 1 ? "uses an address" : "use addresses"} inside
            the pool without a lease. The server could hand {sc.unleased.length === 1 ? "it" : "them"} to another device: add a reservation, or move the
            device outside the pool.
            {sc.unleased.some((u) => u.device) && <> The router's own devices ({sc.unleased.filter((u) => u.device).map((u) => u.name || u.ip).join(", ")}) can't be reserved here: set a static address in each device's settings in the UniFi console.</>}
          </span>
          {canReserve && isAdmin && sc.unleased.filter((u) => !u.device).map((u) => (
            <button key={u.ip} className="link" onClick={() => openReserve(u.ip, u.mac, u.name ?? "")}>Reserve {u.ip}</button>
          ))}
        </div>
      )}

      <div className="toolbar">
        <div className="seg" role="tablist" aria-label="Show">
          <button role="tab" aria-selected={view === "leases"} className={view === "leases" ? "on" : ""} onClick={() => setView("leases")}>Leases ({leases.length})</button>
          <button role="tab" aria-selected={view === "free"} className={view === "free" ? "on" : ""} onClick={() => setView("free")}>Free addresses ({sc.usage.free})</button>
        </div>
        <input placeholder={view === "leases" ? "Search IP, MAC or name" : "Search free addresses"} value={q} onChange={(e) => setQ(e.target.value)} />
        {view === "leases" && canRenew && isAdmin && sel.size > 0 && (
          <button disabled={busy} onClick={() => renew([...sel])}>Renew {sel.size} selected</button>
        )}
        {view === "leases" && canRelease && isAdmin && sel.size > 0 && (
          <button className="primary" onClick={() => preview([...sel])}>Release {sel.size} selected…</button>
        )}
      </div>
      {note && <div className={`banner ${note.ok ? "good" : "bad"} small`}><Icon name={note.ok ? "check" : "alert"} size={15} /><span>{note.text}</span></div>}

      {view === "leases" ? (
        <div className="scroll-x">
          <table className="compact dhcp-table">
            <thead>
              <tr>
                {(canRelease || canRenew) && isAdmin && <th aria-label="Select" />}
                <th>Address</th><th>Device</th><th className="hide-sm">MAC</th><th>Lease</th><th>Status</th>
                {((canRelease || canReserve || canRenew || canReconnect) && isAdmin) && <th />}
              </tr>
            </thead>
            <tbody>
              {rows.map((l) => (
                <tr key={l.ip} className={sel.has(l.ip) ? "sel" : ""}>
                  {(canRelease || canRenew) && isAdmin && (
                    <td>{!l.reservation && <input type="checkbox" checked={sel.has(l.ip)} onChange={() => toggle(l.ip)} aria-label={`Select ${l.ip}`} />}</td>
                  )}
                  <td className="mono">{l.ip}</td>
                  <td>
                    <div className="iot-name">
                      <strong>{l.known_as || l.hostname || <span className="muted">unnamed</span>}</strong>
                      {l.known_as && l.hostname && l.hostname !== l.known_as && <span className="muted small">{l.hostname}</span>}
                    </div>
                  </td>
                  <td className="mono small hide-sm">{l.mac || "—"}</td>
                  <td className="small">{l.reservation ? <span className="pill">reservation</span> : leaseLeft(l.expires) || (src.router ? "—" : "no expiry")}</td>
                  <td>
                    {l.state && l.state !== "Active" && l.state !== "Online" ? <span className="pill warn">{l.state.toLowerCase()}</span>
                      : l.online ? <span className="pill good">online</span>
                        : !l.reservation && l.expires && new Date(l.expires).getTime() > Date.now()
                          ? <span className="pill" title="The lease is active; no router or switch NCC reads reports this device">leased</span>
                          : <span className="pill">not seen</span>}
                  </td>
                  {(canRelease || canReserve || canRenew || canReconnect) && isAdmin && (
                    <td className="actions">
                      {!l.reservation && canReconnect && l.mac && <button className="link" disabled={busy} title="Disconnect the device so it asks for its lease again" onClick={() => setRc(l)}>Reconnect</button>}
                      {!l.reservation && canRenew && <button className="link" disabled={busy} title="Start the lease's full term again from now" onClick={() => renew([l.ip])}>Renew</button>}
                      {!l.reservation && canReserve && l.mac && <button className="link" onClick={() => openReserve(l.ip, l.mac!, l.known_as || l.hostname || "")}>Reserve</button>}
                      {!l.reservation && canRelease && <button className="link" onClick={() => preview([l.ip])}>Release</button>}
                    </td>
                  )}
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={7} className="muted">{leases.length ? "Nothing matches." : "No leases in this scope."}</td></tr>}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="dhcp-free">
          {freeRows.length === 0 && <p className="muted">{sc.usage.free ? "Nothing matches." : "The pool is full."}</p>}
          {freeRows.map((ip) => (
            <span key={ip} className="dhcp-free-item">
              <button className="pill mono dhcp-ip" title="Copy" onClick={() => navigator.clipboard?.writeText(ip)}>{ip}</button>
              {canReserve && isAdmin && <button className="link small" onClick={() => openReserve(ip, "", "")}>Reserve…</button>}
            </span>
          ))}
          {sc.usage.free > sc.free.length && <p className="muted small">Showing the first {sc.free.length} of {sc.usage.free} free addresses.</p>}
          <p className="muted small">Free means inside the pool, not excluded, with no lease or reservation, and not used by any device the network reports. Click one to copy it.</p>
        </div>
      )}

      {form && (
        <Modal title={rplan ? `Reserve ${rplan.reservation.ip} on ${rplan.server}?` : "Reserve an address"} onClose={() => { setForm(null); setRplan(null); }}>
          {!rplan ? (
            <>
              <p>A reservation makes {src.name} always hand this address to this device (matched by its MAC address).</p>
              <div>
                <label>Address<input className="mono" value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} /></label>
                <label>MAC address<input className="mono" placeholder="aa:bb:cc:dd:ee:ff" aria-label="aa:bb:cc:dd:ee:ff" value={form.mac} onChange={(e) => setForm({ ...form, mac: e.target.value })} /></label>
                <label>Name (optional)<input value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} /></label>
              </div>
              {formErr && <div className="banner bad small"><Icon name="alert" size={15} /><span>{formErr}</span></div>}
              <div className="row" style={{ justifyContent: "flex-end", marginTop: 14 }}>
                <button onClick={() => setForm(null)}>Cancel</button>
                <button className="primary" onClick={previewReserve} disabled={!form.ip || !form.mac}>Preview…</button>
              </div>
            </>
          ) : (
            <>
              <p>NCC will add this reservation on {rplan.server}. Nothing else on the server changes.</p>
              <table className="compact">
                <thead><tr><th>Address</th><th>MAC</th><th>Name</th><th>Device</th></tr></thead>
                <tbody>
                  <tr>
                    <td className="mono">{rplan.reservation.ip}</td><td className="mono small">{rplan.reservation.mac}</td>
                    <td>{rplan.reservation.hostname || <span className="muted">none</span>}</td>
                    <td>{rplan.known_as || "unknown"} {rplan.online ? <span className="pill good">online</span> : <span className="pill">not seen</span>}</td>
                  </tr>
                </tbody>
              </table>
              {rplan.warnings.map((w) => <div key={w} className="banner warn small"><Icon name="alert" size={15} /><span>{w}</span></div>)}
              {formErr && <div className="banner bad small"><Icon name="alert" size={15} /><span>{formErr}</span></div>}
              <div className="row" style={{ justifyContent: "flex-end", marginTop: 14 }}>
                <button onClick={() => setRplan(null)}>Back</button>
                <button className="primary" onClick={reserve} disabled={busy}>{busy ? "Reserving…" : `Reserve ${rplan.reservation.ip}`}</button>
              </div>
            </>
          )}
        </Modal>
      )}

      {rc && (
        <Modal title={`Reconnect ${rc.known_as || rc.hostname || rc.ip}?`} onClose={() => setRc(null)}>
          <p>{src.name} can't extend a lease itself, so NCC makes the device ask for it again: a Wi-Fi device is disconnected and rejoins; a wired device has its
            switch port turned off for about 10 seconds (a PoE port is power-cycled, which restarts the device). Anything else on that port reconnects too.</p>
          <div className="row" style={{ justifyContent: "flex-end", marginTop: 14 }}>
            <button onClick={() => setRc(null)}>Cancel</button>
            <button className="primary" onClick={reconnect} disabled={busy}>{busy ? "Reconnecting…" : "Reconnect"}</button>
          </div>
        </Modal>
      )}

      {plan && (
        <Modal title={`Release ${plan.leases.length} lease${plan.leases.length === 1 ? "" : "s"} on ${plan.server}?`} onClose={() => setPlan(null)}>
          <p>NCC will ask {plan.server} to delete {plan.leases.length === 1 ? "this lease" : "these leases"}, so the address{plan.leases.length === 1 ? " goes" : "es go"} back
            into the pool. Reservations are never touched.</p>
          <table className="compact">
            <thead><tr><th>Address</th><th>Device</th><th>MAC</th><th>Status</th></tr></thead>
            <tbody>
              {plan.leases.map((l) => (
                <tr key={l.ip}>
                  <td className="mono">{l.ip}</td><td>{l.known_as || l.hostname || "unnamed"}</td><td className="mono small">{l.mac}</td>
                  <td>{l.online ? <span className="pill warn">online</span> : <span className="pill">not seen</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {plan.warnings.map((w) => <div key={w} className="banner warn small"><Icon name="alert" size={15} /><span>{w}</span></div>)}
          <div className="row" style={{ justifyContent: "flex-end", marginTop: 14 }}>
            <button onClick={() => setPlan(null)}>Cancel</button>
            <button className="primary" onClick={release} disabled={busy}>{busy ? "Releasing…" : `Release ${plan.leases.length === 1 ? plan.leases[0].ip : `${plan.leases.length} leases`}`}</button>
          </div>
        </Modal>
      )}
    </div>
  );
}

