// IP Scanner page: every device NCC has seen on the network (from the routers, switches and DHCP
// servers it reads), with its address, when it first joined and when it was last seen. People
// approve the devices they know; the rest, and anything new, is flagged for a rogue-device hunt.
// Admins can also sweep a subnet from the NCC server to find addresses nothing else reports.
import { Fragment, useEffect, useMemo, useState } from "react";
import { api, HostFinding, HostsView, NetHost, NewDeviceEvent, ScanReport, User } from "../api";
import { ago, uptime } from "../format";
import { Icon } from "../icons";
import { Modal, PageHeader, PageLoading, Tile, rowActivate } from "../ui";

type Filter = "all" | "online" | "unknown" | "new" | "flagged";
type Sort = "ip" | "first" | "last" | "name";

const sevTone: Record<HostFinding["severity"], string> = { high: "bad", medium: "warn", low: "" };

function ipKey(ip?: string): number {
  if (!ip) return Number.MAX_SAFE_INTEGER;
  const p = ip.split(".").map(Number);
  return p.length === 4 && p.every((n) => n >= 0 && n < 256) ? ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3] : Number.MAX_SAFE_INTEGER - 1;
}

/** since says how long a device has been on the network: "3d 4h", "45 min", "just joined". */
function since(iso: string): string {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 120) return "just joined";
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return uptime(s);
}

function randomMAC(mac: string): boolean {
  const b = parseInt(mac.slice(0, 2), 16);
  return !Number.isNaN(b) && (b & 2) !== 0 && (b & 1) === 0;
}

export function Hosts({ tick, user }: { tick: number; user: User }) {
  const [view, setView] = useState<HostsView | null>(null);
  const [events, setEvents] = useState<NewDeviceEvent[]>([]);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [sort, setSort] = useState<Sort>("ip");
  const [only, setOnly] = useState<HostFinding | null>(null);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ macs: string[]; title: string } | null>(null);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const canApprove = user.role !== "viewer";
  const isAdmin = user.role === "admin";

  const load = () => {
    api<HostsView>("GET", "/api/hosts").then((v) => { setView(v); setErr(""); }).catch((e) => setErr((e as Error).message));
    api<{ events: NewDeviceEvent[] }>("GET", "/api/hosts/events").then((r) => setEvents(r.events)).catch(() => {});
  };
  useEffect(load, [tick]);

  const byMAC = useMemo(() => new Map((view?.hosts ?? []).map((h) => [h.mac, h])), [view]);
  const shown = useMemo(() => {
    if (!view) return [];
    const s = q.trim().toLowerCase();
    const day = Date.now() - 86400_000;
    const inFinding = only ? new Set(only.macs) : null;
    const rows = view.hosts.filter((h) =>
      (!inFinding || inFinding.has(h.mac)) &&
      (filter === "all" || (filter === "online" && h.online) || (filter === "unknown" && !h.approved) ||
        (filter === "new" && new Date(h.first_seen).getTime() > day) || (filter === "flagged" && (h.flags?.length ?? 0) > 0)) &&
      (!s || [h.ip, h.mac, h.name, h.vendor, h.network, h.note, ...(h.ips ?? [])].some((v) => v?.toLowerCase().includes(s))));
    const cmp: Record<Sort, (a: NetHost, b: NetHost) => number> = {
      ip: (a, b) => ipKey(a.ip) - ipKey(b.ip),
      first: (a, b) => b.first_seen.localeCompare(a.first_seen),
      last: (a, b) => b.last_seen.localeCompare(a.last_seen),
      name: (a, b) => (a.name || "~").localeCompare(b.name || "~"),
    };
    return rows.sort(cmp[sort]);
  }, [view, q, filter, sort, only]);

  if (!view) return <PageLoading title="IP Scanner" err={err} />;

  const approve = async (macs: string[], approved: boolean, why = "") => {
    setMsg(null);
    try {
      const r = await api<{ changed: number }>("POST", "/api/hosts/approve", { macs, approved, note: why });
      setMsg({ ok: true, text: approved ? `Approved ${r.changed} device${r.changed === 1 ? "" : "s"} as known.` : `Marked ${r.changed} device${r.changed === 1 ? "" : "s"} as unknown.` });
      setSel(new Set());
      load();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };
  const forget = async (mac: string) => {
    try {
      await api("DELETE", `/api/hosts/${encodeURIComponent(mac)}`);
      setOpen(null);
      load();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };
  const toggle = (mac: string) => setSel((old) => { const n = new Set(old); n.has(mac) ? n.delete(mac) : n.add(mac); return n; });
  const st = view.stats;
  const unknownOnline = view.hosts.filter((h) => h.online && !h.approved).map((h) => h.mac);
  const newEvents = events.filter((e) => { const h = byMAC.get(e.fields?.mac ?? ""); return h && !h.approved; }).slice(0, 6);

  return (
    <>
      <PageHeader title="IP Scanner">
        {canApprove && unknownOnline.length > 0 && st.approved === 0 && (
          <button onClick={() => setConfirm({ macs: unknownOnline, title: `Approve all ${unknownOnline.length} devices online now?` })}>
            <Icon name="check" size={15} />Approve everything online
          </button>
        )}
      </PageHeader>
      <p className="muted lede">
        Every device NCC has seen, by MAC: its address, how long it has been on the network, and whether you know it. NCC adds devices from
        the routers, switches and DHCP servers it reads, and records when each first appeared; a device it has never seen raises a new-device
        alert (also sent to your SIEM).
      </p>
      {err && <div role="alert" className="error block">{err}</div>}
      {view.sources === 0 && (
        <div className="banner warn"><Icon name="alert" size={16} /><span>No router, switch or DHCP server is connected yet, so nothing is listed. Add one in Settings.</span>
          <a href="#/settings">Settings →</a></div>
      )}

      <div className="tiles">
        <Tile label="Devices seen" icon="devices" iconTone="c1" value={st.total} sub={`${st.approved} approved as known`} />
        <Tile label="Online now" icon="client" iconTone="c2" value={st.online} sub={`${st.total - st.online} offline`} />
        <button className={`tile tile-btn ${st.unknown ? "bad" : "good"} ${filter === "unknown" ? "on" : ""}`} onClick={() => { setFilter(filter === "unknown" ? "all" : "unknown"); setOnly(null); }}>
          <div className="tile-top"><span className="tile-label">Unknown online</span><span className={`tile-icon ${st.unknown ? "bad" : "good"}`}><Icon name="shield" size={17} /></span></div>
          <div className="tile-value">{st.unknown}</div>
          <div className="muted small">{st.unknown ? "not approved yet" : "every device online is known"}</div>
        </button>
        <button className={`tile tile-btn ${st.new_24h ? "warn" : ""} ${filter === "new" ? "on" : ""}`} onClick={() => { setFilter(filter === "new" ? "all" : "new"); setOnly(null); }}>
          <div className="tile-top"><span className="tile-label">New in 24 hours</span><span className="tile-icon c4"><Icon name="sparkle" size={17} /></span></div>
          <div className="tile-value">{st.new_24h}</div>
          <div className="muted small">first seen today</div>
        </button>
      </div>

      {msg && <div className={`banner ${msg.ok ? "good" : "bad"}`}><Icon name={msg.ok ? "check" : "alert"} size={16} /><span>{msg.text}</span></div>}

      <div className="two">
        <section className="card">
          <h2><Icon name="shield" size={16} /> Rogue device hunt</h2>
          {view.findings.length === 0 ? (
            <div className="empty"><Icon name="check" size={20} className="icon" /><span>Nothing suspicious: every device online is approved and no address is shared.</span></div>
          ) : (
            <ul className="list hunt">
              {view.findings.map((f) => (
                <li key={f.code} className={only?.code === f.code ? "on" : ""}>
                  <span className={`dot ${sevTone[f.severity]}`} />
                  <span className="grow-col"><strong>{f.title}</strong> <span className="muted small">{f.macs.length} device{f.macs.length === 1 ? "" : "s"}</span>
                    <div className="small">{f.detail}</div></span>
                  <button className="link" onClick={() => { setOnly(only?.code === f.code ? null : f); setFilter("all"); }}>{only?.code === f.code ? "Show all" : "Show"}</button>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="card">
          <h2><Icon name="alert" size={16} /> New devices</h2>
          {newEvents.length === 0 ? (
            <p className="muted">No new devices waiting for a look. When a device NCC has never seen joins, it shows up here and on the Dashboard.</p>
          ) : (
            <ul className="list">
              {newEvents.map((e) => {
                const h = byMAC.get(e.fields?.mac ?? "")!;
                return (
                  <li key={e.id}>
                    <span className="dot warn" />
                    <span className="grow-col"><strong>{h.name || e.fields?.name || "unnamed device"}</strong>{" "}
                      <span className="mono small">{h.ip || e.fields?.ip}</span>
                      <div className="muted small">{h.vendor ? `${h.vendor} · ` : ""}{h.mac} · joined {ago(e.time)}</div></span>
                    {canApprove && <button className="link" onClick={() => approve([h.mac], true)}>Approve</button>}
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>

      <div className="toolbar">
        <input placeholder="Search IP, MAC, name, vendor or network" aria-label="Search IP, MAC, name, vendor or network" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="seg" role="group" aria-label="Filter">
          {([["all", "All"], ["online", "Online"], ["unknown", "Unknown"], ["new", "New"], ["flagged", "Flagged"]] as const).map(([k, l]) => (
            <button key={k} className={filter === k ? "on" : ""} onClick={() => { setFilter(k); setOnly(null); }}>{l}</button>
          ))}
        </div>
        <select value={sort} onChange={(e) => setSort(e.target.value as Sort)} aria-label="Sort">
          <option value="ip">Sort by address</option>
          <option value="first">Newest first</option>
          <option value="last">Last seen</option>
          <option value="name">Name</option>
        </select>
        <span className="muted">{shown.length} of {view.hosts.length}{only && <> · {only.title.toLowerCase()} <button className="link" onClick={() => setOnly(null)}>clear</button></>}</span>
      </div>
      {canApprove && sel.size > 0 && (
        <div className="iot-bulk">
          <strong>{sel.size} selected</strong>
          <button className="primary" onClick={() => setConfirm({ macs: [...sel], title: `Approve ${sel.size} device${sel.size === 1 ? "" : "s"} as known?` })}>Approve</button>
          <button onClick={() => approve([...sel], false)}>Mark unknown</button>
          <button className="link" onClick={() => setSel(new Set())}>Clear</button>
        </div>
      )}

      <div className="card flush">
        <table className="compact hosts-table">
          <thead>
            <tr>
              {canApprove && <th aria-label="Select" />}
              <th>Address</th><th>Device</th><th className="hide-sm">MAC</th><th className="hide-sm">Network</th><th>On network for</th><th className="hide-sm">Last seen</th><th className="hide-sm">Status</th><th>Known</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((h) => (
              <Fragment key={h.mac}>
                <tr className={`clickable ${sel.has(h.mac) ? "sel" : ""}`} {...rowActivate(() => setOpen(open === h.mac ? null : h.mac), open === h.mac)}>
                  {canApprove && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={sel.has(h.mac)} onChange={() => toggle(h.mac)} aria-label={`Select ${h.mac}`} /></td>}
                  <td className="mono">{h.ip || "—"}</td>
                  <td>
                    <div className="iot-name">
                      <strong>{h.name || <span className="muted">unnamed</span>}</strong>
                      {h.vendor && <span className="muted small">{h.vendor}</span>}
                    </div>
                  </td>
                  <td className="mono small hide-sm">{h.mac}{!h.approved && randomMAC(h.mac) && <> <span className="pill" title="Locally administered (randomised) MAC">private</span></>}</td>
                  <td className="small hide-sm">{h.network || (h.lease ? h.lease.server : "—")}{h.vlan ? <span className="muted"> · VLAN {h.vlan}</span> : null}</td>
                  <td className="small" title={`First seen ${new Date(h.first_seen).toLocaleString()}`}>{since(h.first_seen)}</td>
                  <td className="small hide-sm">{h.online ? "now" : ago(h.last_seen)}</td>
                  <td className="hide-sm">{h.online ? <span className="pill good">online</span> : <span className="pill">offline</span>}</td>
                  <td>
                    {h.approved ? <span className="pill good">known</span>
                      : h.flags?.some((f) => f === "duplicate_ip" || f === "wrong_subnet") ? <span className="pill bad">suspicious</span>
                        : <span className="pill warn">unknown</span>}
                  </td>
                </tr>
                {open === h.mac && (
                  <tr className="detail">
                    <td colSpan={canApprove ? 9 : 8}>
                      <dl className="kv">
                        <dt>First seen</dt><dd>{new Date(h.first_seen).toLocaleString()} ({ago(h.first_seen)})</dd>
                        <dt>Last seen</dt><dd>{h.online ? "online now" : new Date(h.last_seen).toLocaleString()}</dd>
                        {h.ips && h.ips.length > 1 && <><dt>Addresses used</dt><dd className="mono">{h.ips.join(", ")}</dd></>}
                        <dt>Seen by</dt><dd>{h.source || "—"}</dd>
                        {h.lease && <><dt>DHCP lease</dt><dd>{h.lease.server}{h.lease.reservation ? " (reservation)" : h.lease.expires ? `, expires ${new Date(h.lease.expires).toLocaleString()}` : ""}</dd></>}
                        <dt>Connection</dt><dd>{h.wired ? "wired" : "wireless"}</dd>
                        {h.approved && <><dt>Approved</dt><dd>by {h.approved_by}{h.approved_at && ` ${ago(h.approved_at)}`}{h.note && ` · ${h.note}`}</dd></>}
                      </dl>
                      <div className="row" style={{ marginTop: 10 }}>
                        {canApprove && !h.approved && <button className="primary" onClick={() => setConfirm({ macs: [h.mac], title: `Approve ${h.name || h.mac} as known?` })}>Approve…</button>}
                        {canApprove && h.approved && <button onClick={() => approve([h.mac], false)}>Mark unknown</button>}
                        {isAdmin && <button className="danger" onClick={() => forget(h.mac)}>Forget</button>}
                      </div>
                      {isAdmin && <p className="muted small">Forget removes the device from this list; it is reported as new if it comes back.</p>}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
            {shown.length === 0 && <tr><td colSpan={9} className="muted">{view.hosts.length ? "Nothing matches." : "No devices seen yet."}</td></tr>}
          </tbody>
        </table>
      </div>

      {isAdmin && <Sweep />}

      {confirm && (
        <Modal title={confirm.title} onClose={() => setConfirm(null)}>
          <p>Approved devices count as known: they stop being flagged as unknown, and the rogue device hunt leaves them out.
            {confirm.macs.length > 1 && " Only approve devices you recognise."}</p>
          <ul className="plain small hunt-confirm">
            {confirm.macs.slice(0, 12).map((m) => { const h = byMAC.get(m); return <li key={m}><span className="mono">{h?.ip || "—"}</span> {h?.name || "unnamed"} <span className="mono muted">{m}</span></li>; })}
            {confirm.macs.length > 12 && <li className="muted">and {confirm.macs.length - 12} more</li>}
          </ul>
          <label>Note (optional)<input value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Derek's phone" maxLength={500} /></label>
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button onClick={() => setConfirm(null)}>Cancel</button>
            <button className="primary" onClick={() => { approve(confirm.macs, true, note); setConfirm(null); setNote(""); }}>Approve</button>
          </div>
        </Modal>
      )}
    </>
  );
}

/** Sweep probes a subnet from the NCC server and lists every address that answers. */
function Sweep() {
  const [subnet, setSubnet] = useState("");
  const [busy, setBusy] = useState(false);
  const [rep, setRep] = useState<ScanReport | null>(null);
  const [err, setErr] = useState("");
  const run = async () => {
    setBusy(true); setErr("");
    try { setRep(await api<ScanReport>("POST", "/api/hosts/scan", { subnet })); } catch (e) { setErr((e as Error).message); }
    setBusy(false);
  };
  const unmanaged = rep?.results.filter((r) => r.unmanaged).length ?? 0;
  return (
    <section className="card" style={{ marginTop: 18 }}>
      <h2><Icon name="search" size={16} /> Sweep a subnet</h2>
      <p className="muted small">NCC knocks on a few common ports of every address from its own server (no ping needed) and lists the addresses
        that answer. Addresses no router, switch or DHCP server reports are marked: a device behind a third-party switch, or one that is hiding.
        Private subnets only, up to a /22.</p>
      <div className="toolbar">
        <input placeholder="192.168.1.0/24" aria-label="192.168.1.0/24" value={subnet} onChange={(e) => setSubnet(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && subnet) run(); }} />
        <button className="primary" onClick={run} disabled={busy || !subnet}>{busy ? "Sweeping…" : "Sweep"}</button>
        {rep && <span className="muted">{rep.results.length} of {rep.addresses} addresses answered{unmanaged ? `, ${unmanaged} not reported by anything else` : ""}</span>}
      </div>
      {err && <div role="alert" className="error block">{err}</div>}
      {rep && rep.results.length > 0 && (
        <div className="scroll-x">
          <table className="compact">
            <thead><tr><th>Address</th><th>Name</th><th>Open ports</th><th>Device NCC knows</th></tr></thead>
            <tbody>
              {rep.results.map((r) => (
                <tr key={r.ip}>
                  <td className="mono">{r.ip}</td>
                  <td className="small">{r.name || "—"}</td>
                  <td className="mono small">{r.ports.length ? r.ports.join(", ") : "none open"}</td>
                  <td>{r.unmanaged ? <span className="pill warn">not reported</span> : <span className="small">{r.known_as || r.mac}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
