// Firewall page: the router's firewall policies or legacy rule sets, the zone-to-zone policy
// matrix, and its port forwards, with zones, groups and clients named. Admins can edit, add and
// delete their own rules; every change is previewed first. Admins can also add, edit and delete port forwards, address and port objects and static routes.
import { Fragment, useEffect, useMemo, useState } from "react";
import { api, EndpointChange, Firewall as FirewallData, FirewallEndpoint, FirewallGroup, FirewallPlan, FirewallRequest, FirewallRule, FirewallZone, PortForward, PortForwardSpec, StaticRoute, User } from "../api";
import { Icon } from "../icons";
import { Modal, Tile } from "../ui";

const actionTone: Record<string, string> = { allow: "good", block: "bad", reject: "warn" };

function Endpoint({ e, zones }: { e: FirewallEndpoint; zones: boolean }) {
  return (
    <span className="fw-ep">
      {zones && e.zone && <span className="pill">{e.zone}</span>}
      <span>{e.negate && <span className="muted">not </span>}{e.match}</span>
      {e.port && <span className="muted small mono">port {e.port}</span>}
    </span>
  );
}

function matches(q: string, ...vals: (string | undefined)[]) {
  return !q || vals.some((v) => v?.toLowerCase().includes(q));
}

export function Firewall({ tick, user }: { tick: number; user: User }) {
  const [data, setData] = useState<FirewallData[] | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [enabledOnly, setEnabledOnly] = useState(true);
  const [builtin, setBuiltin] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [pair, setPair] = useState<{ src: string; dst: string } | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [notice, setNotice] = useState("");
  const [reload, setReload] = useState(0);
  const isAdmin = user.role === "admin";
  const closeDialog = (msg?: string) => {
    setDialog(null);
    if (msg) { setNotice(msg); setReload((n) => n + 1); }
  };

  useEffect(() => {
    api<FirewallData[]>("GET", "/api/firewall").then((d) => { setData(d); setErr(""); }).catch((e) => setErr((e as Error).message));
  }, [tick, reload]);

  const all = data ?? [];
  const many = all.length > 1;
  const zones = all.some((f) => f.mode === "zones");
  const rules = all.flatMap((f) => f.rules);
  const forwards = all.flatMap((f) => f.forwards);
  const groups = all.flatMap((f) => f.groups ?? []);
  const routes = all.flatMap((f) => f.routes ?? []);
  const s = q.trim().toLowerCase();

  const zoneList = all.flatMap((f) => f.zones ?? []);
  const shownRules = useMemo(() => rules.filter((r) =>
    (pair || ((!enabledOnly || r.enabled) && (builtin || !r.builtin))) &&
    (!pair || (r.source.zone_id === pair.src && r.destination.zone_id === pair.dst)) &&
    matches(s, r.name, r.description, r.ruleset, r.protocol, r.action, r.source.zone, r.source.match, r.source.port,
      r.destination.zone, r.destination.match, r.destination.port)), [rules, enabledOnly, builtin, s, pair]);
  const shownForwards = useMemo(() => forwards.filter((f) =>
    (!enabledOnly || f.enabled) &&
    matches(s, f.name, f.external_port, f.forward_ip, f.forward_port, f.forward_client, f.source, f.protocol)), [forwards, enabledOnly, s]);

  const custom = rules.filter((r) => !r.builtin);
  const builtinCount = rules.length - custom.length;
  const blocking = custom.filter((r) => r.enabled && r.action !== "allow").length;
  const fwdOn = forwards.filter((f) => f.enabled).length;

  if (data && all.length === 0) {
    return (
      <>
        <h1>Firewall</h1>
        <div className="banner warn">No firewall data yet. Add your UniFi console in <a href="#/settings">Settings</a>; rules appear after the next poll.</div>
      </>
    );
  }

  return (
    <>
      <h1>Firewall</h1>
      <p className="muted">
        The firewall rules and port forwards your router has, read from it on every poll.
        {isAdmin ? " Admins can edit, add and delete their own rules here; NCC shows what will change before it touches the router." : ""}
        {" "}Built-in rules and port forwards are changed in UniFi Network under Settings › Security{zones ? " › Firewall policies" : ""} and Settings › Routing › Port forwarding.
      </p>
      {err && <div className="banner bad" role="alert">Could not load firewall rules: {err}</div>}
      {all.flatMap((f) => (f.notes ?? []).map((n) => (
        <div key={f.target + n} className="banner warn"><Icon name="alert" size={16} />{many ? `${f.target}: ` : ""}{n}</div>
      )))}

      {notice && <div className="banner good" role="status"><Icon name="check" size={16} />{notice}</div>}

      <div className="tiles">
        <Tile label="Your rules enabled" icon="firewall" value={<>{custom.filter((r) => r.enabled).length}<small> / {custom.length}</small></>}
          sub={builtinCount ? `plus ${builtinCount} built-in` : zones ? "zone-based firewall" : "rule sets"} />
        <Tile label="Blocking rules on" icon="alert" tone={blocking ? "bad" : undefined} value={blocking}
          sub="block or reject" />
        <Tile label="Port forwards on" icon="internet" tone={fwdOn ? "warn" : "good"} value={<>{fwdOn}<small> / {forwards.length}</small></>}
          sub={fwdOn ? "open to the internet" : "nothing open from outside"} />
      </div>

      {zones && zoneList.length > 0 && (
        <ZoneMatrix fws={all.filter((f) => f.zones?.length)} pair={pair} onPick={(p) => { setPair(p); setOpen(null); }} />
      )}

      <div className="toolbar">
        <input placeholder="Search name, address, port or network" aria-label="Search name, address, port or network" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check"><input type="checkbox" checked={enabledOnly} onChange={(e) => setEnabledOnly(e.target.checked)} /> Enabled only</label>
        {builtinCount > 0 && (
          <label className="check"><input type="checkbox" checked={builtin} onChange={(e) => setBuiltin(e.target.checked)} /> Show built-in rules</label>
        )}
      </div>

      <div className="card flush">
        <div className="card-head fw-head">
          <h2>Firewall rules</h2>
          <span className="muted small">{shownRules.length} of {rules.length}{zones ? " · zone-based firewall" : ""}</span>
          {pair && (
            <button type="button" className="link" onClick={() => setPair(null)}>
              {zoneName(zoneList, pair.src)} → {zoneName(zoneList, pair.dst)} ✕
            </button>
          )}
          {isAdmin && all.filter((f) => f.can_create).map((f) => (
            <button key={f.target} type="button" className="primary" onClick={() => setDialog({ kind: "create", fw: f })}>
              <Icon name="plus" size={14} /> Add policy{many ? ` on ${f.target}` : ""}
            </button>
          ))}
        </div>
        <table className="fw-table">
          <thead>
            <tr>
              {many && <th>Router</th>}
              <th>Name</th><th>Action</th>{!zones && <th>Rule set</th>}<th>Source</th><th>Destination</th><th>Protocol</th><th>Status</th>
            </tr>
          </thead>
          <tbody>
            {shownRules.map((r) => <RuleRow key={r.target + r.id} r={r} many={many} zones={zones} open={open === r.target + r.id}
              fw={isAdmin && !r.builtin ? all.find((f) => f.target === r.target && f.writable) : undefined} onAct={(kind) => {
                const fw = all.find((f) => f.target === r.target);
                if (fw) setDialog({ kind, fw, rule: r });
              }}
              onToggle={() => setOpen(open === r.target + r.id ? null : r.target + r.id)} />)}
            {shownRules.length === 0 && (
              <tr><td colSpan={8} className="muted">
                {rules.length === 0 ? "The router reported no firewall rules." : "No rules match. Clear the search or untick Enabled only."}
              </td></tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="card flush">
        <div className="card-head fw-head">
          <h2>Port forwarding</h2>
          <span className="muted small">{shownForwards.length} of {forwards.length}</span>
          {isAdmin && all.filter((f) => f.can_forward && f.writable).map((f) => (
            <button key={f.target} type="button" className="primary" onClick={() => setDialog({ kind: "fwd-create", fw: f })}>
              <Icon name="plus" size={14} /> Add port forward{many ? ` on ${f.target}` : ""}
            </button>
          ))}
        </div>
        <table className="fw-table">
          <thead>
            <tr>
              {many && <th>Router</th>}
              <th>Name</th><th>WAN</th><th>Protocol</th><th>External port</th><th>Forward to</th><th>Allowed from</th><th>Status</th>{isAdmin && <th></th>}
            </tr>
          </thead>
          <tbody>
            {shownForwards.map((f) => {
              const fw = isAdmin ? all.find((x) => x.target === f.target && x.can_forward && x.writable) : undefined;
              return <ForwardRow key={f.target + f.id} f={f} many={many} editable={isAdmin} onAct={fw ? (kind) => setDialog({ kind, fw, forward: f }) : undefined} />;
            })}
            {shownForwards.length === 0 && (
              <tr><td colSpan={9} className="muted">
                {forwards.length === 0 ? "No port forwards: nothing on your network is reachable from the internet through the router." : "No port forwards match."}
              </td></tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="card flush">
        <div className="card-head fw-head">
          <h2>Objects</h2>
          <span className="muted small">{groups.length} address and port groups that rules and forwards use</span>
          {isAdmin && all.filter((f) => f.can_objects && f.writable).map((f) => (
            <button key={f.target} type="button" className="primary" onClick={() => setDialog({ kind: "obj-create", fw: f })}>
              <Icon name="plus" size={14} /> Add object{many ? ` on ${f.target}` : ""}
            </button>
          ))}
        </div>
        <table className="fw-table">
          <thead><tr>{many && <th>Router</th>}<th>Name</th><th>Type</th><th>Entries</th><th>Used by</th>{isAdmin && <th></th>}</tr></thead>
          <tbody>
            {groups.filter((g) => matches(s, g.name, g.members.join(" "))).map((g) => {
              const fw = isAdmin ? all.find((x) => x.target === g.target && x.can_objects && x.writable) : undefined;
              return (
                <tr key={g.target + g.id}>
                  {many && <td>{g.target}</td>}
                  <td><strong>{g.name}</strong></td>
                  <td>{g.type === "port" ? "Ports" : "Addresses"}</td>
                  <td className="mono">{g.members.join(", ")}</td>
                  <td className="small">{g.used_by?.length ? g.used_by.join(", ") : <span className="muted">not used</span>}</td>
                  {isAdmin && <td>{fw && (
                    <span className="row">
                      <button type="button" onClick={() => setDialog({ kind: "obj-edit", fw, group: g })}><Icon name="edit" size={14} /> Edit</button>
                      <button type="button" onClick={() => setDialog({ kind: "obj-delete", fw, group: g })}>Delete…</button>
                    </span>
                  )}</td>}
                </tr>
              );
            })}
            {groups.length === 0 && <tr><td colSpan={6} className="muted">The router has no address or port objects.</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="card flush">
        <div className="card-head fw-head">
          <h2>Static routes</h2>
          <span className="muted small">{routes.length} in the routing table</span>
          {isAdmin && all.filter((f) => f.can_route && f.writable).map((f) => (
            <button key={f.target} type="button" className="primary" onClick={() => setDialog({ kind: "route-create", fw: f })}>
              <Icon name="plus" size={14} /> Add route{many ? ` on ${f.target}` : ""}
            </button>
          ))}
        </div>
        <table className="fw-table">
          <thead><tr>{many && <th>Router</th>}<th>Name</th><th>Destination</th><th>Next hop</th><th>Distance</th><th>Status</th>{isAdmin && <th></th>}</tr></thead>
          <tbody>
            {routes.filter((r) => matches(s, r.name, r.network, r.next_hop)).map((r) => {
              const fw = isAdmin ? all.find((x) => x.target === r.target && x.can_route && x.writable) : undefined;
              return (
                <tr key={r.target + r.id} className={r.enabled ? "" : "fw-off"}>
                  {many && <td>{r.target}</td>}
                  <td><strong>{r.name}</strong></td>
                  <td className="mono">{r.network}</td>
                  <td>{r.type === "blackhole" ? <span className="pill warn">drop</span> : <span className="mono">{r.next_hop || r.type}</span>}</td>
                  <td>{r.distance}</td>
                  <td>{r.enabled ? <span className="pill good">on</span> : <span className="pill">off</span>}</td>
                  {isAdmin && <td>{fw && r.type !== "interface" && (
                    <span className="row">
                      <button type="button" onClick={() => setDialog({ kind: "route-edit", fw, route: r })}><Icon name="edit" size={14} /> Edit</button>
                      <button type="button" onClick={() => setDialog({ kind: "route-delete", fw, route: r })}>Delete…</button>
                    </span>
                  )}</td>}
                </tr>
              );
            })}
            {routes.length === 0 && <tr><td colSpan={7} className="muted">No static routes: the router uses only its connected networks and its default route.</td></tr>}
          </tbody>
        </table>
      </div>
      {dialog && (
        dialog.kind.startsWith("obj-") ? <ObjectDialog d={dialog} onClose={closeDialog} />
        : dialog.kind.startsWith("route-") ? <RouteDialog d={dialog} onClose={closeDialog} />
        : dialog.kind.startsWith("fwd-") ? (
          <ForwardDialog d={dialog} onClose={(msg) => {
            setDialog(null);
            if (msg) { setNotice(msg); setReload((n) => n + 1); }
          }} />
        ) : <FirewallDialog d={dialog} zones={dialog.fw.zones ?? []} onClose={(msg) => {
          setDialog(null);
          if (msg) { setNotice(msg); setReload((n) => n + 1); }
        }} />
      )}
    </>
  );
}

type Dialog = {
  kind: "edit" | "delete" | "create" | "fwd-create" | "fwd-edit" | "fwd-delete" | "obj-create" | "obj-edit" | "obj-delete" | "route-create" | "route-edit" | "route-delete";
  fw: FirewallData; rule?: FirewallRule; forward?: PortForward; group?: FirewallGroup; route?: StaticRoute;
};

function zoneName(zones: FirewallZone[], id: string) {
  return zones.find((z) => z.id === id)?.name ?? id;
}

/** ZoneMatrix is the zone-to-zone policy grid: for each source and destination zone, how many of the admin's
 *  own policies allow or block, and what the router's built-in policy does by default. Click a cell to list its policies. */
function ZoneMatrix({ fws, pair, onPick }: { fws: FirewallData[]; pair: { src: string; dst: string } | null; onPick: (p: { src: string; dst: string } | null) => void }) {
  return (
    <>
      {fws.map((f) => {
        const zs = f.zones ?? [];
        const cell = (src: string, dst: string) => {
          const rs = f.rules.filter((r) => r.source.zone_id === src && r.destination.zone_id === dst);
          const mine = rs.filter((r) => !r.builtin && r.enabled);
          const def = rs.filter((r) => r.builtin).sort((a, b) => b.index - a.index).pop();
          return {
            allow: mine.filter((r) => r.action === "allow").length,
            block: mine.filter((r) => r.action !== "allow").length,
            off: rs.filter((r) => !r.builtin && !r.enabled).length,
            def: def?.action, total: rs.length,
          };
        };
        return (
          <div className="card flush" key={f.target}>
            <div className="card-head fw-head">
              <h2>Zone policies{fws.length > 1 ? ` · ${f.target}` : ""}</h2>
              <span className="muted small">traffic from the row zone to the column zone</span>
            </div>
            <div className="fw-matrix-wrap">
              <table className="fw-matrix">
                <thead>
                  <tr><th>From ↓ / To →</th>{zs.map((z) => <th key={z.id} title={z.networks.join(", ")}>{z.name}</th>)}</tr>
                </thead>
                <tbody>
                  {zs.map((src) => (
                    <tr key={src.id}>
                      <th title={src.networks.join(", ") || "no networks"}>{src.name}</th>
                      {zs.map((dst) => {
                        const c = cell(src.id, dst.id);
                        const on = pair?.src === src.id && pair?.dst === dst.id;
                        return (
                          <td key={dst.id} className={`fw-cell ${on ? "on" : ""}`}>
                            {c.total === 0 ? <span className="muted">·</span> : (
                              <button type="button" className="fw-cellbtn" aria-pressed={on} onClick={() => onPick(on ? null : { src: src.id, dst: dst.id })}
                                title={`${src.name} → ${dst.name}: ${c.total} polic${c.total === 1 ? "y" : "ies"}`}>
                                {c.allow > 0 && <span className="pill good">{c.allow} allow</span>}
                                {c.block > 0 && <span className="pill bad">{c.block} block</span>}
                                {c.allow === 0 && c.block === 0 && c.def && <span className={`pill ${actionTone[c.def] ?? ""} fw-def`}>{c.def}</span>}
                                {c.off > 0 && <span className="muted small">{c.off} off</span>}
                              </button>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="muted small fw-matrix-note">Pills count your enabled policies; a faded pill is the router's built-in policy for that pair. A dot means no policy is listed, so the router's default applies.</p>
          </div>
        );
      })}
    </>
  );
}

function FirewallDialog({ d, zones, onClose }: { d: Dialog; zones: FirewallZone[]; onClose: (msg?: string) => void }) {
  const r = d.rule;
  const [name, setName] = useState(r?.name ?? "");
  const [desc, setDesc] = useState(r?.description ?? "");
  const [action, setAction] = useState(r?.action ?? "block");
  const [enabled, setEnabled] = useState(r?.enabled ?? true);
  const [logging, setLogging] = useState(!!r?.logging);
  const [src, setSrc] = useState(zones[0]?.id ?? "");
  const [dst, setDst] = useState(zones[1]?.id ?? zones[0]?.id ?? "");
  const [proto, setProto] = useState("all");
  const [port, setPort] = useState("");
  const [plan, setPlan] = useState<FirewallPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const editEnds = d.kind === "edit" && d.fw.mode === "zones" && !!r?.source.addr_kind;
  const src0 = useMemo(() => (r ? epInit(r.source) : null), [r]);
  const dst0 = useMemo(() => (r ? epInit(r.destination) : null), [r]);
  const [srcEp, setSrcEp] = useState<EpState | null>(src0);
  const [dstEp, setDstEp] = useState<EpState | null>(dst0);
  const [protoSel, setProtoSel] = useState(r ? protoOf(r.protocol) : "all");
  const groups = d.fw.groups ?? [];

  const body = (): FirewallRequest => {
    const b: FirewallRequest = { target_id: d.fw.target_id };
    if (d.kind === "create") {
      b.new = { name, description: desc, action, source_zone: src, dest_zone: dst, protocol: proto, dest_port: port, logging, enabled };
      return b;
    }
    b.rule_id = r!.id;
    if (d.kind === "delete") { b.delete = true; return b; }
    if (name.trim() !== r!.name) b.name = name.trim();
    if (desc.trim() !== (r!.description ?? "")) b.description = desc.trim();
    if (action !== r!.action) b.action = action;
    if (enabled !== r!.enabled) b.enabled = enabled;
    if (logging !== !!r!.logging) b.logging = logging;
    if (editEnds) {
      if (protoSel !== protoOf(r!.protocol)) b.protocol = protoSel;
      const sc = epDiff(src0!, srcEp!), dc = epDiff(dst0!, dstEp!);
      if (sc) b.source = sc;
      if (dc) b.destination = dc;
    }
    return b;
  };
  const review = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true); setErr("");
    try { setPlan(await api<FirewallPlan>("POST", "/api/firewall/plan", body())); } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };
  const apply = async () => {
    setBusy(true); setErr("");
    try {
      await api("POST", "/api/firewall/apply", body());
      onClose(`${plan?.summary ?? "Change"} was sent to ${d.fw.target}. The table updates after the next refresh.`);
      return;
    } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };

  const title = d.kind === "create" ? `Add policy on ${d.fw.target}` : d.kind === "delete" ? `Delete ${r!.name}` : `Edit ${r!.name}`;
  const form = d.kind !== "delete";
  const legacy = d.fw.mode === "legacy";
  return (
    <Modal title={title} onClose={() => onClose()}>
      <form onSubmit={review} className="fw-form">
        {form && (
          <>
            <label>Name<input value={name} onChange={(e) => { setName(e.target.value); setPlan(null); }} required maxLength={128} /></label>
            {!legacy && <label>Description<input value={desc} onChange={(e) => { setDesc(e.target.value); setPlan(null); }} /></label>}
            {d.kind === "create" && (
              <div className="row">
                <label>From zone<select value={src} onChange={(e) => { setSrc(e.target.value); setPlan(null); }}>{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>
                <label>To zone<select value={dst} onChange={(e) => { setDst(e.target.value); setPlan(null); }}>{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>
              </div>
            )}
            <div className="row">
              <label>Action
                <select value={action} onChange={(e) => { setAction(e.target.value); setPlan(null); }}>
                  <option value="allow">Allow</option><option value="block">Block (drop)</option><option value="reject">Reject (tell the sender)</option>
                </select>
              </label>
              {d.kind === "create" && (
                <>
                  <label>Protocol
                    <select value={proto} onChange={(e) => { setProto(e.target.value); setPlan(null); }}>
                      <option value="all">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp_udp">TCP/UDP</option><option value="icmp">ICMP</option>
                    </select>
                  </label>
                  <label>Destination port<input placeholder="any, or 443, 80,443, 8000-8100" aria-label="any, or 443, 80,443, 8000-8100" value={port} onChange={(e) => { setPort(e.target.value); setPlan(null); }} /></label>
                </>
              )}
            </div>
            <div className="row">
              <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => { setEnabled(e.target.checked); setPlan(null); }} /> Enabled</label>
              <label className="check"><input type="checkbox" checked={logging} onChange={(e) => { setLogging(e.target.checked); setPlan(null); }} /> Log matching traffic</label>
            </div>
            {editEnds && srcEp && dstEp && (
              <>
                <label>Protocol
                  <select value={protoSel} onChange={(e) => { setProtoSel(e.target.value); setPlan(null); }}>
                    <option value="all">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp_udp">TCP/UDP</option><option value="icmp">ICMP</option>
                  </select>
                </label>
                <EndpointEditor title="From (source)" orig={r!.source} v={srcEp} set={(v) => { setSrcEp(v); setPlan(null); }} zones={zones} groups={groups} />
                <EndpointEditor title="To (destination)" orig={r!.destination} v={dstEp} set={(v) => { setDstEp(v); setPlan(null); }} zones={zones} groups={groups} />
              </>
            )}
            {d.kind === "create" && <p className="muted small">The new policy matches any address in the two zones. Narrow it to networks, clients or addresses in UniFi Network if you need to.</p>}
          </>
        )}
        {!form && !plan && <p style={{ marginTop: 0 }}>This removes the rule from the router. Review what happens first.</p>}
        {err && <div role="alert" className="error block" style={{ marginTop: 12 }}>{err}</div>}
        {plan ? (
          <div className="subcard">
            <h3 style={{ marginTop: 0 }}>What changes on {d.fw.target}</h3>
            <table className="vlan-plan">
              <thead><tr><th>Setting</th><th>Now</th><th>Becomes</th></tr></thead>
              <tbody>{plan.changes.map((c) => <tr key={c.setting}><td>{c.setting}</td><td>{c.from || "—"}</td><td><strong>{c.to}</strong></td></tr>)}</tbody>
            </table>
            {plan.warnings.map((w) => <div key={w} className="banner warn"><Icon name="alert" size={16} /><span>{w}</span></div>)}
            <div className="row">
              <button type="button" className={plan.kind === "delete" ? "danger-solid" : "primary"} disabled={busy} onClick={apply}>
                {busy ? "Applying…" : plan.kind === "delete" ? `Delete on ${d.fw.target}` : `Apply to ${d.fw.target}`}
              </button>
              <button type="button" onClick={() => setPlan(null)}>Back</button>
            </div>
          </div>
        ) : (
          <div className="row" style={{ marginTop: 14 }}>
            <button className="primary" disabled={busy}>{busy ? "Checking…" : "Review changes"}</button>
            <button type="button" onClick={() => onClose()}>Cancel</button>
          </div>
        )}
      </form>
    </Modal>
  );
}

function RuleRow({ r, many, zones, open, onToggle, fw, onAct }: {
  r: FirewallRule; many: boolean; zones: boolean; open: boolean; onToggle: () => void;
  fw?: FirewallData; onAct: (kind: "edit" | "delete") => void;
}) {
  const cols = 7 + (many ? 1 : 0) + (zones ? 0 : 1);
  return (
    <Fragment>
      <tr className={`clickable ${r.enabled ? "" : "fw-off"}`} onClick={onToggle}>
        {many && <td>{r.target}</td>}
        <td>
          <strong>{r.name}</strong>
          {r.builtin && <span className="pill fw-tag">built-in</span>}
          {r.description && <div className="muted small">{r.description}</div>}
        </td>
        <td><span className={`pill ${actionTone[r.action] ?? ""}`}>{r.action}</span></td>
        {!zones && <td className="mono">{r.ruleset}</td>}
        <td><Endpoint e={r.source} zones={zones} /></td>
        <td><Endpoint e={r.destination} zones={zones} /></td>
        <td>{r.protocol}{r.ip_version && <span className="muted small"> {r.ip_version}</span>}</td>
        <td>{r.enabled ? <span className="pill good">on</span> : <span className="pill">off</span>}</td>
      </tr>
      {open && (
        <tr className="detail">
          <td colSpan={cols}>
            <dl className="kv">
              <dt>Order</dt><dd className="mono">{r.index}</dd>
              <dt>Connection states</dt><dd>{r.states?.length ? r.states.join(", ") : "all"}</dd>
              <dt>Schedule</dt><dd>{r.schedule ?? "always"}</dd>
              <dt>Logging</dt><dd>{r.logging ? "on" : "off"}</dd>
              <dt>Rule id</dt><dd className="mono">{r.id}</dd>
            </dl>
            {fw && (
              <div className="row">
                <button type="button" onClick={() => onAct("edit")}><Icon name="edit" size={14} /> Edit</button>
                <button type="button" onClick={() => onAct("delete")}>Delete…</button>
              </div>
            )}
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function ForwardRow({ f, many, editable, onAct }: { f: PortForward; many: boolean; editable: boolean; onAct?: (kind: "fwd-edit" | "fwd-delete") => void }) {
  return (
    <tr className={f.enabled ? "" : "fw-off"}>
      {many && <td>{f.target}</td>}
      <td><strong>{f.name}</strong>{f.logging && <span className="pill fw-tag">logged</span>}</td>
      <td>{f.interface}{f.destination && <div className="muted small mono">{f.destination}</div>}</td>
      <td>{f.protocol}</td>
      <td className="mono">{f.external_port}</td>
      <td>
        <span className="mono">{f.forward_ip}:{f.forward_port}</span>
        {f.forward_client && <div className="muted small">{f.forward_client}</div>}
      </td>
      <td>{f.source === "Any" ? <span className="warn-text">Anyone</span> : f.source}</td>
      <td>{f.enabled ? <span className="pill good">on</span> : <span className="pill">off</span>}</td>
      {editable && (
        <td>
          {onAct && (
            <span className="row">
              <button type="button" onClick={() => onAct("fwd-edit")}><Icon name="edit" size={14} /> Edit</button>
              <button type="button" onClick={() => onAct("fwd-delete")}>Delete…</button>
            </span>
          )}
        </td>
      )}
    </tr>
  );
}

const wanOptions: [string, string][] = [["wan", "WAN"], ["wan2", "WAN2"], ["both", "Both WANs"], ["all", "All WANs"]];
const protoKey: Record<string, string> = { "TCP": "tcp", "UDP": "udp", "TCP/UDP": "tcp_udp" };

/** ForwardDialog adds, edits or deletes a port forward; the change is previewed before it is sent. */
function ForwardDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
  const f = d.forward;
  const [name, setName] = useState(f?.name === "(unnamed)" ? "" : f?.name ?? "");
  const [wan, setWan] = useState(f?.interface_key ?? "wan");
  const [proto, setProto] = useState(f ? protoKey[f.protocol] ?? "tcp_udp" : "tcp");
  const [ext, setExt] = useState(f?.external_port ?? "");
  const [ip, setIp] = useState(f?.forward_ip ?? "");
  const [fport, setFport] = useState(f?.forward_port ?? "");
  const [source, setSource] = useState(f ? f.source : "Any");
  const [enabled, setEnabled] = useState(f?.enabled ?? true);
  const [logging, setLogging] = useState(!!f?.logging);
  const [plan, setPlan] = useState<FirewallPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setPlan(null); };

  const body = (): FirewallRequest => {
    const b: FirewallRequest = { target_id: d.fw.target_id };
    if (f) b.forward_id = f.id;
    if (d.kind === "fwd-delete") { b.delete = true; return b; }
    const spec: PortForwardSpec = { name, enabled, interface: wan, protocol: proto, external_port: ext, forward_ip: ip, forward_port: fport || ext, logging };
    // a source limit that is an address group cannot be edited here; leave it alone unless it was changed
    if (!f || source.trim() !== f.source) spec.source = source.trim();
    b.forward = spec;
    return b;
  };
  const review = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true); setErr("");
    try { setPlan(await api<FirewallPlan>("POST", "/api/firewall/plan", body())); } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };
  const apply = async () => {
    setBusy(true); setErr("");
    try {
      await api("POST", "/api/firewall/apply", body());
      onClose(`${plan?.summary ?? "Change"} was sent to ${d.fw.target}. The table updates after the next refresh.`);
      return;
    } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };

  const del = d.kind === "fwd-delete";
  const title = d.kind === "fwd-create" ? `Add port forward on ${d.fw.target}` : del ? `Delete ${f!.name}` : `Edit ${f!.name}`;
  return (
    <Modal title={title} onClose={() => onClose()}>
      <form onSubmit={review} className="fw-form">
        {!del && (
          <>
            <label>Name<input value={name} onChange={(e) => reset(setName)(e.target.value)} required maxLength={128} /></label>
            <div className="row">
              <label>WAN<select value={wan} onChange={(e) => reset(setWan)(e.target.value)}>{wanOptions.map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></label>
              <label>Protocol
                <select value={proto} onChange={(e) => reset(setProto)(e.target.value)}>
                  <option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp_udp">TCP/UDP</option>
                </select>
              </label>
              <label>External port<input placeholder="443 or 27015-27030" aria-label="443 or 27015-27030" value={ext} onChange={(e) => reset(setExt)(e.target.value)} required /></label>
            </div>
            <div className="row">
              <label>Forward to address<input placeholder="192.168.1.50" aria-label="192.168.1.50" value={ip} onChange={(e) => reset(setIp)(e.target.value)} required /></label>
              <label>Forward to port<input placeholder="same as external" aria-label="same as external" value={fport} onChange={(e) => reset(setFport)(e.target.value)} /></label>
            </div>
            <label>Allowed from<input placeholder="Any, an address or a range such as 203.0.113.0/24" aria-label="Any, an address or a range such as 203.0.113.0/24" value={source} onChange={(e) => reset(setSource)(e.target.value)} /></label>
            <div className="row">
              <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => reset(setEnabled)(e.target.checked)} /> Enabled</label>
              <label className="check"><input type="checkbox" checked={logging} onChange={(e) => reset(setLogging)(e.target.checked)} /> Log forwarded traffic</label>
            </div>
          </>
        )}
        {del && !plan && <p style={{ marginTop: 0 }}>This removes the port forward from the router. Review what happens first.</p>}
        {err && <div role="alert" className="error block" style={{ marginTop: 12 }}>{err}</div>}
        {plan ? (
          <div className="subcard">
            <h3 style={{ marginTop: 0 }}>What changes on {d.fw.target}</h3>
            <table className="vlan-plan">
              <thead><tr><th>Setting</th><th>Now</th><th>Becomes</th></tr></thead>
              <tbody>{plan.changes.map((c) => <tr key={c.setting}><td>{c.setting}</td><td>{c.from || "—"}</td><td><strong>{c.to}</strong></td></tr>)}</tbody>
            </table>
            {plan.warnings.map((w) => <div key={w} className="banner warn"><Icon name="alert" size={16} /><span>{w}</span></div>)}
            <div className="row">
              <button type="button" className={plan.kind === "delete" ? "danger-solid" : "primary"} disabled={busy} onClick={apply}>
                {busy ? "Applying…" : plan.kind === "delete" ? `Delete on ${d.fw.target}` : `Apply to ${d.fw.target}`}
              </button>
              <button type="button" onClick={() => setPlan(null)}>Back</button>
            </div>
          </div>
        ) : (
          <div className="row" style={{ marginTop: 14 }}>
            <button className="primary" disabled={busy}>{busy ? "Checking…" : "Review changes"}</button>
            <button type="button" onClick={() => onClose()}>Cancel</button>
          </div>
        )}
      </form>
    </Modal>
  );
}

// ---- editing a rule's zones, addresses, ports and protocol ----

type EpState = { zone: string; addr: string; ips: string; ipGroup: string; port: string; ports: string; portGroup: string };

function epInit(e: FirewallEndpoint): EpState {
  return {
    zone: e.zone_id ?? "",
    addr: e.addr_kind === "other" || !e.addr_kind ? "keep" : e.addr_kind,
    ips: (e.ips ?? []).join(", "), ipGroup: e.group_id ?? "",
    port: e.port_kind ?? "any", ports: e.ports ?? "", portGroup: e.port_group_id ?? "",
  };
}

/** epDiff is what to send for one end of a policy: only the parts that changed. */
function epDiff(a: EpState, b: EpState): EndpointChange | undefined {
  const c: EndpointChange = {};
  if (a.zone !== b.zone) c.zone_id = b.zone;
  if (a.addr !== b.addr || a.ips !== b.ips || a.ipGroup !== b.ipGroup) {
    if (b.addr === "any" || b.addr === "ips" || b.addr === "group") {
      c.addr_mode = b.addr;
      if (b.addr === "ips") c.ips = b.ips.split(/[\s,]+/).filter(Boolean);
      if (b.addr === "group") c.ip_group_id = b.ipGroup;
    }
  }
  if (a.port !== b.port || a.ports !== b.ports || a.portGroup !== b.portGroup) {
    c.port_mode = b.port;
    if (b.port === "ports") c.ports = b.ports;
    if (b.port === "group") c.port_group_id = b.portGroup;
  }
  return Object.keys(c).length ? c : undefined;
}

const protoOf = (display: string) => (({ any: "all", "tcp/udp": "tcp_udp" } as Record<string, string>)[display.toLowerCase()] ?? display.toLowerCase());

function EndpointEditor({ title, orig, v, set, zones, groups }: {
  title: string; orig: FirewallEndpoint; v: EpState; set: (v: EpState) => void; zones: FirewallZone[]; groups: FirewallGroup[];
}) {
  const up = (p: Partial<EpState>) => set({ ...v, ...p });
  return (
    <fieldset className="fw-ep-edit">
      <legend>{title}</legend>
      <div className="row">
        <label>Zone<select value={v.zone} onChange={(e) => up({ zone: e.target.value })}>{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>
        <label>Address
          <select value={v.addr} onChange={(e) => up({ addr: e.target.value })}>
            {orig.addr_kind === "other" && <option value="keep">Keep: {orig.match}</option>}
            <option value="any">Any address</option><option value="ips">Specific addresses</option>
            <option value="group" disabled={!groups.some((g) => g.type === "address")}>Address object</option>
          </select>
        </label>
      </div>
      {v.addr === "ips" && <label>Addresses<input placeholder="192.168.1.10, 192.168.2.0/24, 10.0.0.5-10.0.0.9" aria-label="192.168.1.10, 192.168.2.0/24, 10.0.0.5-10.0.0.9" value={v.ips} onChange={(e) => up({ ips: e.target.value })} /></label>}
      {v.addr === "group" && (
        <label>Address object
          <select value={v.ipGroup} onChange={(e) => up({ ipGroup: e.target.value })}>
            <option value="">Choose…</option>{groups.filter((g) => g.type === "address").map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </label>
      )}
      <div className="row">
        <label>Ports
          <select value={v.port} onChange={(e) => up({ port: e.target.value })}>
            <option value="any">Any port</option><option value="ports">Specific ports</option>
            <option value="group" disabled={!groups.some((g) => g.type === "port")}>Port object</option>
          </select>
        </label>
        {v.port === "ports" && <label>Ports<input placeholder="443 or 80,443,8000-8100" aria-label="443 or 80,443,8000-8100" value={v.ports} onChange={(e) => up({ ports: e.target.value })} /></label>}
        {v.port === "group" && (
          <label>Port object
            <select value={v.portGroup} onChange={(e) => up({ portGroup: e.target.value })}>
              <option value="">Choose…</option>{groups.filter((g) => g.type === "port").map((g) => <option key={g.id} value={g.id}>{g.name} ({g.members.join(", ")})</option>)}
            </select>
          </label>
        )}
      </div>
    </fieldset>
  );
}

// ---- shared preview and apply flow for objects and routes ----

function useReview(d: Dialog, body: () => FirewallRequest, onClose: (msg?: string) => void) {
  const [plan, setPlan] = useState<FirewallPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const review = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true); setErr("");
    try { setPlan(await api<FirewallPlan>("POST", "/api/firewall/plan", body())); } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };
  const apply = async () => {
    setBusy(true); setErr("");
    try {
      await api("POST", "/api/firewall/apply", body());
      onClose(`${plan?.summary ?? "Change"} was sent to ${d.fw.target}. The table updates after the next refresh.`);
      return;
    } catch (x) { setErr((x as Error).message); }
    setBusy(false);
  };
  return { plan, setPlan, busy, err, review, apply };
}

function ReviewPane({ d, r, onCancel }: { d: Dialog; r: ReturnType<typeof useReview>; onCancel: () => void }) {
  const { plan, busy, err } = r;
  return (
    <>
      {err && <div role="alert" className="error block" style={{ marginTop: 12 }}>{err}</div>}
      {plan ? (
        <div className="subcard">
          <h3 style={{ marginTop: 0 }}>What changes on {d.fw.target}</h3>
          <table className="vlan-plan">
            <thead><tr><th>Setting</th><th>Now</th><th>Becomes</th></tr></thead>
            <tbody>{plan.changes.map((c) => <tr key={c.setting}><td>{c.setting}</td><td>{c.from || "—"}</td><td><strong>{c.to}</strong></td></tr>)}</tbody>
          </table>
          {plan.warnings.map((w) => <div key={w} className="banner warn"><Icon name="alert" size={16} /><span>{w}</span></div>)}
          <div className="row">
            <button type="button" className={plan.kind === "delete" ? "danger-solid" : "primary"} disabled={busy} onClick={r.apply}>
              {busy ? "Applying…" : plan.kind === "delete" ? `Delete on ${d.fw.target}` : `Apply to ${d.fw.target}`}
            </button>
            <button type="button" onClick={() => r.setPlan(null)}>Back</button>
          </div>
        </div>
      ) : (
        <div className="row" style={{ marginTop: 14 }}>
          <button className="primary" disabled={busy}>{busy ? "Checking…" : "Review changes"}</button>
          <button type="button" onClick={onCancel}>Cancel</button>
        </div>
      )}
    </>
  );
}

function ObjectDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
  const g = d.group;
  const [name, setName] = useState(g?.name ?? "");
  const [type, setType] = useState<"address" | "port">(g?.type ?? "address");
  const [members, setMembers] = useState((g?.members ?? []).join("\n"));
  const del = d.kind === "obj-delete";
  const body = (): FirewallRequest => {
    const b: FirewallRequest = { target_id: d.fw.target_id };
    if (g) b.group_id = g.id;
    if (del) { b.delete = true; return b; }
    b.group = { name, type, members: members.split(/[\s,]+/).filter(Boolean) };
    return b;
  };
  const r = useReview(d, body, onClose);
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); r.setPlan(null); };
  return (
    <Modal title={d.kind === "obj-create" ? `Add object on ${d.fw.target}` : del ? `Delete ${g!.name}` : `Edit ${g!.name}`} onClose={() => onClose()}>
      <form onSubmit={r.review} className="fw-form">
        {!del ? (
          <>
            <div className="row">
              <label>Name<input value={name} onChange={(e) => reset(setName)(e.target.value)} required maxLength={128} /></label>
              <label>Type
                <select value={type} disabled={!!g} onChange={(e) => reset(setType)(e.target.value as "address" | "port")}>
                  <option value="address">Addresses</option><option value="port">Ports</option>
                </select>
              </label>
            </div>
            <label>{type === "port" ? "Ports, one per line (80, 8000-8100)" : "Addresses, one per line (192.168.1.5, 10.0.0.0/24, 10.0.0.5-10.0.0.9)"}
              <textarea rows={5} value={members} onChange={(e) => reset(setMembers)(e.target.value)} required />
            </label>
            {g && g.used_by && g.used_by.length > 0 && <p className="muted small">Used by {g.used_by.join(", ")}.</p>}
          </>
        ) : !r.plan && <p style={{ marginTop: 0 }}>This removes the object from the router. An object that rules still use cannot be deleted.</p>}
        <ReviewPane d={d} r={r} onCancel={() => onClose()} />
      </form>
    </Modal>
  );
}

function RouteDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
  const o = d.route;
  const [name, setName] = useState(o?.name ?? "");
  const [network, setNetwork] = useState(o?.network ?? "");
  const [type, setType] = useState<"nexthop" | "blackhole">(o?.type === "blackhole" ? "blackhole" : "nexthop");
  const [hop, setHop] = useState(o?.next_hop ?? "");
  const [dist, setDist] = useState(String(o?.distance ?? 1));
  const [enabled, setEnabled] = useState(o?.enabled ?? true);
  const del = d.kind === "route-delete";
  const body = (): FirewallRequest => {
    const b: FirewallRequest = { target_id: d.fw.target_id };
    if (o) b.route_id = o.id;
    if (del) { b.delete = true; return b; }
    b.route = { name, enabled, network, type, next_hop: hop, distance: Number(dist) || 1 };
    return b;
  };
  const r = useReview(d, body, onClose);
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); r.setPlan(null); };
  return (
    <Modal title={d.kind === "route-create" ? `Add route on ${d.fw.target}` : del ? `Delete ${o!.name}` : `Edit ${o!.name}`} onClose={() => onClose()}>
      <form onSubmit={r.review} className="fw-form">
        {!del ? (
          <>
            <label>Name<input value={name} onChange={(e) => reset(setName)(e.target.value)} required maxLength={128} /></label>
            <div className="row">
              <label>Destination network<input placeholder="10.20.0.0/16" aria-label="10.20.0.0/16" value={network} onChange={(e) => reset(setNetwork)(e.target.value)} required /></label>
              <label>Type
                <select value={type} onChange={(e) => reset(setType)(e.target.value as "nexthop" | "blackhole")}>
                  <option value="nexthop">Send to a gateway (next hop)</option><option value="blackhole">Drop the traffic (blackhole)</option>
                </select>
              </label>
            </div>
            <div className="row">
              {type === "nexthop" && <label>Next hop address<input placeholder="192.168.1.2" aria-label="192.168.1.2" value={hop} onChange={(e) => reset(setHop)(e.target.value)} required /></label>}
              <label style={{ maxWidth: 140 }}>Distance<input type="number" min={1} max={255} value={dist} onChange={(e) => reset(setDist)(e.target.value)} /></label>
            </div>
            <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => reset(setEnabled)(e.target.checked)} /> Enabled</label>
          </>
        ) : !r.plan && <p style={{ marginTop: 0 }}>This removes the route from the router. Review what happens first.</p>}
        <ReviewPane d={d} r={r} onCancel={() => onClose()} />
      </form>
    </Modal>
  );
}
