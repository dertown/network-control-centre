// Firewall page: the router's firewall policies or legacy rule sets, the zone-to-zone policy
// matrix, and its port forwards, with zones, groups and clients named. Admins can edit, add and
// delete their own rules; every change is previewed first. Admins can also add, edit and delete port forwards, address and port objects and static routes.
import { Fragment, useEffect, useMemo, useState } from "react";
import { api, Firewall as FirewallData, FirewallEndpoint, FirewallRule, FirewallZone, PortForward, User } from "../api";
import { Icon } from "../icons";
import { Tile, rowActivate } from "../ui";
import { Dialog, FirewallDialog, ForwardDialog, ObjectDialog, RouteDialog } from "./FirewallDialogs";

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

function zoneName(zones: FirewallZone[], id: string) {
  return zones.find((z) => z.id === id)?.name ?? id;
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

function RuleRow({ r, many, zones, open, onToggle, fw, onAct }: {
  r: FirewallRule; many: boolean; zones: boolean; open: boolean; onToggle: () => void;
  fw?: FirewallData; onAct: (kind: "edit" | "delete") => void;
}) {
  const cols = 7 + (many ? 1 : 0) + (zones ? 0 : 1);
  return (
    <Fragment>
      <tr className={`clickable ${r.enabled ? "" : "fw-off"}`} {...rowActivate(onToggle)}>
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
