// The Firewall page's dialogs: edit, add and delete policies, port forwards, address and port
// objects and static routes. Every change is previewed (ReviewPane) before it is applied.
import { useMemo, useState } from "react";
import { Icon } from "../icons";
import { api, EndpointChange, Firewall as FirewallData, FirewallEndpoint, FirewallGroup, FirewallPlan, FirewallRequest, FirewallRule, FirewallZone, PortForward, PortForwardSpec, StaticRoute } from "../api";
import { Modal } from "../ui";

export type Dialog = {
  kind: "edit" | "delete" | "create" | "fwd-create" | "fwd-edit" | "fwd-delete" | "obj-create" | "obj-edit" | "obj-delete" | "route-create" | "route-edit" | "route-delete";
  fw: FirewallData; rule?: FirewallRule; forward?: PortForward; group?: FirewallGroup; route?: StaticRoute;
};

/** ZoneMatrix is the zone-to-zone policy grid: for each source and destination zone, how many of the admin's
 *  own policies allow or block, and what the router's built-in policy does by default. Click a cell to list its policies. */
export function FirewallDialog({ d, zones, onClose }: { d: Dialog; zones: FirewallZone[]; onClose: (msg?: string) => void }) {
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

const wanOptions: [string, string][] = [["wan", "WAN"], ["wan2", "WAN2"], ["both", "Both WANs"], ["all", "All WANs"]];
const protoKey: Record<string, string> = { "TCP": "tcp", "UDP": "udp", "TCP/UDP": "tcp_udp" };

/** ForwardDialog adds, edits or deletes a port forward; the change is previewed before it is sent. */
export function ForwardDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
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

export function ObjectDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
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

export function RouteDialog({ d, onClose }: { d: Dialog; onClose: (msg?: string) => void }) {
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
