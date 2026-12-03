// The data-flow cards under the topology map, and the data-flow part of a device's side panel:
// what goes out to the internet, which DNS servers answer, which devices call which servers,
// and plainly what NCC cannot see.
import { FlowView, GNetwork, GNode, SiteCount } from "./api";
import { ago, bytes, rate } from "./format";
import { dnsKey } from "./pages/topoFlow";

const roleText: Record<string, string> = { router: "Router", server: "DNS server", public: "Internet resolver" };

function siteText(s: SiteCount) {
  return s.service ? `${s.service} (${s.site})` : s.site;
}

function Bar({ value, max }: { value: number; max: number }) {
  const pct = max > 0 ? Math.max(1, Math.round((value / max) * 100)) : 0;
  return <div className="bar" aria-hidden><span style={{ width: `${pct}%` }} /></div>;
}

interface Props {
  flow: FlowView; nodes: GNode[]; nets: Map<string, GNetwork>; win: string; onPick: (id: string) => void;
}

export function FlowCards({ flow, nodes, nets, win, onPick }: Props) {
  const byID = new Map(nodes.map((n) => [n.id, n]));
  const name = (id: string) => byID.get(id)?.label ?? flow.names?.[id] ?? flow.clients.find((c) => c.id === id)?.name ?? id;
  const Pick = ({ id }: { id?: string }) => (id && byID.has(id)
    ? <button className="link" onClick={() => onPick(id)}>{name(id)}</button>
    : <span>{id ? name(id) : "not on the map"}</span>);
  const talkers = flow.clients.filter((c) => c.down + c.up > 0).slice(0, 8);
  const top = Math.max(0, ...talkers.map((c) => c.down + c.up));
  const total = flow.clients.reduce((n, c) => n + c.down + c.up, 0);
  const liveDown = flow.clients.reduce((n, c) => n + c.down_rate, 0), liveUp = flow.clients.reduce((n, c) => n + c.up_rate, 0);

  // one row per DNS server, however many addresses it answers on
  const servers = new Map<string, { name: string; ips: string[]; role: string; node?: string; networks: Set<string>; forwarders: string[]; known: boolean; queries: number }>();
  for (const d of flow.dns) {
    const k = dnsKey(d);
    const s = servers.get(k) ?? { name: d.name, ips: [], role: d.role, node: d.node, networks: new Set<string>(), forwarders: [], known: false, queries: 0 };
    s.ips.push(d.ip);
    d.networks?.forEach((n) => s.networks.add(n));
    if (d.known) { s.known = true; s.forwarders = [...new Set([...s.forwarders, ...(d.forwarders ?? [])])]; }
    s.queries += d.queries;
    servers.set(k, s);
  }
  const lookups = flow.links.filter((l) => l.kind === "lookup");
  const vms = flow.links.filter((l) => l.kind === "runs-on");

  return (
    <div className="flow-cards">
      <section className="card">
        <div className="card-head">
          <h2>To the internet</h2>
          <a className="small" href={`#/traffic?window=${win}`}>Open Traffic</a>
        </div>
        <p className="muted small">
          {bytes(total)} through the network{win === "session" ? " since each client connected" : ` in the last ${win === "1h" ? "hour" : win === "24h" ? "24 hours" : "7 days"}`}.
          Now {rate(liveDown)} down, {rate(liveUp)} up. {flow.taken_at && <>Updated {ago(flow.taken_at)}.</>}
        </p>
        {talkers.length === 0 ? (
          <p className="muted">{flow.clients.length && win !== "session"
            ? "NCC keeps a sample every 5 minutes, so totals for this period start after it has been running a while. Choose \"Since connected\" to use the console's own counters."
            : "No traffic data yet."}</p>
        ) : (
          <table className="compact">
            <tbody>
              {talkers.map((c) => (
                <tr key={c.id}>
                  <td><Pick id={c.id} /></td>
                  <td className="barcell"><Bar value={c.down + c.up} max={top} /></td>
                  <td className="num">{bytes(c.down + c.up)}</td>
                  <td className="small"><a href={`#/traffic?window=${win}&q=${encodeURIComponent(c.ip || c.name)}`} aria-label={`${c.name} on the Traffic page`}>Details</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {flow.sites.length > 0 && (
          <>
            <h3 className="small">Most looked-up sites</h3>
            <ul className="flow-sites">{flow.sites.slice(0, 8).map((s) => <li key={s.site}>{siteText(s)} <span className="muted">{s.count}</span></li>)}</ul>
          </>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <h2>DNS: who answers lookups</h2>
          <a className="small" href="#/dns">Open DNS</a>
        </div>
        {servers.size === 0 ? <p className="muted">The router did not say which DNS server it hands out.</p> : (
          <ul className="flow-dns-list">
            {[...servers.entries()].map(([k, s]) => (
              <li key={k}>
                <div><strong>{s.node && byID.has(s.node) ? <Pick id={s.node} /> : s.name}</strong> <span className="pill">{roleText[s.role] ?? s.role}</span></div>
                <div className="muted small mono">{s.ips.join(", ")}</div>
                <div className="small">
                  {s.networks.size > 0
                    ? <>Handed out on {[...s.networks].map((n) => nets.get(n)?.name ?? n).join(", ")}</>
                    : <span className="muted">Not handed out by the router</span>}
                </div>
                <div className="small">
                  {s.known ? (s.forwarders.length ? <>Sends internet lookups to <span className="mono">{s.forwarders.join(", ")}</span></> : "Resolves from the root servers itself")
                    : s.role === "public" ? "On the internet: lookups leave the network directly" : <span className="muted">NCC cannot read where it forwards lookups</span>}
                </div>
                {s.queries > 0 && <div className="small muted">{s.queries.toLocaleString()} queries logged since NCC started</div>}
              </li>
            ))}
          </ul>
        )}
        {!flow.dns_log.enabled
          ? <p className="muted small">DNS query logging is off, so lookups per device are not counted. Add <code>dns_log</code> to NCC's config, then use <a href="#/dns">Fix on the DNS check</a> to point the Recursor at it.</p>
          : flow.dns_log.received
            ? <p className="muted small">Query log: {flow.dns_log.received.toLocaleString()} queries received{flow.dns_log.last_message ? `, last ${ago(flow.dns_log.last_message)}` : ""}.</p>
            : <p className="muted small">No query logs yet. <a href="#/dns">Fix on the DNS check</a> points the Recursor at NCC.</p>}
      </section>

      <section className="card flow-wide">
        <h2>Server connections</h2>
        <p className="muted small">Which devices call which servers, as far as NCC can tell. Pick a name to find it on the map.</p>
        {lookups.length + vms.length + flow.inbound.length === 0 ? <p className="muted">No connections between devices found yet.</p> : (
          <div className="table-wrap">
            <table className="compact">
              <thead><tr><th>From</th><th>To</th><th>How NCC knows</th><th className="num">Count</th></tr></thead>
              <tbody>
                {lookups.map((l) => (
                  <tr key={`l${l.from}>${l.to}`}>
                    <td><Pick id={l.from} /></td><td><Pick id={l.to} /></td>
                    <td><span className="pill flow-pill-link">Looked up</span> <span className="mono small">{l.names?.join(", ")}</span></td>
                    <td className="num">{l.count ?? 0}</td>
                  </tr>
                ))}
                {flow.inbound.map((f, i) => (
                  <tr key={`i${i}`}>
                    <td>Internet{f.source && f.source !== "Any" ? <span className="muted small"> ({f.source})</span> : null}</td><td><Pick id={f.to} /> <span className="muted small mono">{f.ip}</span></td>
                    <td><span className="pill bad">Port forward</span> {f.name}: {f.protocol} {f.external_port}{f.forward_port && f.forward_port !== f.external_port ? ` → ${f.forward_port}` : ""}</td>
                    <td className="num" />
                  </tr>
                ))}
                {vms.map((l) => (
                  <tr key={`v${l.from}`}>
                    <td><Pick id={l.from} /></td><td><Pick id={l.to} /></td>
                    <td><span className="pill">Runs on</span> <span className="muted small">VM or container on this host</span></td>
                    <td className="num" />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {flow.unresolved?.length ? (
          <p className="muted small">Also looked up, but not on the map: {flow.unresolved.slice(0, 6).map((u) => `${u.name} (${u.count})`).join(", ")}.</p>
        ) : null}
        <h3 className="small">What this view cannot show</h3>
        <ul className="muted small flow-limits">{flow.limits.map((l) => <li key={l}>{l}</li>)}</ul>
      </section>
    </div>
  );
}

/** FlowNodeSection is the data-flow part of a device's side panel. */
export function FlowNodeSection({ flow, node, nodes, win, onPick }: { flow: FlowView; node: GNode; nodes: GNode[]; win: string; onPick: (id: string) => void }) {
  const byID = new Map(nodes.map((n) => [n.id, n]));
  const name = (id: string) => byID.get(id)?.label ?? flow.names?.[id] ?? flow.clients.find((c) => c.id === id)?.name ?? id;
  const me = flow.clients.find((c) => c.id === node.id);
  const out = flow.links.filter((l) => l.kind === "lookup" && l.from === node.id);
  const inn = flow.links.filter((l) => l.kind === "lookup" && l.to === node.id);
  const fwd = flow.inbound.filter((f) => f.to === node.id);
  const dns = flow.dns.filter((d) => d.node === node.id);
  if (!me && !out.length && !inn.length && !fwd.length && !dns.length) {
    return <><h3 className="small">Data flow</h3><p className="muted small">The map shows only this device's path to the internet. Click an empty part of the map to see everything again.</p></>;
  }
  const Who = ({ id }: { id: string }) => <button className="link" onClick={() => onPick(id)}>{name(id)}</button>;
  return (
    <>
      <h3 className="small">Data flow</h3>
      <p className="muted small">The map shows only this {node.kind === "client" ? "client" : "device"}'s flow. Click an empty part of the map to see everything again.</p>
      <dl className="kv">
        {me && (<><dt>Traffic</dt><dd>{bytes(me.down)} down, {bytes(me.up)} up</dd></>)}
        {me && (me.down_rate > 0 || me.up_rate > 0) && (<><dt>Now</dt><dd>{rate(me.down_rate)} down, {rate(me.up_rate)} up</dd></>)}
        {dns.length > 0 && (<><dt>DNS</dt><dd>Answers lookups for {[...new Set(dns.flatMap((d) => d.networks ?? []))].length} network(s)</dd></>)}
      </dl>
      {me?.sites?.length ? (<><div className="muted small">Looks up</div><ul className="flow-sites">{me.sites.map((s) => <li key={s.site}>{siteText(s)} <span className="muted">{s.count}</span></li>)}</ul></>) : null}
      {out.length > 0 && <div className="small">Calls {out.map((l, i) => <span key={l.to}>{i ? ", " : ""}<Who id={l.to} /> ({l.count})</span>)}</div>}
      {inn.length > 0 && <div className="small">Called by {inn.map((l, i) => <span key={l.from}>{i ? ", " : ""}<Who id={l.from} /> ({l.count})</span>)}</div>}
      {fwd.length > 0 && <div className="small">Reachable from the internet on {fwd.map((f) => `${f.protocol} ${f.external_port}`).join(", ")}</div>}
      {me && <p className="small"><a href={`#/traffic?window=${win}&q=${encodeURIComponent(me.ip || me.name)}`}>Open in Traffic</a></p>}
    </>
  );
}
