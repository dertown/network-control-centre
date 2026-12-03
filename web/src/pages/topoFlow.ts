// Data-flow overlay for the topology map: link widths from each client's traffic summed up
// the tree to the Internet, DNS lookups from the devices to the DNS servers and on to their
// upstream, lookups of home-network names between devices, and port forwards coming in.
import cytoscape, { Core } from "cytoscape";
import { FlowView, GNetwork, GNode } from "../api";
import { bytes } from "../format";
import { clusterID, clusterLinkID, INTERNET, Plan, wanLinkID } from "./topoLayout";
import { groupID } from "./topoVlan";

export const FLOW_CLASS = "flow-extra";

/** dnsKey groups a DNS server's addresses: the router answers on one address per network. */
export const dnsKey = (d: { node?: string; ip: string }) => d.node || `dns:${d.ip}`;

const scale = (v: number, max: number) => (max > 0 ? 2 + 9 * Math.sqrt(v / max) : 2);

/**
 * applyFlow draws the overlay on a freshly built map. It returns a stop function that ends
 * the animation and removes everything it added.
 */
export function applyFlow(inst: Core, graph: { nodes: GNode[]; networks?: GNetwork[] }, plan: Plan, flow: FlowView): () => void {
  const netName = (id: string) => graph.networks?.find((n) => n.id === id)?.name ?? id;
  const has = (id?: string) => !!id && inst.getElementById(id).nonempty();
  const byID = new Map(graph.nodes.map((n) => [n.id, n]));
  const parentOf = new Map(flow.clients.map((c) => [c.id, c.parent]));
  const gateway = graph.nodes.find((n) => n.kind === "gateway")?.id;
  // the element a node is drawn as: itself, else (clients hidden) the device it hangs off
  const shown = (id?: string): string | undefined => {
    for (let i = 0; id && i < 4; i++) {
      if (has(id)) return id;
      id = parentOf.get(id) ?? byID.get(id)?.parent;
    }
    return undefined;
  };

  // 1. traffic: each client's bytes, added to every link from it up to the Internet
  const load = new Map<string, number>(); // edge id -> bytes
  const addLoad = (edge: string, v: number) => load.set(edge, (load.get(edge) ?? 0) + v);
  for (const c of flow.clients) {
    const v = c.down + c.up;
    if (!v) continue;
    let dev = c.parent && byID.get(c.parent)?.kind !== "client" && has(c.parent) ? c.parent : gateway;
    if (!dev) continue;
    if (has(c.id)) {
      const ce = inst.edges(`[origin = "client"]`).filter((e) => e.data("target") === c.id);
      ce.forEach((e) => { addLoad(e.id(), v); });
      if (has(clusterID(dev)) && (inst.getElementById(c.id) as cytoscape.NodeSingular).parent().first().id() === clusterID(dev)) addLoad(clusterLinkID(dev), v);
    }
    for (let i = 0; i < 32; i++) {
      const up = plan.up.get(dev);
      if (!up) { addLoad(wanLinkID(dev), v); break; }
      addLoad(up.edge, v);
      dev = up.id;
    }
  }
  const max = Math.max(0, ...load.values());
  for (const [id, v] of load) {
    const e = inst.getElementById(id);
    if (e.empty()) continue;
    e.data({ flowW: scale(v, max), flowLabel: bytes(v), flowDir: plan.flipped.has(id) ? 1 : -1 });
    e.addClass("flow");
  }

  // 2. DNS servers that are not on the map get a tile of their own
  const added: cytoscape.ElementDefinition[] = [];
  const gwPos = gateway ? inst.getElementById(gateway).position() : { x: 0, y: 0 };
  const inPos = has(INTERNET) ? inst.getElementById(INTERNET).position() : { x: gwPos.x, y: gwPos.y - 160 };
  let extraPub = 0, extraLan = 0;
  const servers = new Map<string, { label: string; ips: string[]; networks: Set<string>; queries: number; forwarders: string[]; known: boolean; role: string }>();
  for (const d of flow.dns) {
    const key = has(d.node) ? d.node! : `dns:${d.ip}`;
    const s = servers.get(key) ?? { label: d.name, ips: [], networks: new Set<string>(), queries: 0, forwarders: [], known: false, role: d.role };
    s.ips.push(d.ip);
    (d.networks ?? []).forEach((n) => s.networks.add(n));
    s.queries += d.queries;
    if (d.known) { s.known = true; s.forwarders = [...new Set([...s.forwarders, ...(d.forwarders ?? [])])]; }
    servers.set(key, s);
    if (!has(key) && !added.some((a) => a.data.id === key)) {
      const pub = d.role === "public";
      const pos = pub ? { x: inPos.x + 230 + 200 * extraPub++, y: inPos.y } : { x: gwPos.x + 250 + 210 * extraLan++, y: gwPos.y };
      added.push({ group: "nodes", data: { id: key, label: d.name, display: `${d.name}\nDNS ${d.ip}`, kind: pub ? "internet" : "unknown", role: "dns", online: true, flowNode: true }, position: pos, classes: FLOW_CLASS });
    }
  }

  // 3. DNS lookups: one line per network and server, from the network's VLAN box when the map
  // is grouped, else from the router (lookups do not pass through it on the same VLAN, so the
  // line says which networks it stands for rather than tracing every switch)
  const online = flow.clients.filter((c) => c.online);
  const netOf = new Map(graph.nodes.map((n) => [n.id, n.network]));
  for (const [key, s] of servers) {
    const per = new Map<string, { n: number; nets: Set<string>; ids: Set<string> }>();
    for (const c of online) {
      const net = c.network ?? netOf.get(c.id);
      if (!net || !s.networks.has(net)) continue;
      const from = has(groupID(net)) ? groupID(net) : gateway;
      if (!from || from === key) continue;
      const v = per.get(from) ?? { n: 0, nets: new Set<string>(), ids: new Set<string>() };
      v.n += c.lookups;
      v.nets.add(netName(net));
      v.ids.add(net);
      per.set(from, v);
    }
    const top = Math.max(0, ...[...per.values()].map((v) => v.n));
    for (const [from, v] of per) {
      added.push({ group: "edges", data: { id: `fdns:${from}>${key}`, source: from, target: key, origin: "flow-dns", flowW: 1.5 + 3 * Math.sqrt(v.n / (top || 1)), flowDir: -1, flowNets: [...v.ids],
        label: `DNS from ${[...v.nets].join(", ")}${v.n > 0 ? ` (${v.n.toLocaleString()} lookups)` : ""}` }, classes: `${FLOW_CLASS} flow-dns` });
    }
    // and on to the internet
    if (has(INTERNET) || added.some((a) => a.data.id === INTERNET)) {
      const what = s.known ? (s.forwarders.length ? `forwards to ${s.forwarders.slice(0, 2).join(", ")}` : "asks the root servers") : s.role === "public" ? "public resolver" : "upstream unknown";
      added.push({ group: "edges", data: { id: `fup:${key}`, source: key, target: INTERNET, origin: "flow-dns", flowW: 2, flowDir: -1, label: what }, classes: `${FLOW_CLASS} flow-dns flow-up` });
    }
  }

  // 4. devices that call servers by name
  const linkMax = Math.max(0, ...flow.links.filter((l) => l.kind === "lookup").map((l) => l.count ?? 0));
  const seen = new Set<string>();
  for (const l of flow.links) {
    if (l.kind !== "lookup") continue;
    const a = shown(l.from), b = shown(l.to);
    if (!a || !b || a === b) continue;
    const id = `flink:${a}>${b}`;
    if (seen.has(id)) {
      const e = added.find((x) => x.data.id === id)!;
      e.data.ends = [...(e.data.ends as string[]), l.from, l.to];
      continue;
    }
    seen.add(id);
    added.push({ group: "edges", data: { id, source: a, target: b, origin: "flow-link", ends: [l.from, l.to], flowW: 1.5 + 3.5 * Math.sqrt((l.count ?? 0) / (linkMax || 1)), flowDir: -1,
      label: `${l.count ?? 0} lookup${l.count === 1 ? "" : "s"} of ${l.names?.[0] ?? "it"}` }, classes: `${FLOW_CLASS} flow-link` });
  }

  // 5. port forwards: the internet reaching in
  if (has(INTERNET)) {
    const per = new Map<string, string[]>();
    for (const f of flow.inbound) {
      const to = shown(f.to);
      if (!to) continue;
      per.set(to, [...(per.get(to) ?? []), f.external_port]);
    }
    for (const [to, ports] of per) {
      added.push({ group: "edges", data: { id: `fin:${to}`, source: INTERNET, target: to, origin: "flow-in", flowW: 2, flowDir: -1,
        label: `port${ports.length > 1 ? "s" : ""} ${ports.join(", ")} forwarded in` }, classes: `${FLOW_CLASS} flow-in` });
    }
  }

  inst.add(added);
  inst.elements().not(`.flow, .${FLOW_CLASS}`).filter((e) => e.isEdge() && e.data("origin") !== "cluster").addClass("flow-quiet");

  // marching dashes along every flow line; the browser's reduced-motion setting stops them
  const moving = inst.edges(`.flow, .${FLOW_CLASS}`);
  let t = 0, raf = 0, last = 0;
  const still = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const step = (now: number) => {
    if (inst.destroyed()) return;
    if (now - last > 50) {
      last = now;
      t = (t + 1) % 1000;
      inst.batch(() => moving.forEach((e) => { e.style("line-dash-offset", t * (e.data("flowDir") ?? -1)); }));
    }
    raf = requestAnimationFrame(step);
  };
  if (!still) raf = requestAnimationFrame(step);
  return () => {
    cancelAnimationFrame(raf);
    if (inst.destroyed()) return;
    inst.remove(`.${FLOW_CLASS}`);
    inst.elements().removeClass("flow flow-quiet").removeData("flowW flowLabel flowDir").removeStyle("line-dash-offset");
  };
}

/**
 * focusFlow lights up one node's data flow on a map that has the overlay: for a client, its
 * path up through the switches and router to the Internet (labelled with its own traffic),
 * the DNS server its network uses and that server's upstream, the servers it calls by name and
 * who calls it, and port forwards to it. Everything else is dimmed. Returns a function that
 * undoes it.
 */
export function focusFlow(inst: Core, graph: { nodes: GNode[] }, plan: Plan, flow: FlowView, id: string, reframe = true): () => void {
  const node = inst.getElementById(id);
  if (node.empty()) return () => {};
  const byID = new Map(graph.nodes.map((n) => [n.id, n]));
  const client = flow.clients.find((c) => c.id === id);
  const g = byID.get(id);
  let keep = inst.collection().union(node);
  const relabel: [cytoscape.EdgeSingular, string][] = [];

  // the path up: the client's own link and block, then each device's link to its parent
  let dev: string | undefined = id;
  if (g?.kind === "client" || client) {
    dev = client?.parent ?? g?.parent;
    const own = inst.edges(`[origin = "client"]`).filter((e) => e.data("target") === id);
    keep = keep.union(own);
    const box = (node as cytoscape.NodeSingular).parent();
    if (box.nonempty()) {
      const link = inst.getElementById(clusterLinkID(box.data("device") ?? ""));
      keep = keep.union(box).union(link);
      if (client && link.nonempty() && link.data("flowLabel")) relabel.push([link as cytoscape.EdgeSingular, bytes(client.down + client.up)]);
    }
  }
  const mine = client ? bytes(client.down + client.up) : "";
  for (let i = 0; dev && i < 32; i++) {
    keep = keep.union(inst.getElementById(dev));
    const up = plan.up.get(dev);
    const edge = inst.getElementById(up ? up.edge : wanLinkID(dev));
    if (edge.nonempty()) {
      keep = keep.union(edge);
      if (mine && edge.data("flowLabel")) relabel.push([edge as cytoscape.EdgeSingular, mine]);
    }
    if (!up) { keep = keep.union(inst.getElementById(INTERNET)); break; }
    dev = up.id;
  }
  relabel.forEach(([e, l]) => { e.data("allLabel", e.data("flowLabel")); e.data("flowLabel", l); });

  // DNS: the server its network is handed, and where that server sends lookups
  const net = client?.network ?? g?.network;
  const servers = inst.edges(`[origin = "flow-dns"]`).filter((e) => {
    const nets = e.data("flowNets") as string[] | undefined;
    return (!!net && !!nets?.includes(net)) || e.data("target") === id || e.data("source") === id;
  });
  keep = keep.union(servers).union(servers.connectedNodes());
  const dnsLabels: [cytoscape.EdgeSingular, string][] = [];
  if (client) servers.forEach((e) => { dnsLabels.push([e, e.data("label")]); e.data("label", client.lookups ? `${client.lookups.toLocaleString()} internet lookups from ${client.name}` : `DNS for ${client.name}`); });
  const used = new Set(flow.dns.filter((d) => net && d.networks?.includes(net)).map((d) => (inst.getElementById(d.node ?? "").nonempty() ? d.node! : `dns:${d.ip}`)));
  const ups = inst.edges(".flow-up").filter((e) => used.has(e.source().id()) || servers.targets().contains(e.source()) || e.source().id() === id);
  keep = keep.union(ups).union(ups.connectedNodes());

  // servers it calls by name, devices that call it, and port forwards to it
  const links = inst.edges(`[origin = "flow-link"], [origin = "flow-in"]`).filter((e) =>
    ((e.data("ends") as string[] | undefined) ?? []).includes(id) || e.data("target") === id || e.data("source") === id);
  keep = keep.union(links).union(links.connectedNodes());
  // a node inside a client block or VLAN box keeps its box
  keep = keep.union(keep.nodes().parents());

  inst.elements().difference(keep).addClass("flow-dim");
  keep.addClass("flow-focus");
  // frame what is lit, without zooming far in on a short path
  if (reframe) inst.stop(true, false);
  const frame = () => {
    if (inst.destroyed()) return;
    inst.fit(keep, 70);
    if (inst.zoom() > 1.3) { inst.zoom(1.3); inst.center(keep); }
  };
  if (reframe) frame();
  const later = reframe ? setTimeout(frame, 300) : undefined; // after the search's own pan has finished
  return () => {
    clearTimeout(later);
    if (inst.destroyed()) return;
    inst.elements().removeClass("flow-dim flow-focus");
    relabel.forEach(([e]) => { if (e.data("allLabel") !== undefined) e.data("flowLabel", e.data("allLabel")); });
    dnsLabels.forEach(([e, l]) => e.data("label", l));
  };
}
