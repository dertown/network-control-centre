// Topology page: the network map (Cytoscape) with VLAN colouring and grouping, loop
// highlighting, client clusters, search and a details panel for the selected node, link or network.
import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { Core } from "cytoscape";
import { api, FlowView, Graph, GEdge, GNetwork, GNode, Loop, User } from "../api";
import { LoopList, worstLoop } from "../loops";
import { discoveryLabel, kindLabel } from "../live";
import { IdentityPanel, identityLine, identitySure, RelatedPanel } from "../identity";
import { cssVar, labelBoost, topoStyle } from "../topoStyle";
import { clusterID, clusterLinkID, INTERNET, Plan, planLayout, wanLinkID } from "./topoLayout";
import { applyFlow, focusFlow } from "./topoFlow";
import { FlowCards, FlowNodeSection } from "../flows";
import { Icon } from "../icons";
import { PortsPanel } from "../ports";
import { groupID, groupNodes, networkColors, trunkLabel, vlanText, zonePill, zoneText } from "./topoVlan";
import { loadPref, savePref } from "../route";

const flowWindows = [{ id: "session", label: "Since connected" }, { id: "1h", label: "1 h" }, { id: "24h", label: "24 h" }, { id: "7d", label: "7 days" }];

type Selection = { type: "node"; node: GNode } | { type: "edge"; edge: GEdge } | { type: "network"; id: string };

/** endLabel is a link's port text drawn at the lower end of the link, over the child device, where it has room:
 * "Port 16 → 1" and, for a trunk, "3 VLANs" on a second line. Drawn mid-link, siblings' labels all
 * landed on the same stretch of the shared bus and ran into each other and into the parent's name. */
function endLabel(e: GEdge): string | undefined {
  const ports = (e.label ?? "").split(/\s*[↔—]\s*/).filter(Boolean);
  let text = ports.join(" → ");
  if (ports.length === 2 && /^port /i.test(ports[0]) && /^port /i.test(ports[1])) text = `${ports[0]} → ${ports[1].replace(/^port /i, "")}`;
  const n = e.networks?.length ?? 0;
  if (n >= 2) text += `${text ? "\n" : ""}${n} VLANs`;
  return text || undefined;
}

function fitView(inst: Core) {
  inst.resize();
  inst.fit(undefined, 48);
  if (inst.zoom() > 1.15) { inst.zoom(1.15); inst.center(); }
  scaleLabels(inst);
}

/** scaleLabels sizes the map's text for the current zoom: zoomed out to fit a big network, labels would shrink to
 * unreadable specks, so they grow (up to 1.4x) to stay near 12px on screen. */
function scaleLabels(inst: Core) {
  const v = Math.min(1.4, Math.max(1, 0.95 / inst.zoom()));
  if (Math.abs(v - labelBoost.v) < 0.04) return;
  labelBoost.v = v;
  (inst.style() as unknown as { update(): void }).update();
}

function NetName({ id, nets, colors }: { id?: string; nets: Map<string, GNetwork>; colors: Map<string, string> }) {
  const n = id ? nets.get(id) : undefined;
  if (!n) return <span className="muted">unknown</span>;
  return (
    <span className="vlan-name"><i className="vlan-swatch" style={{ background: colors.get(n.id) }} />{n.name} <span className="muted small">{vlanText(n)}</span></span>
  );
}

// nodeText is a node's label on the map: its name, then what it is (the identity NCC found,
// else its model). Clients show their name only.
function nodeText(n: GNode): string {
  if (n.kind === "client") return n.label;
  if (n.identity) return `${n.label}\n${identityLine(n.identity)}`;
  return n.kind === "unmanaged-switch" || !n.model || n.model === n.label ? n.label : `${n.label}\n${n.model}`;
}

// clusterText names a device's block of clients: "3 VMs" when they are all its guests.
function clusterText(members: string[], byID: Map<string, GNode>): string {
  const n = members.length;
  const virtual = members.every((m) => { const r = byID.get(m)?.identity?.role; return r === "vm" || r === "container"; });
  if (virtual) return `${n} VM${n === 1 ? "" : "s"}`;
  if (members.every((m) => { const r = byID.get(m)?.identity?.role; return r === "hypervisor" || r === "nas"; })) return `${n} host${n === 1 ? "" : "s"}`;
  return `${n} client${n === 1 ? "" : "s"}`;
}

export function Topology({ tick, user }: { tick: number; user?: User }) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const [withClients, setWithClients] = useState(false);
  const [grouped, setGrouped] = useState(false);
  const [focus, setFocus] = useState<string | null>(null);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [selected, setSelected] = useState<Selection | null>(null);
  const [loopFocus, setLoopFocus] = useState<string | null>(null);
  const [portLabels, setPortLabels] = useState(false);
  const [legend, setLegendState] = useState(() => loadPref("ncc-topo-key", ["shown", "hidden"] as const, "shown") === "shown");
  const setLegend = (on: boolean) => { setLegendState(on); savePref("ncc-topo-key", on ? "shown" : "hidden"); };
  const [query, setQuery] = useState("");
  const [miss, setMiss] = useState(false);
  const [layoutRun, setLayoutRun] = useState(0);
  const [reload, setReload] = useState(0);
  const [flowOn, setFlowOnState] = useState(() => loadPref("ncc-topo-flow", ["on", "off"] as const, "off") === "on");
  const setFlowOn = (on: boolean) => { setFlowOnState(on); savePref("ncc-topo-flow", on ? "on" : "off"); };
  const [flowWin, setFlowWin] = useState<string>(() => loadPref("ncc-topo-flow-win", ["1h", "24h", "7d", "session"] as const, "24h"));
  const chooseWin = (w: string) => { setFlowWin(w); savePref("ncc-topo-flow-win", w); };
  const [flow, setFlow] = useState<FlowView | null>(null);
  const [flowErr, setFlowErr] = useState("");
  const planRef = useRef<Plan | null>(null);
  const [built, setBuilt] = useState(0);
  const showClients = withClients || grouped;
  const mode = `${grouped}|${showClients}`;
  const lastMode = useRef(mode);
  const lastRun = useRef(0);

  useEffect(() => {
    api<Graph>("GET", `/api/topology${showClients ? "?clients=1" : ""}`).then(setGraph).catch(() => {});
  }, [tick, showClients, reload]);

  useEffect(() => {
    if (!flowOn) return;
    api<FlowView>("GET", `/api/flows?window=${flowWin}`).then((f) => { setFlow(f); setFlowErr(""); }).catch((e) => setFlowErr((e as Error).message));
  }, [tick, flowOn, flowWin, reload]);

  // a fresh graph (new poll, or a saved identity) refreshes the node shown in the side panel
  useEffect(() => {
    setSelected((s) => {
      if (s?.type !== "node" || !graph) return s;
      const fresh = graph.nodes.find((n) => n.id === s.node.id);
      return fresh ? { type: "node", node: fresh } : s;
    });
  }, [graph]);

  const nets = useMemo(() => new Map((graph?.networks ?? []).map((n) => [n.id, n])), [graph]);
  const colors = useMemo(() => networkColors(graph?.networks, cssVar("--muted")), [graph]);
  const lanNets = (graph?.networks ?? []).filter((n) => n.purpose !== "wan");
  const loops = graph?.loops ?? [];
  const loopsByID = useMemo(() => new Map((graph?.loops ?? []).map((l) => [l.id, l])), [graph]);

  useEffect(() => {
    if (!ref.current || !graph) return;
    const positions = new Map<string, cytoscape.Position>();
    // switching between modes, or asking for a tidy-up, starts a fresh layout
    const fresh = lastMode.current !== mode || layoutRun !== lastRun.current;
    if (!fresh) cy.current?.nodes().forEach((n) => { positions.set(n.id(), { ...n.position() }); });
    lastMode.current = mode;
    lastRun.current = layoutRun;
    const zoom = !fresh && cy.current ? { zoom: cy.current.zoom(), pan: { ...cy.current.pan() } } : null;
    cy.current?.destroy();
    const groups = grouped ? groupNodes(graph.nodes, graph.networks, colors) : [];
    const boxed = new Set(groups.map((g) => g.data.network));
    const clients = graph.nodes.filter((n) => n.kind === "client");
    const boxOf = (n: GNode) => (grouped && n.network && boxed.has(n.network) ? groupID(n.network) : undefined);
    const plan = planLayout(graph.nodes, graph.edges, {
      withClusters: clients.length > 0 && !grouped, // hosts on a shared port are drawn even with clients hidden
      groups: grouped ? [
        ...groups.map((g) => ({ id: g.data.id, members: clients.filter((c) => boxOf(c) === g.data.id).map((c) => c.id) })),
        { id: "unboxed", members: clients.filter((c) => !boxOf(c)).map((c) => c.id) },
      ] : undefined,
    });
    const clusterOf = new Map(plan.clusters.flatMap((c) => c.members.map((m) => [m, clusterID(c.device)] as const)));
    const infra = new Set(graph.nodes.filter((n) => n.kind !== "client").map((n) => n.id));
    const byID = new Map(graph.nodes.map((n) => [n.id, n]));
    const inst = cytoscape({
      container: ref.current,
      elements: [
        ...groups,
        ...(plan.internet.length ? [{ data: { id: INTERNET, label: "Internet", kind: "internet", online: true, display: "Internet" } }] : []),
        ...plan.internet.map((g) => ({ data: { id: wanLinkID(g), source: INTERNET, target: g, origin: "wan", medium: "wired", label: "WAN" }, classes: "tree" })),
        ...plan.clusters.map((c) => ({
          data: { id: clusterID(c.device), kind: "client-cluster", device: c.device, display: clusterText(c.members, byID) },
          classes: "client-cluster",
        })),
        ...plan.clusters.map((c) => ({
          data: { id: clusterLinkID(c.device), source: c.device, target: clusterID(c.device), origin: "cluster", medium: c.wireless ? "wireless" : "wired" },
          classes: "tree",
        })),
        // The API's "parent" is the device a client hangs off; cytoscape would read it as a
        // compound parent, so it is replaced by the client's block or VLAN box.
        ...graph.nodes.map(({ parent: _parent, ...n }) => ({
          data: {
            ...n, netColor: n.network ? colors.get(n.network) : undefined,
            parent: n.kind === "client" ? boxOf(n) ?? clusterOf.get(n.id) : undefined,
            role: n.identity?.role, idsure: identitySure(n.identity) || undefined,
            display: nodeText(n),
            loopSev: worstLoop(n.loops, loopsByID),
          },
        })),
        ...graph.edges.map((e) => ({
          data: {
            ...e, label: e.origin === "loop" ? e.label : trunkLabel(e), loopSev: worstLoop(e.loops, loopsByID),
            netColor: e.origin === "client" && e.networks?.length === 1 ? colors.get(e.networks[0]) : undefined,
            flip: plan.flipped.has(e.id) || undefined,
            endLabel: plan.treeEdges.has(e.id) ? endLabel(e) : undefined,
          },
          classes: [
            plan.treeEdges.has(e.id) && e.origin !== "client" ? (((plan.positions.get(e.target)?.y ?? 0) >= (plan.positions.get(e.source)?.y ?? 0)) ? "end-target" : "end-source") : "",
            plan.treeEdges.has(e.id) ? "tree" : infra.has(e.source) && infra.has(e.target) && e.source !== e.target ? "cross" : "",
            e.origin === "client" && clusterOf.has(e.target) ? "in-cluster" : "",
          ].join(" ").trim(),
        })),
      ],
      style: topoStyle(),
      layout: { name: "preset", positions: (n: cytoscape.NodeSingular) => positions.get(n.id()) ?? plan.positions.get(n.id()) ?? { x: 0, y: 0 } } as cytoscape.LayoutOptions,
      wheelSensitivity: 0.3,
      minZoom: 0.15, maxZoom: 3,
    });
    // brand-new devices or clients (not in the last layout) put everything back in its tier
    const relaid = positions.size > 0 && graph.nodes.some((n) => !positions.has(n.id));
    if (relaid) inst.nodes().forEach((n) => { const p = plan.positions.get(n.id()); if (p && !n.isParent()) n.position(p); });
    if (zoom && positions.size && !relaid) inst.viewport(zoom);
    else { fitView(inst); requestAnimationFrame(() => { if (!inst.destroyed()) fitView(inst); }); }
    let zoomTimer = 0;
    inst.on("zoom", () => { window.clearTimeout(zoomTimer); zoomTimer = window.setTimeout(() => { if (!inst.destroyed()) scaleLabels(inst); }, 90); });
    inst.on("tap", "node", (ev) => {
      const d = ev.target.data();
      if (d.flowNode) return;
      if (d.kind === "vlan-group") setSelected({ type: "network", id: d.network });
      else if (d.kind === "client-cluster") setSelected({ type: "node", node: graph.nodes.find((n) => n.id === d.device)! });
      else setSelected({ type: "node", node: d as GNode });
    });
    inst.on("tap", "edge", (ev) => {
      const d = ev.target.data();
      if (d.origin === "cluster" || d.origin === "wan" || String(d.origin).startsWith("flow")) return;
      setSelected({ type: "edge", edge: d as GEdge });
    });
    inst.on("tap", (ev) => { if (ev.target === inst) setSelected(null); });
    // hover: light up the device, its links and what is on the other end
    inst.on("mouseover", "node", (ev) => {
      const n = ev.target as cytoscape.NodeSingular;
      if (n.isParent() && !n.hasClass("client-cluster")) return;
      let keep = n.closedNeighborhood();
      if (n.isChild()) keep = keep.union(n.parent()).union((n.parent() as cytoscape.NodeCollection).closedNeighborhood());
      keep = keep.union(keep.nodes(".client-cluster").children()).union(n.children());
      keep.edges().addClass("hl");
      inst.elements().difference(keep).not(".vlan-group").addClass("hover-fade");
    });
    inst.on("mouseout", "node", () => { inst.elements().removeClass("hover-fade hl"); });
    cy.current = inst;
    planRef.current = plan;
    setBuilt((b) => b + 1);
  }, [graph, grouped, showClients, colors, loopsByID, layoutRun]);

  // data flow: widen links by traffic, draw DNS lookups, server links and port forwards
  useEffect(() => {
    const inst = cy.current;
    if (!inst || !flowOn || !flow || !graph || !planRef.current) return;
    return applyFlow(inst, graph, planRef.current, flow);
  }, [built, flowOn, flow]);

  // with data flow on, picking a client or device shows only its flow
  const focusID = selected?.type === "node" ? selected.node.id : null;
  const framed = useRef<string | null>(null);
  useEffect(() => { if (!focusID) framed.current = null; }, [focusID]);
  useEffect(() => {
    const inst = cy.current;
    if (!inst || !flowOn || !flow || !graph || !planRef.current || !focusID) return;
    // frame the flow when it is picked, not again on every refresh
    const reframe = framed.current !== focusID;
    framed.current = focusID;
    return focusFlow(inst, graph, planRef.current, flow, focusID, reframe);
  }, [built, flowOn, flow, focusID]);

  useEffect(() => { cy.current?.edges().toggleClass("show-label", portLabels); }, [portLabels, graph, grouped, showClients, layoutRun]);

  // focus one loop: fade everything that is not on it
  useEffect(() => {
    const inst = cy.current;
    if (!inst) return;
    inst.elements().removeClass("loop-dim loop-hit");
    if (!loopFocus) return;
    const on = (ele: cytoscape.SingularElementArgument) => ((ele.data("loops") as string[] | undefined) ?? []).includes(loopFocus);
    const hits = inst.elements().filter(on);
    hits.addClass("loop-hit");
    inst.elements().difference(hits.union(hits.connectedNodes())).addClass("loop-dim");
    if (hits.length) {
      // frame the loop, without zooming far in on a loop that sits on one switch
      inst.fit(hits.union(hits.connectedNodes()), 80);
      if (inst.zoom() > 1.3) { inst.zoom(1.3); inst.center(hits); }
    }
  }, [loopFocus, graph, grouped]);

  // focus one network: fade what is not on it, thicken the links that carry it
  useEffect(() => {
    const inst = cy.current;
    if (!inst) return;
    inst.elements().removeClass("vlan-dim vlan-hit");
    if (!focus) return;
    const hits = inst.edges().filter((e) => (e.data("networks") as string[] | undefined)?.includes(focus) ?? false);
    hits.addClass("vlan-hit").data("focusColor", colors.get(focus));
    let keep = hits.connectedNodes().union(inst.nodes().filter((n) => n.data("network") === focus || n.id() === groupID(focus)));
    keep = keep.union(keep.parents()).union(keep.nodes().connectedEdges(`[origin = "cluster"]`)).union(keep.parents().connectedEdges(`[origin = "cluster"]`).connectedNodes());
    inst.elements().difference(keep.union(hits)).addClass("vlan-dim");
  }, [focus, graph, grouped, colors]);

  useEffect(() => () => cy.current?.destroy(), []);

  // the side panel opening or the window changing size resizes the map
  useEffect(() => {
    if (!ref.current || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => cy.current?.resize());
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);

  // redraw with the new colours when the theme changes
  useEffect(() => {
    const restyle = () => cy.current?.style(topoStyle());
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    window.addEventListener("ncc-theme", restyle);
    mq.addEventListener("change", restyle);
    return () => { window.removeEventListener("ncc-theme", restyle); mq.removeEventListener("change", restyle); };
  }, []);

  const relayout = () => setLayoutRun((r) => r + 1);
  const zoomBy = (f: number) => {
    const inst = cy.current;
    if (!inst) return;
    inst.animate({ zoom: { level: inst.zoom() * f, position: { x: inst.width() / 2, y: inst.height() / 2 } } } as cytoscape.AnimationOptions, { duration: 150 });
  };
  const find = (ev: FormEvent) => {
    ev.preventDefault();
    const inst = cy.current, q = query.trim().toLowerCase();
    if (!inst || !q) return;
    const hit = graph?.nodes.find((n) => n.label.toLowerCase().includes(q) || n.ip?.includes(q) || n.id.toLowerCase() === q || n.model?.toLowerCase().includes(q) ||
      n.identity?.what.toLowerCase().includes(q) || n.identity?.label?.toLowerCase().includes(q));
    setMiss(!hit);
    if (hit) selectNode(hit);
  };
  const selectNode = (hit: GNode) => {
    const inst = cy.current;
    if (!inst) return;
    const ele = inst.getElementById(hit.id);
    inst.elements().unselect();
    ele.select();
    setSelected({ type: "node", node: hit });
    inst.animate({ center: { eles: ele }, zoom: Math.max(inst.zoom(), 1.1) } as cytoscape.AnimationOptions, { duration: 250 });
  };
  const pickNode = (id: string) => {
    const n = graph?.nodes.find((x) => x.id === id);
    if (!n) return;
    selectNode(n);
    // picked from the lists under the map: bring the map back into view
    if (ref.current && ref.current.getBoundingClientRect().top < 0) ref.current.scrollIntoView({ block: "start", behavior: "smooth" });
  };
  const sel = selected?.type === "node" ? selected.node : null;

  return (
    <>
      <h1>Topology</h1>
      <div className="toolbar topo-toolbar">
        <label className="check"><input type="checkbox" checked={showClients} disabled={grouped} onChange={(e) => setWithClients(e.target.checked)} /> Show clients</label>
        <label className="check" title="Draw a box per VLAN around its clients">
          <input type="checkbox" checked={grouped} disabled={!lanNets.length} onChange={(e) => setGrouped(e.target.checked)} /> Group by VLAN
        </label>
        <label className="check" title="Show the port numbers on every link (hover a device to see its own)">
          <input type="checkbox" checked={portLabels} onChange={(e) => setPortLabels(e.target.checked)} /> Port labels
        </label>
        <label className="check" title="Show traffic and DNS lookups flowing to the internet, and which devices call which servers">
          <input type="checkbox" checked={flowOn} onChange={(e) => setFlowOn(e.target.checked)} /> Data flow
        </label>
        {flowOn && (
          <div className="seg small-seg" role="group" aria-label="Data flow period">
            {flowWindows.map((w) => (
              <button key={w.id} className={w.id === flowWin ? "on" : ""} aria-pressed={w.id === flowWin} onClick={() => chooseWin(w.id)}>{w.label}</button>
            ))}
          </div>
        )}
        <button onClick={relayout} title="Put every device back in its tier">Tidy up</button>
        <form className={`topo-search${miss ? " miss" : ""}`} onSubmit={find} role="search">
          <Icon name="search" size={15} />
          <input type="search" placeholder={showClients ? "Find a device or client" : "Find a device"} aria-label="Find on the map" value={query}
            onChange={(e) => { setQuery(e.target.value); setMiss(false); }} />
        </form>
        {miss && <span className="muted small">Not on the map{showClients ? "" : " (clients are hidden)"}.</span>}
      </div>
      {loops.length > 0 && (
        <section className={`card loop-card ${loops.some((l) => l.severity === "critical") ? "bad" : "warn"}`} aria-label="Switching loops">
          <h2>{loops.length} switching loop{loops.length === 1 ? "" : "s"} found</h2>
          <p className="muted small">Each entry names the switch and the exact ports. Red: nothing is stopping the loop. Amber: spanning tree has shut one port, so the extra path is held closed.</p>
          <LoopList loops={loops} focus={loopFocus} onFocus={setLoopFocus} />
        </section>
      )}
      {lanNets.length > 0 && (
        <div className="vlan-legend" role="group" aria-label="Networks">
          {lanNets.map((n) => (
            <button key={n.id} className={`vlan-chip${focus === n.id ? " on" : ""}`} aria-pressed={focus === n.id}
              title={focus === n.id ? "Show all networks" : `Highlight ${n.name} and the links that carry it`}
              onClick={() => setFocus(focus === n.id ? null : n.id)}>
              <i className="vlan-swatch" style={{ background: colors.get(n.id) }} />
              <span>{n.name}</span>
              <span className="muted small">{vlanText(n)}</span>
              {n.zone && <span className={`pill ${zonePill[n.zone] ?? ""}`}>{zoneText(n)}</span>}
              <span className="muted small">{n.clients} client{n.clients === 1 ? "" : "s"}</span>
            </button>
          ))}
        </div>
      )}
      <div className="topo">
        <div className="topo-stage">
          <div ref={ref} className="topo-canvas" />
          <div className="topo-zoom" role="group" aria-label="Zoom">
            <button onClick={() => zoomBy(1.25)} title="Zoom in" aria-label="Zoom in"><Icon name="plus" size={16} /></button>
            <button onClick={() => zoomBy(0.8)} title="Zoom out" aria-label="Zoom out"><Icon name="minus" size={16} /></button>
            <button onClick={() => cy.current && fitView(cy.current)} title="Fit the whole network" aria-label="Fit to screen"><Icon name="fit" size={16} /></button>
          </div>
          {legend ? (
            <div className="topo-legend card" aria-label="Map key">
              <div className="topo-legend-head"><strong>Map key</strong><button className="link" onClick={() => setLegend(false)} aria-label="Hide map key">Hide</button></div>
              <ul>
                <li><svg width="28" height="10"><path d="M2 5h24" className="lg-cable" /></svg>Cable</li>
                <li><svg width="28" height="10"><path d="M2 5h24" className="lg-wifi" /></svg>Wireless</li>
                <li><svg width="28" height="10"><path d="M2 8Q14 -2 26 8" className="lg-cable" fill="none" /></svg>Extra link (closes a ring)</li>
                <li><svg width="28" height="10"><path d="M2 5h24" className="lg-bad" /></svg>Loop, nothing stopping it</li>
                <li><svg width="28" height="10"><path d="M2 5h24" className="lg-warn" /></svg>Loop held shut by spanning tree</li>
                <li><svg width="28" height="12"><circle cx="8" cy="6" r="4.5" className="lg-good" /><circle cx="21" cy="6" r="4.5" className="lg-off" /></svg>Online / offline</li>
                <li><svg width="28" height="14"><rect x="7" y="1.5" width="14" height="11" rx="3" className="lg-dashed" /></svg>Switch NCC found, not managed</li>
                <li><svg width="28" height="14"><circle cx="14" cy="7" r="4" className="lg-dmz" /></svg>DMZ host; client colour = VLAN</li>
                {flowOn && (
                  <>
                    <li><svg width="28" height="10"><path d="M2 5h24" className="lg-flow" /></svg>Traffic (wider = more data)</li>
                    <li><svg width="28" height="10"><path d="M2 5h24" className="lg-flow-dns" /></svg>DNS lookups and upstream</li>
                    <li><svg width="28" height="10"><path d="M2 5h24" className="lg-flow-link" /></svg>Device calls a server by name</li>
                    <li><svg width="28" height="10"><path d="M2 5h24" className="lg-flow-in" /></svg>Port forwarded in from the internet</li>
                  </>
                )}
              </ul>
            </div>
          ) : (
            <button className="topo-legend-show" onClick={() => setLegend(true)}>Map key</button>
          )}
        </div>
        {sel && (
          <aside className="card topo-side">
            <h2>{sel.label}</h2>
            <dl className="kv">
              {sel.dnsName && sel.alias && (<><dt>Also known as</dt><dd>{sel.alias}</dd></>)}
              <dt>{sel.identity && sel.kind !== "client" ? "Router sees" : "Kind"}</dt><dd>{kindLabel[sel.kind] ?? sel.kind}</dd>
              {sel.make && sel.make !== "unknown" && (<><dt>{sel.kind === "client" ? "Vendor" : "Make"}</dt><dd>{sel.make}</dd></>)}
              {sel.model && !(sel.identity && sel.discovery === "inferred") && (<><dt>Model</dt><dd>{sel.model}</dd></>)}
              {sel.ip && (<><dt>IP</dt><dd className="mono">{sel.ip}</dd></>)}
              {sel.kind === "internet" ? (<><dt>Reached through</dt><dd>{graph?.nodes.filter((n) => n.kind === "gateway").map((n) => n.label).join(", ")}</dd></>)
                : (<><dt>MAC / id</dt><dd className="mono small">{sel.id}</dd></>)}
              {sel.discovery && (<><dt>Found by</dt><dd>{discoveryLabel[sel.discovery] ?? sel.discovery}</dd></>)}
              {sel.clients ? (<><dt>Clients</dt><dd>{sel.clients}</dd></>) : null}
              {sel.network && (<><dt>{sel.kind === "client" ? "Network" : "Mgmt network"}</dt><dd><NetName id={sel.network} nets={nets} colors={colors} /></dd></>)}
              {!sel.network && sel.vlan ? (<><dt>VLAN</dt><dd>{sel.vlan}</dd></>) : null}
              {sel.zone && (<><dt>Zone</dt><dd><span className={`pill ${zonePill[sel.zone] ?? ""}`}>{zoneText(nets.get(sel.network ?? "") ?? { zone: sel.zone })}</span></dd></>)}
              {sel.ssid && (<><dt>SSID</dt><dd>{sel.ssid}</dd></>)}
            </dl>
            {sel.kind !== "internet" && <IdentityPanel node={sel} canEdit={!!user && user.role !== "viewer"} onSaved={() => setReload((r) => r + 1)} />}
            <RelatedPanel related={sel.related} />
            {sel.loops?.length ? (
              <>
                <h3 className="small">Loops on this device</h3>
                <LoopList compact loops={sel.loops.map((id) => loopsByID.get(id)).filter((l): l is Loop => !!l)} focus={loopFocus} onFocus={setLoopFocus} />
              </>
            ) : null}
            {sel.kind !== "client" && sel.kind !== "internet" && (
              <>
                <h3 className="small">Ports</h3>
                <PortsPanel id={sel.id} tick={tick} swatch={(id) => (id ? colors.get(id) : undefined)} onPick={pickNode} />
              </>
            )}
            {sel.ports && sel.ports.length > 0 && (
              <>
                <h3 className="small">Port VLANs</h3>
                <table className="vlan-ports small">
                  <thead><tr><th>Port</th><th>Untagged</th><th>Tagged</th></tr></thead>
                  <tbody>
                    {sel.ports.map((p) => (
                      <tr key={p.name} className={p.up ? "" : "muted"}>
                        <td>{p.name}{p.profile && <div className="muted">{p.profile}</div>}</td>
                        <td>{p.native ? <NetName id={p.native} nets={nets} colors={colors} /> : <span className="muted">none</span>}</td>
                        <td>{p.tagged?.length ? p.tagged.map((t) => <div key={t}><NetName id={t} nets={nets} colors={colors} /></div>) : <span className="muted">none</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
            {flowOn && flow && graph && <FlowNodeSection flow={flow} node={sel} nodes={graph.nodes} win={flowWin} onPick={pickNode} />}
            {sel.ip && (
              <a className="button" href={`#/dns?ip=${encodeURIComponent(sel.ip)}&name=${encodeURIComponent(sel.label.toLowerCase().replace(/[^a-z0-9-]+/g, "-"))}`}>
                Add DNS record…
              </a>
            )}
          </aside>
        )}
        {selected?.type === "edge" && (
          <aside className="card topo-side">
            <h2>{selected.edge.origin === "loop" ? "Looping cable" : "Link"}</h2>
            <dl className="kv">
              {selected.edge.label && (<><dt>Ports</dt><dd>{selected.edge.label}</dd></>)}
              <dt>Medium</dt><dd>{selected.edge.medium === "wireless" ? "Wireless" : "Cable"}</dd>
              {selected.edge.speed_mbps ? (<><dt>Speed</dt><dd>{selected.edge.speed_mbps} Mbps</dd></>) : null}
            </dl>
            {selected.edge.origin !== "loop" && <h3 className="small">Networks carried</h3>}
            {selected.edge.networks?.length
              ? <ul className="vlan-list">{selected.edge.networks.map((id) => <li key={id}><NetName id={id} nets={nets} colors={colors} /></li>)}</ul>
              : selected.edge.origin === "loop" ? null : <p className="muted small">Unknown. UniFi did not report VLAN settings for this port.</p>}
            {selected.edge.loops?.length ? (
              <>
                <h3 className="small">Part of</h3>
                <LoopList compact loops={selected.edge.loops.map((id) => loopsByID.get(id)).filter((l): l is Loop => !!l)} focus={loopFocus} onFocus={setLoopFocus} />
              </>
            ) : null}
          </aside>
        )}
        {selected?.type === "network" && nets.get(selected.id) && (() => {
          const n = nets.get(selected.id)!;
          return (
            <aside className="card topo-side">
              <h2><NetName id={n.id} nets={nets} colors={colors} /></h2>
              <dl className="kv">
                {n.subnet && (<><dt>Subnet</dt><dd className="mono">{n.subnet}</dd></>)}
                {n.zone && (<><dt>Zone</dt><dd><span className={`pill ${zonePill[n.zone] ?? ""}`}>{zoneText(n)}</span>
                  {n.zone_source === "inferred" && <div className="muted small">Guessed from the network's name and purpose; this console has no zone-based firewall.</div>}</dd></>)}
                {n.purpose && (<><dt>Purpose</dt><dd>{n.purpose}</dd></>)}
                <dt>Isolated</dt><dd>{n.isolated ? "Yes" : "No"}</dd>
                <dt>Internet</dt><dd>{n.internet_access ? "Allowed" : "Blocked"}</dd>
                {n.ssids?.length ? (<><dt>Wi-Fi</dt><dd>{n.ssids.join(", ")}</dd></>) : null}
                <dt>Clients</dt><dd>{n.clients}</dd>
              </dl>
            </aside>
          );
        })()}
      </div>
      {flowOn && flowErr && <p role="alert" className="error">Data flow: {flowErr}</p>}
      {flowOn && flow && graph && <FlowCards flow={flow} nodes={graph.nodes} nets={nets} win={flowWin} onPick={pickNode} />}
      {graph && graph.nodes.length === 0 && <p className="muted">No topology yet. Add your UniFi console in <a href="#/settings">Settings</a>.</p>}
    </>
  );
}
