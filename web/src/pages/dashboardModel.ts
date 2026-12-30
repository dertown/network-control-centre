// Data loading and summarising for the Dashboard.
//
// The Dashboard is a read-only overview: it pulls the latest snapshot from every area of NCC
// (network devices, clients, traffic, loops, certificates, firewall, storage, VMs, smart home)
// and boils it down to two things:
//
//   1. one list of everything that needs attention, worst first (`buildAttention`), and
//   2. one status summary per area (`summarise`), shown as a tile.
//
// Keeping this out of the component makes the page itself a plain layout and keeps each
// problem reported in exactly one place.

import { useEffect, useMemo, useRef, useState } from "react";
import {
  api, Cert, Client, Device, DNSReport, Firewall, Graph, HostsView, Loop, NodeRole, PortForward, SmartSource, StorageSource, Target, TrafficView, VMView, WiFiTarget,
} from "../api";
import { record, recent } from "../history";
import { IconName } from "../icons";
import { identityLine } from "../identity";
import { kindLabel } from "../live";

/** Everything the Dashboard shows. A field is undefined until its first successful load. */
export interface DashData {
  /** Network devices, named as they are on the topology map (see withMapNames). */
  devices?: DashDevice[];
  clients?: Client[];
  targets?: Target[];
  certs?: Cert[];
  loops?: Loop[];
  traffic?: TrafficView;
  firewall?: Firewall[];
  storage?: StorageSource[];
  vms?: VMView;
  smart?: SmartSource[];
  dns?: DNSReport;
  wifi?: WiFiTarget[];
  /** Every device seen on the network, with the rogue-device findings (IP Scanner). */
  hosts?: HostsView;
  /** The topology map, for the names people gave devices there. */
  graph?: Graph;
  /** Recent samples for the sparklines (kept per browser tab by history.ts). */
  hist: { clients: number[]; down: number[]; up: number[] };
}

// Each area is fetched independently so a failing endpoint (say, no hypervisor configured
// or a permissions error) never blanks the rest of the page; it simply keeps its last value.
async function loadAll(): Promise<Partial<DashData>> {
  const get = <T>(path: string) => api<T>("GET", path).catch(() => undefined);
  const [devices, clients, targets, certs, loops, traffic, firewall, storage, vms, smart, dns, wifi, graph, hosts] = await Promise.all([
    get<Device[]>("/api/devices"),
    get<Client[]>("/api/clients"),
    get<Target[]>("/api/targets"),
    get<Cert[]>("/api/certs"),
    get<Loop[]>("/api/loops"),
    get<TrafficView>("/api/traffic?window=session"),
    get<Firewall[]>("/api/firewall"),
    get<{ sources: StorageSource[] | null }>("/api/storage"),
    get<VMView>("/api/vms"),
    get<{ sources: SmartSource[] | null }>("/api/smarthome"),
    get<DNSReport>("/api/dns/check"),
    get<{ targets: WiFiTarget[] }>("/api/wifi"),
    get<Graph>("/api/topology"),
    get<HostsView>("/api/hosts"),
  ]);
  const out: Partial<DashData> = { devices, clients, targets, certs, loops, traffic, firewall, vms, dns, graph, hosts };
  if (storage) out.storage = storage.sources ?? [];
  if (smart) out.smart = smart.sources ?? [];
  if (wifi) out.wifi = wifi.targets;
  // drop failed loads so the merge below keeps the previous value
  (Object.keys(out) as (keyof DashData)[]).forEach((k) => out[k] === undefined && delete out[k]);
  return out;
}

/**
 * useDashboardData reloads every area when `tick` changes (a server-sent event: new snapshot,
 * poll error, DNS change). Ticks can arrive in bursts, one per polled target, so loads are
 * coalesced: while a load is running, further ticks only queue a single follow-up load
 * instead of starting ten overlapping rounds of requests.
 */
export function useDashboardData(tick: number): DashData {
  const [data, setData] = useState<DashData>(() => ({ hist: { clients: recent("clients"), down: recent("down"), up: recent("up") } }));
  const running = useRef(false);
  const queued = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  useEffect(() => {
    if (running.current) {
      queued.current = true;
      return;
    }
    running.current = true;
    (async () => {
      do {
        queued.current = false;
        const next = await loadAll();
        if (!mounted.current) break;
        setData((prev) => {
          const hist = { ...prev.hist };
          if (next.clients) hist.clients = record("clients", next.clients.length);
          if (next.traffic) {
            const online = next.traffic.clients.filter((c) => c.online);
            hist.down = record("down", online.reduce((s, c) => s + c.down_rate, 0));
            hist.up = record("up", online.reduce((s, c) => s + c.up_rate, 0));
          }
          return { ...prev, ...next, hist };
        });
      } while (queued.current);
      running.current = false;
    })();
  }, [tick]);

  // names are applied on read, so a failed map load keeps the last names and a failed device
  // load keeps the last devices, each independently
  const devices = useMemo(() => data.devices && withMapNames(data.devices, data.graph), [data.devices, data.graph]);
  return devices === data.devices ? data : { ...data, devices };
}

/** A network device as the Dashboard shows it: with the name and description it has on the map. */
export interface DashDevice extends Device {
  /** What the map says the device is (its identity), shown in place of the model. */
  what?: string;
  /** Its role on the map, which picks the icon there. */
  role?: NodeRole;
  /** The device's own name, when the map shows another one. */
  listedAs?: string;
}

/**
 * withMapNames names each device the way the topology map does. The map shows the name a
 * person gave the device there (or a confident identity NCC found, such as the Proxmox host
 * behind an unmanaged "switch"), so the Dashboard shows the same name instead of the
 * controller's or the LLDP neighbour's. Devices the map doesn't have keep their own names.
 */
export function withMapNames(devices: Device[], graph?: Graph): DashDevice[] {
  if (!graph?.nodes?.length) return devices;
  const byID = new Map(graph.nodes.map((n) => [n.id, n]));
  return devices.map((d) => {
    const n = byID.get(d.id);
    if (!n) return d;
    const out: DashDevice = { ...d };
    if (n.label && n.label !== d.name) {
      out.name = n.label;
      out.listedAs = d.name;
    }
    if (n.identity) {
      out.what = identityLine(n.identity);
      out.role = n.identity.role;
    }
    return out;
  });
}

// ---------------------------------------------------------------------------------------
// Attention list

export type Level = "critical" | "warning";

/** One problem, phrased for a person, with a link to the page where it can be fixed. */
export interface Attention {
  key: string;
  level: Level;
  icon: IconName;
  title: string;
  detail?: string;
  href: string;
  /** Short name of the area, shown as the link text ("Topology", "Storage"...). */
  area: string;
}

/** InternetState is derived from the gateway: online, and its WAN (uplink) port up. */
export interface InternetState {
  state: "up" | "down" | "unknown";
  gateway?: Device;
  /** WAN link speed in Mbit/s, when the gateway reports it. */
  speed?: number;
}

export function internetState(devices: Device[] = []): InternetState {
  const gws = devices.filter((d) => d.kind === "gateway" && d.discovery === "controller");
  if (gws.length === 0) return { state: "unknown" };
  // with several gateways, the internet is up if any of them has a working WAN
  for (const gw of gws) {
    const wan = gw.ports?.find((p) => p.uplink);
    if (gw.online && (!wan || wan.up)) return { state: "up", gateway: gw, speed: wan?.speed_mbps };
  }
  return { state: "down", gateway: gws[0] };
}

/** Port forwards that are switched on, across every router. */
export function openForwards(fw: Firewall[] = []): PortForward[] {
  return fw.flatMap((f) => f.forwards ?? []).filter((p) => p.enabled);
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * buildAttention gathers every problem from every area into one list, critical first.
 * Each problem appears once; the area tiles only count them, they don't list them again.
 */
export function buildAttention(d: DashData): Attention[] {
  const out: Attention[] = [];
  const net = internetState(d.devices);

  if (net.state === "down") {
    out.push({
      key: "internet", level: "critical", icon: "internet", area: "Devices", href: "#/devices",
      title: "Internet is down",
      detail: net.gateway?.online ? `${net.gateway.name} is up but its WAN port has no link.` : `${net.gateway?.name ?? "The gateway"} is not responding.`,
    });
  }

  for (const l of d.loops ?? []) {
    out.push({
      key: `loop-${l.id}`, level: l.severity, icon: "alert", area: "Topology", href: "#/topology",
      title: l.severity === "critical" ? `Switching loop: ${l.summary}` : `Loop contained by spanning tree: ${l.summary}`,
      detail: l.ports.map((p) => `${p.device_name}${p.port_name ? ` ${p.port_name}` : ""}`).join(", "),
    });
  }

  // the gateway is already reported as "internet down", so don't repeat it as an offline device
  for (const dev of (d.devices ?? []).filter((x) => x.discovery === "controller" && !x.online)) {
    if (net.state === "down" && dev.id === net.gateway?.id) continue;
    out.push({
      key: `dev-${dev.id}`, level: dev.kind === "gateway" || dev.kind === "switch" ? "critical" : "warning",
      icon: "devices", area: "Devices", href: "#/devices",
      title: `${dev.name} is ${dev.state || "offline"}`,
      detail: [kindLabel[dev.kind] ?? dev.kind, dev.model, dev.ip].filter(Boolean).join(" · ") +
        ` · This is the console's view: it has lost its management link to the device, which may still pass traffic. If it sits in another zone (such as a DMZ), check that zone can reach the console on TCP 8080 and UDP 3478 (Firewall).`,
    });
  }

  for (const h of (d.vms?.hosts ?? []).filter((x) => !x.online)) {
    out.push({
      key: `host-${h.target}-${h.name}`, level: "critical", icon: "server", area: "Virtual machines", href: "#/vms",
      title: `VM host ${h.name} is offline`, detail: "Virtual machines on it are unreachable.",
    });
  }

  for (const s of d.storage ?? []) {
    for (const [i, a] of (s.inventory?.alerts ?? []).entries()) {
      out.push({
        key: `st-${s.id}-${i}`, level: a.level, icon: "nas", area: "Storage", href: "#/storage",
        title: `${s.name}: ${a.subject}`, detail: a.message,
      });
    }
  }

  for (const s of d.smart ?? []) {
    for (const [i, a] of (s.inventory?.alerts ?? []).entries()) {
      out.push({
        key: `sh-${s.id}-${i}`, level: a.level, icon: "home", area: "Smart home", href: "#/iot",
        title: a.subject, detail: a.message,
      });
    }
  }

  // Wi-Fi: each critical setting (an open network, WEP, WPA1) on its own line; the warnings of
  // a router folded into one line, since the Wi-Fi page lists them.
  for (const t of d.wifi ?? []) {
    for (const f of t.findings.filter((x) => x.severity === "critical")) {
      out.push({
        key: `wifi-${t.id}-${f.kind}-${f.ssid_id ?? f.device_id ?? ""}`, level: "critical", icon: "wifi", area: "Wi-Fi", href: "#/wifi",
        title: f.summary, detail: f.fix,
      });
    }
    const warn = t.findings.filter((x) => x.severity === "warning");
    if (warn.length) {
      out.push({
        key: `wifi-${t.id}-warnings`, level: "warning", icon: "wifi", area: "Wi-Fi", href: "#/wifi",
        title: `${plural(warn.length, "Wi-Fi setting")} on ${t.name} could be safer or faster`,
        detail: [...new Set(warn.map((f) => f.ssid ?? f.device ?? ""))].filter(Boolean).join(", "),
      });
    }
  }

  // DNS chain: clients should get the internal DNS server, which forwards to the ISP.
  // Things NCC can't check yet are listed too, so a half-configured check isn't silently green.
  for (const c of d.dns?.checks ?? []) {
    if (c.status === "pass" || c.status === "skip") continue;
    const parts = c.status === "unknown" ? [c.detail] : [c.actual && `Set to ${c.actual}`, c.expected && `expected ${c.expected}`];
    out.push({
      key: `dns-${c.id}`, level: "warning", icon: "dns", area: "DNS", href: "#/dns",
      title: c.title, detail: parts.filter(Boolean).join(", ") || c.detail,
    });
  }

  for (const c of d.certs ?? []) {
    if (c.status === "ok") continue;
    out.push({
      key: `cert-${c.id}`, level: c.status === "expiring" ? "warning" : "critical", icon: "cert", area: "Vault", href: "#/vault",
      title: c.days_left < 0 ? `Certificate ${c.name} has expired` : `Certificate ${c.name} expires in ${plural(c.days_left, "day")}`,
      detail: new Date(c.not_after).toLocaleDateString(undefined, { dateStyle: "medium" }),
    });
  }

  // rogue-device hunt: shared or out-of-place addresses are critical; new and unknown devices
  // are one warning each, so a busy network doesn't fill the list
  if (d.hosts) {
    const byMAC = new Map(d.hosts.hosts.map((h) => [h.mac, h]));
    const names = (macs: string[]) => {
      const n = macs.slice(0, 4).map((m) => { const h = byMAC.get(m); return h?.name || h?.ip || m; });
      return n.join(", ") + (macs.length > 4 ? ` and ${macs.length - 4} more` : "");
    };
    for (const f of d.hosts.findings) {
      if (f.severity === "high") {
        out.push({ key: `hosts-${f.code}`, level: "critical", icon: "shield", area: "IP Scanner", href: "#/hosts", title: f.title, detail: names(f.macs) });
      }
    }
    const fresh = d.hosts.findings.find((f) => f.code === "new");
    if (fresh) {
      out.push({ key: "hosts-new", level: "warning", icon: "shield", area: "IP Scanner", href: "#/hosts",
        title: `${plural(fresh.macs.length, "new device")} joined the network today`, detail: names(fresh.macs) });
    }
    const unknown = d.hosts.findings.find((f) => f.code === "unknown");
    if (unknown && d.hosts.stats.approved > 0) {
      const old = unknown.macs.filter((m) => !fresh?.macs.includes(m));
      if (old.length) {
        out.push({ key: "hosts-unknown", level: "warning", icon: "shield", area: "IP Scanner", href: "#/hosts",
          title: `${plural(old.length, "device")} online that nobody approved`, detail: names(old) });
      }
    }
  }

  for (const t of (d.targets ?? []).filter((x) => x.enabled && x.last_error)) {
    out.push({
      key: `tgt-${t.id}`, level: "warning", icon: "link", area: "Settings", href: "#/settings",
      title: `Can't read ${t.name}`, detail: t.last_error,
    });
  }

  // stable sort: critical first, otherwise keep the order above (internet, loops, devices...)
  return out.sort((a, b) => (a.level === b.level ? 0 : a.level === "critical" ? -1 : 1));
}

export { plural };
