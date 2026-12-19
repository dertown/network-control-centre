import { describe, expect, it } from "vitest";
import type { Device, Firewall, Graph } from "../api";
import { internetState, openForwards, plural, withMapNames } from "./dashboardModel";

const dev = (o: Partial<Device>): Device =>
  ({ id: "d", name: "Dev", kind: "switch", make: "", model: "", model_code: "", mac: "", online: true, managed: true, discovery: "controller", clients: 0, target: "t", ...o }) as Device;

describe("internetState", () => {
  it("is unknown without a controller-managed gateway", () => {
    expect(internetState()).toEqual({ state: "unknown" });
    expect(internetState([dev({ kind: "switch" }), dev({ kind: "gateway", discovery: "lldp" })]).state).toBe("unknown");
  });

  it("is up when a gateway is online with its WAN port up, reporting the speed", () => {
    const gw = dev({ kind: "gateway", ports: [{ index: 1, name: "WAN", up: true, uplink: true, speed_mbps: 1000 }] });
    expect(internetState([gw])).toMatchObject({ state: "up", speed: 1000 });
  });

  it("is down when the only WAN port is down or the gateway is offline", () => {
    const wanDown = dev({ kind: "gateway", ports: [{ index: 1, name: "WAN", up: false, uplink: true }] });
    expect(internetState([wanDown]).state).toBe("down");
    expect(internetState([dev({ kind: "gateway", online: false })]).state).toBe("down");
  });

  it("is up if any one of several gateways works", () => {
    const bad = dev({ id: "a", kind: "gateway", online: false });
    const good = dev({ id: "b", kind: "gateway" });
    expect(internetState([bad, good])).toMatchObject({ state: "up", gateway: good });
  });
});

describe("openForwards", () => {
  it("lists only enabled port forwards across all routers", () => {
    const fw = [
      { forwards: [{ id: "1", enabled: true }, { id: "2", enabled: false }] },
      { forwards: [{ id: "3", enabled: true }] },
      {},
    ] as unknown as Firewall[];
    expect(openForwards(fw).map((f) => f.id)).toEqual(["1", "3"]);
    expect(openForwards()).toEqual([]);
  });
});

describe("plural", () => {
  it("counts with the right noun form", () => {
    expect(plural(1, "device")).toBe("1 device");
    expect(plural(2, "device")).toBe("2 devices");
    expect(plural(0, "city", "cities")).toBe("0 cities");
  });
});

describe("withMapNames", () => {
  const devices = [dev({ id: "a", name: "Controller name" }), dev({ id: "b", name: "Plain" })];

  it("returns the devices unchanged when there is no map", () => {
    expect(withMapNames(devices)).toBe(devices);
    expect(withMapNames(devices, { nodes: [], edges: [] } as Graph)).toBe(devices);
  });

  it("uses the name shown on the map and remembers the original", () => {
    const graph = { nodes: [{ id: "a", label: "Rack switch", kind: "switch", online: true }], edges: [] } as unknown as Graph;
    const out = withMapNames(devices, graph);
    expect(out[0]).toMatchObject({ name: "Rack switch", listedAs: "Controller name" });
    expect(out[1].name).toBe("Plain");
  });
});
