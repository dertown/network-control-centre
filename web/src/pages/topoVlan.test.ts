import { afterEach, describe, expect, it, vi } from "vitest";
import type { GEdge, GNetwork, GNode } from "../api";
import { groupID, groupNodes, networkColors, trunkLabel, vlanText, zoneText } from "./topoVlan";

const net = (o: Partial<GNetwork>): GNetwork => ({ id: "n", name: "Net", internet_access: true, target: "t", clients: 0, devices: 0, ...o });

afterEach(() => vi.unstubAllGlobals());

describe("zoneText", () => {
  it("names the standard zones and custom ones", () => {
    expect(zoneText({})).toBe("");
    expect(zoneText({ zone: "hotspot" })).toBe("Guest / hotspot");
    expect(zoneText({ zone: "custom", zone_name: "Lab" })).toBe("Lab");
    expect(zoneText({ zone: "custom" })).toBe("Custom zone");
    expect(zoneText({ zone: "weird", zone_name: "Named" })).toBe("Named");
    expect(zoneText({ zone: "weird" })).toBe("weird");
  });
});

describe("vlanText", () => {
  it("describes a network's VLAN", () => {
    expect(vlanText(null)).toBe("");
    expect(vlanText(net({ purpose: "wan" }))).toBe("WAN");
    expect(vlanText(net({ vlan: 20 }))).toBe("VLAN 20");
    expect(vlanText(net({}))).toBe("untagged");
  });
});

describe("networkColors", () => {
  it("gives each LAN network its own colour and WAN the muted one", () => {
    vi.stubGlobal("document", { documentElement: { getAttribute: () => "light" } });
    const colors = networkColors([net({ id: "a" }), net({ id: "w", purpose: "wan" }), net({ id: "b" })], "#999999");
    expect(colors.get("w")).toBe("#999999");
    expect(colors.get("a")).not.toBe(colors.get("b"));
    expect(colors.get("a")).toMatch(/^#[0-9a-f]{6}$/);
  });

  it("uses a different shade in the dark theme", () => {
    vi.stubGlobal("document", { documentElement: { getAttribute: () => "light" } });
    const light = networkColors([net({ id: "a" })], "#999").get("a");
    vi.stubGlobal("document", { documentElement: { getAttribute: () => "dark" } });
    expect(networkColors([net({ id: "a" })], "#999").get("a")).not.toBe(light);
    expect(networkColors(undefined, "#999").size).toBe(0);
  });
});

describe("groupNodes", () => {
  it("makes a box only for networks that have clients on the map", () => {
    const nodes = [{ id: "c1", kind: "client", network: "a", online: true, label: "c1" }, { id: "s", kind: "switch", network: "b", online: true, label: "s" }] as GNode[];
    const boxes = groupNodes(nodes, [net({ id: "a", name: "Main", vlan: 10, zone: "internal" }), net({ id: "b" })], new Map([["a", "#123456"]]));
    expect(boxes).toHaveLength(1);
    expect(boxes[0].data.id).toBe(groupID("a"));
    expect(boxes[0].data.display).toBe("Main · VLAN 10 · Internal");
    expect(boxes[0].data.netColor).toBe("#123456");
  });
});

describe("trunkLabel", () => {
  it("adds a VLAN count to links carrying several networks", () => {
    const edge = (o: Partial<GEdge>) => ({ label: "Port 3", networks: [], ...o }) as GEdge;
    expect(trunkLabel(edge({ networks: ["a", "b", "c"] }))).toBe("Port 3 · 3 VLANs");
    expect(trunkLabel(edge({ networks: ["a"] }))).toBe("Port 3");
    expect(trunkLabel(edge({ networks: ["a", "b"], origin: "client" }))).toBe("Port 3");
    expect(trunkLabel(edge({ label: undefined, networks: ["a", "b"] }))).toBe("2 VLANs");
  });
});
