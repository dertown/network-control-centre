import { describe, expect, it } from "vitest";
import type { GEdge, GNode } from "../api";
import { planLayout } from "./topoLayout";

const node = (o: Partial<GNode> & { id: string; kind: string }): GNode => ({ label: o.id, online: true, ...o });
const edge = (id: string, source: string, target: string, origin: string): GEdge => ({ id, source, target, medium: "wired", origin });

describe("planLayout", () => {
  it("gives hosts on a shared port their own places when clients are otherwise hidden", () => {
    const nodes = [
      node({ id: "gw", kind: "gateway" }),
      node({ id: "inf", kind: "unmanaged-switch", discovery: "inferred" }),
      node({ id: "pve", kind: "client", parent: "inf" }),
      node({ id: "pve2", kind: "client", parent: "inf" }),
    ];
    const edges = [edge("e1", "gw", "inf", "inferred"), edge("e2", "inf", "pve", "client"), edge("e3", "inf", "pve2", "client")];
    const plan = planLayout(nodes, edges, { withClusters: true });
    const a = plan.positions.get("pve")!, b = plan.positions.get("pve2")!;
    expect(a).toBeTruthy();
    expect(b).toBeTruthy();
    expect(a.x !== b.x || a.y !== b.y).toBe(true);
    expect(plan.clusters).toHaveLength(1);
    expect(plan.clusters[0].members.sort()).toEqual(["pve", "pve2"]);
  });
});
