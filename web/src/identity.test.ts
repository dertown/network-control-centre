import { describe, expect, it } from "vitest";
import { sharedPortWarning } from "./identity";

describe("sharedPortWarning", () => {
  it("warns when several machines behind a port are named as one host", () => {
    const w = sharedPortWarning(["pve", "pve2", "idrac"], "hypervisor");
    expect(w).toContain("3 separate machines");
    expect(w).toContain("pve2");
  });
  it("stays quiet for a switch, one machine, or no list", () => {
    expect(sharedPortWarning(["pve", "pve2"], "switch")).toBe("");
    expect(sharedPortWarning(["pve"], "hypervisor")).toBe("");
    expect(sharedPortWarning(undefined, "hypervisor")).toBe("");
  });
});
