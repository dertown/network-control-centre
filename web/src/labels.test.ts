import { describe, expect, it } from "vitest";
import { discoveryLabel, kindLabel, roleLabel } from "./live";

describe("label tables", () => {
  it("name every device kind the map can show", () => {
    for (const k of ["gateway", "switch", "ap", "unmanaged-switch", "unknown", "client", "internet"]) {
      expect(kindLabel[k], k).toBeTruthy();
    }
  });

  it("name every identified role", () => {
    for (const r of ["switch", "router", "ap", "hypervisor", "nas", "server", "vm", "container", "dns", "iot", "computer", "other"]) {
      expect(roleLabel[r], r).toBeTruthy();
    }
  });

  it("name how a device was discovered", () => {
    expect(Object.keys(discoveryLabel).sort()).toEqual(["controller", "inferred", "lldp"]);
  });
});
