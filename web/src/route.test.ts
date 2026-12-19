import { afterEach, describe, expect, it, vi } from "vitest";
import { hashParam, hashParams, loadPref, savePref } from "./route";

afterEach(() => vi.unstubAllGlobals());

describe("hash route", () => {
  it("reads the query part of the hash", () => {
    vi.stubGlobal("window", { location: { hash: "#/dns?tab=zones&zone=home.lan" } });
    expect(hashParams().get("tab")).toBe("zones");
    expect(hashParam("zone")).toBe("home.lan");
    expect(hashParam("missing")).toBeNull();
  });
  it("is empty without a query", () => {
    vi.stubGlobal("window", { location: { hash: "#/dns" } });
    expect([...hashParams()]).toEqual([]);
  });
});

describe("preferences", () => {
  const store = () => {
    const m = new Map<string, string>();
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
  };
  it("round-trips a saved choice and rejects unknown values", () => {
    vi.stubGlobal("localStorage", store());
    expect(loadPref("view", ["a", "b"] as const, "a")).toBe("a");
    savePref("view", "b");
    expect(loadPref("view", ["a", "b"] as const, "a")).toBe("b");
    savePref("view", "zzz");
    expect(loadPref("view", ["a", "b"] as const, "a")).toBe("a");
  });
  it("falls back when storage is blocked", () => {
    const blocked = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); } };
    vi.stubGlobal("localStorage", blocked);
    expect(loadPref("view", ["a", "b"] as const, "b")).toBe("b");
    expect(() => savePref("view", "a")).not.toThrow();
  });
});
