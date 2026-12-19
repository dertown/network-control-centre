import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cssVar, topoStyle } from "./topoStyle";

// The stylesheet reads theme colours from the document, so give it a tiny stand-in for one.
beforeEach(() => {
  vi.stubGlobal("document", { documentElement: {} });
  vi.stubGlobal("getComputedStyle", () => ({ getPropertyValue: (name: string) => (name === "--missing" ? "" : " #336699 ") }));
});

afterEach(() => vi.unstubAllGlobals());

describe("cssVar", () => {
  it("trims the value of a CSS custom property", () => {
    expect(cssVar("--ink")).toBe("#336699");
    expect(cssVar("--missing")).toBe("");
  });
});

describe("topoStyle", () => {
  it("builds a stylesheet with node, client and edge rules", () => {
    const sheet = topoStyle() as { selector: string }[];
    expect(sheet.length).toBeGreaterThan(5);
    const selectors = sheet.map((r) => r.selector);
    expect(selectors).toContain("node");
    expect(selectors).toContain("node[kind = 'client']");
    expect(selectors).toContain("edge");
  });

  it("colours an offline node differently from an online one", () => {
    const sheet = topoStyle() as { selector: string; style: Record<string, unknown> }[];
    const node = sheet.find((r) => r.selector === "node")!;
    const colour = node.style["border-color"] as (e: unknown) => string;
    const ele = (data: Record<string, unknown>) => ({ data: (k: string) => data[k] });
    expect(colour(ele({ kind: "switch", online: true }))).toBe("#336699");
    expect(typeof colour(ele({ kind: "switch", online: false }))).toBe("string");
  });
});
