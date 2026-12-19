import { describe, expect, it } from "vitest";
import { recent, record } from "./history";

describe("history", () => {
  it("records values per key and returns copies", () => {
    expect(record("a", 1)).toEqual([1]);
    expect(record("a", 2)).toEqual([1, 2]);
    expect(recent("b")).toEqual([]);
    const r = recent("a");
    r.push(99);
    expect(recent("a")).toEqual([1, 2]);
  });
  it("keeps only the newest 40 values", () => {
    let out: number[] = [];
    for (let i = 0; i < 50; i++) out = record("long", i);
    expect(out).toHaveLength(40);
    expect(out[0]).toBe(10);
    expect(out[39]).toBe(49);
  });
});
