import { afterEach, describe, expect, it, vi } from "vitest";
import { ago, bytes, pct, rate, uptime } from "./format";

describe("bytes", () => {
  it("uses binary units", () => {
    expect(bytes(0)).toBe("0 B");
    expect(bytes(512)).toBe("512 B");
    expect(bytes(1536)).toBe("1.5 KB");
    expect(bytes(120 * 1024 ** 2)).toBe("120 MB");
    expect(bytes(2 * 1024 ** 4)).toBe("2.0 TB");
  });
  it("caps at TB", () => {
    expect(bytes(5000 * 1024 ** 4)).toBe("5000 TB");
  });
});

describe("rate", () => {
  it("turns bytes per second into bits per second", () => {
    expect(rate(10)).toBe("80 bit/s");
    expect(rate(1000)).toBe("8 kbit/s");
    expect(rate(1_250_000)).toBe("10.0 Mbit/s");
    expect(rate(125_000_000)).toBe("1.00 Gbit/s");
  });
});

describe("pct", () => {
  it("rounds and clamps", () => {
    expect(pct(0.456)).toBe("46%");
    expect(pct(-1)).toBe("0%");
    expect(pct(3)).toBe("100%");
  });
});

describe("ago", () => {
  afterEach(() => vi.useRealTimers());
  it("says how long ago", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-10T12:00:00Z"));
    expect(ago()).toBe("never");
    expect(ago("2026-01-10T11:59:18Z")).toBe("42s ago");
    expect(ago("2026-01-10T11:55:00Z")).toBe("5m ago");
    expect(ago("2026-01-10T09:00:00Z")).toBe("3h ago");
    expect(ago("2026-01-08T12:00:00Z")).toBe("2d ago");
  });
});

describe("uptime", () => {
  it("formats durations", () => {
    expect(uptime()).toBe("");
    expect(uptime(0)).toBe("");
    expect(uptime(4 * 3600 + 12 * 60)).toBe("4h 12m");
    expect(uptime(3 * 86400 + 4 * 3600)).toBe("3d 4h");
  });
});
