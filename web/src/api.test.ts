import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, setCSRF } from "./api";

// reply makes fetch answer once with the given status and body text.
function reply(status: number, body: string, statusText = "") {
  const fn = vi.fn().mockResolvedValue({ ok: status >= 200 && status < 300, status, statusText, text: async () => body });
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
  setCSRF("");
});

describe("api", () => {
  it("returns the parsed JSON body of a successful call", async () => {
    const fetchMock = reply(200, '{"ok":true}');
    await expect(api<{ ok: boolean }>("GET", "/api/x")).resolves.toEqual({ ok: true });
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe("/api/x");
    expect(init.method).toBe("GET");
    expect(init.body).toBeUndefined();
    expect(init.credentials).toBe("same-origin");
  });

  it("returns null for an empty body", async () => {
    reply(204, "");
    await expect(api("DELETE", "/api/x")).resolves.toBeNull();
  });

  it("sends the CSRF token on writes but not on reads", async () => {
    setCSRF("tok");
    const fetchMock = reply(200, "{}");
    await api("POST", "/api/x", { a: 1 });
    await api("GET", "/api/x");
    const [post, get] = fetchMock.mock.calls.map((c) => c[1]);
    expect(post.headers["X-CSRF-Token"]).toBe("tok");
    expect(post.headers["Content-Type"]).toBe("application/json");
    expect(post.body).toBe('{"a":1}');
    expect(get.headers["X-CSRF-Token"]).toBeUndefined();
  });

  it("throws an ApiError carrying the server's message", async () => {
    reply(409, '{"error":"already exists"}', "Conflict");
    const err = (await api("POST", "/api/x", {}).catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(409);
    expect(err.message).toBe("already exists");
  });

  it("falls back to the status text when the error has no message", async () => {
    reply(502, "", "Bad Gateway");
    await expect(api("GET", "/api/x")).rejects.toMatchObject({ status: 502, message: "Bad Gateway" });
  });
});
