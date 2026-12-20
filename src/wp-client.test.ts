import { describe, it, expect } from "vitest";
import { AxiosError } from "axios";
import type { WPConfig } from "./config.js";
import { LoginRequiredError, type AuthProvider } from "./auth.js";
import { createWPRequester, type HttpClient } from "./wp-client.js";

const config = { siteUrl: "https://example.com" } as WPConfig;

function axiosErr(status?: number, data?: unknown): AxiosError {
  const e = new AxiosError("Request failed for https://example.com/secret?token=Q", "ERR", undefined, undefined,
    status === undefined ? undefined : ({ status, data, headers: {}, statusText: "", config: {} } as any));
  return e;
}

function auth(headers: string[], onUnauth: (h: string) => Promise<string | null> = async () => null) {
  let i = 0;
  return { getAuthHeader: async () => headers[Math.min(i++, headers.length - 1)], onUnauthorized: onUnauth } as AuthProvider;
}

function scripted(steps: Array<{ data: any } | Error>) {
  const calls: any[] = [];
  const http: HttpClient = async (c) => {
    calls.push(c);
    const s = steps.shift()!;
    if (s instanceof Error) throw s;
    return s;
  };
  return { http, calls };
}

describe("createWPRequester", () => {
  it("builds the URL and attaches the header per request", async () => {
    const { http, calls } = scripted([{ data: { ok: 1 } }]);
    const req = createWPRequester({ config, auth: auth(["Bearer T1"]), http, validate: async () => {} });
    expect(await req({ endpoint: "posts", params: { a: 1 } })).toEqual({ ok: 1 });
    expect(calls[0].url).toBe("https://example.com/wp-json/wp/v2/posts");
    expect(calls[0].headers.Authorization).toBe("Bearer T1");
    expect(calls[0].params).toEqual({ a: 1 });
    // No request body on GET: CDNs (CloudFront) reject a GET carrying the JSON body "null".
    expect(calls[0].data).toBeUndefined();
  });

  it("sets a request timeout and a response size cap", async () => {
    const { http, calls } = scripted([{ data: {} }]);
    await createWPRequester({ config, auth: auth(["Bearer A"]), http, validate: async () => {} })({ endpoint: "posts" });
    expect(calls[0].timeout).toBe(30000);
    expect(calls[0].maxContentLength).toBeGreaterThan(0);
  });
  it("stops before any request when validation rejects", async () => {
    const { http, calls } = scripted([{ data: 1 }]);
    const req = createWPRequester({ config, auth: auth(["Bearer T"]), http, validate: async () => { throw new Error("blocked"); } });
    await expect(req({ endpoint: "posts" })).rejects.toThrow("blocked");
    expect(calls.length).toBe(0);
  });

  it("re-reads the header on each request", async () => {
    const { http, calls } = scripted([{ data: 1 }, { data: 2 }]);
    const req = createWPRequester({ config, auth: auth(["Bearer A", "Bearer B"]), http, validate: async () => {} });
    await req({ endpoint: "a" });
    await req({ endpoint: "b" });
    expect(calls.map((c) => c.headers.Authorization)).toEqual(["Bearer A", "Bearer B"]);
  });

  it("retries once after a 401 when the provider supplies a new header", async () => {
    const { http, calls } = scripted([axiosErr(401), { data: "ok" }]);
    const req = createWPRequester({ config, auth: auth(["Bearer OLD"], async () => "Bearer NEW"), http, validate: async () => {} });
    expect(await req({ endpoint: "posts" })).toBe("ok");
    expect(calls.map((c) => c.headers.Authorization)).toEqual(["Bearer OLD", "Bearer NEW"]);
  });

  it("does not make a third call after a second 401", async () => {
    const { http, calls } = scripted([axiosErr(401), axiosErr(401, { message: "nope" })]);
    const req = createWPRequester({ config, auth: auth(["Bearer OLD"], async () => "Bearer NEW"), http, validate: async () => {} });
    await expect(req({ endpoint: "posts" })).rejects.toThrow("WordPress API error (status 401): nope");
    expect(calls.length).toBe(2);
  });

  it("surfaces LoginRequiredError text unchanged", async () => {
    const { http, calls } = scripted([axiosErr(401)]);
    const req = createWPRequester({ config, auth: auth(["Bearer OLD"], async () => { throw new LoginRequiredError(); }), http, validate: async () => {} });
    await expect(req({ endpoint: "posts" })).rejects.toThrow(/Run: node .* login/);
    expect(calls.length).toBe(1);
  });

  it("maps 403 and 404 to sanitized messages", async () => {
    const { http } = scripted([axiosErr(403, { message: "Sorry, you are not allowed" }), axiosErr(404)]);
    const req = createWPRequester({ config, auth: auth(["Bearer T"]), http, validate: async () => {} });
    await expect(req({ endpoint: "users" })).rejects.toThrow("WordPress API error (status 403): Sorry, you are not allowed");
    await expect(req({ endpoint: "users/9" })).rejects.toThrow("WordPress API error (status 404)");
  });

  it("uses a generic message when there is no response and leaks nothing", async () => {
    const { http } = scripted([axiosErr()]);
    const req = createWPRequester({ config, auth: auth(["Bearer SECRET-TOKEN"]), http, validate: async () => {} });
    const err = await req({ endpoint: "posts", params: { q: "hidden" } }).catch((e) => e as Error);
    expect(err.message).toBe("WordPress API request failed: no response received from the WordPress site.");
    for (const v of ["SECRET-TOKEN", "hidden", "example.com", "Authorization"]) expect(err.message).not.toContain(v);
  });
});
