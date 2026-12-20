import { describe, it, expect, beforeEach, vi } from "vitest";
import { discoverEndpoints, parseLinkMetadata, type DiscoveryConfig, type Endpoints, type HttpGet } from "./discovery.js";

const SITE = "https://example.com";
const META = {
  authorization_endpoint: `${SITE}/wp-json/indieauth/1.0/auth`,
  token_endpoint: `${SITE}/wp-json/indieauth/1.0/token`,
  revocation_endpoint: `${SITE}/wp-json/indieauth/1.0/revocation`,
  code_challenge_methods_supported: ["S256"],
};
const cfg: DiscoveryConfig = { siteUrl: SITE, allowInsecureHttp: false, allowPrivateHosts: true };

type Route = { status?: number; data?: unknown; headers?: Record<string, string> };
function fake(routes: Record<string, Route>) {
  const urls: string[] = [];
  const opts: { maxRedirects: number }[] = [];
  const http: HttpGet = async (c) => {
    urls.push(c.url);
    opts.push({ maxRedirects: c.maxRedirects });
    const r = routes[c.url];
    return { status: r?.status ?? 404, data: r?.data ?? "", headers: r?.headers ?? {} };
  };
  return { http, urls, opts };
}
const LINK = { [`${SITE}/`]: { status: 200, headers: { link: `<${SITE}/wp-json/indieauth/1.0/metadata>; rel="indieauth-metadata"` } } };

let cache: Map<string, Promise<Endpoints>>;
beforeEach(() => { cache = new Map(); });

describe("parseLinkMetadata", () => {
  it("finds the rel among several links", () => {
    const h = `<https://e/a>; rel="authorization_endpoint", <https://e/m>; rel="indieauth-metadata"`;
    expect(parseLinkMetadata(h)).toBe("https://e/m");
    expect(parseLinkMetadata([`<https://e/x>; rel=other`, `<https://e/m>; rel=indieauth-metadata`])).toBe("https://e/m");
    expect(parseLinkMetadata(undefined)).toBeUndefined();
  });
});

describe("discoverEndpoints", () => {
  it("uses the Link header metadata", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: META } });
    const e = await discoverEndpoints(cfg, { http: f.http, cache });
    expect(e).toEqual({ authorize: META.authorization_endpoint, token: META.token_endpoint, revocation: META.revocation_endpoint });
  });
  it("falls back to the path-suffixed well-known when there is no Link header", async () => {
    const f = fake({ [`${SITE}/.well-known/oauth-authorization-server/wp-json/indieauth/1.0`]: { status: 200, data: META } });
    const e = await discoverEndpoints(cfg, { http: f.http, cache });
    expect(e.token).toBe(META.token_endpoint);
  });
  it("falls back to the bare well-known and OIDC documents", async () => {
    const f = fake({ [`${SITE}/.well-known/openid-configuration`]: { status: 200, data: META } });
    expect((await discoverEndpoints(cfg, { http: f.http, cache })).authorize).toBe(META.authorization_endpoint);
    expect(f.urls).toContain(`${SITE}/.well-known/oauth-authorization-server`);
  });
  it("treats a 301 as failure and never follows redirects", async () => {
    const f = fake({ [`${SITE}/.well-known/oauth-authorization-server`]: { status: 301 } });
    await expect(discoverEndpoints(cfg, { http: f.http, cache })).rejects.toThrow(/Could not discover/);
    expect(f.opts.every((o) => o.maxRedirects === 0)).toBe(true);
  });
  it("explicit overrides skip discovery; revocation comes from override", async () => {
    const f = fake({});
    const e = await discoverEndpoints(
      { ...cfg, oauthAuthorizeUrl: `${SITE}/a`, oauthTokenUrl: `${SITE}/t`, oauthRevocationUrl: `${SITE}/r` },
      { http: f.http, cache }
    );
    expect(e).toEqual({ authorize: `${SITE}/a`, token: `${SITE}/t`, revocation: `${SITE}/r` });
    expect(f.urls.length).toBe(0);
  });
  it("with authorize and token overridden but no revocation override, discovery supplies revocation", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: { ...META, revocation_endpoint: `${SITE}/rev` } } });
    const e = await discoverEndpoints({ ...cfg, oauthAuthorizeUrl: `${SITE}/a`, oauthTokenUrl: `${SITE}/t` }, { http: f.http, cache });
    expect(e).toEqual({ authorize: `${SITE}/a`, token: `${SITE}/t`, revocation: `${SITE}/rev` });
  });
  it("a discovery failure is not fatal when authorize and token are overridden", async () => {
    const f = fake({});
    const e = await discoverEndpoints({ ...cfg, oauthAuthorizeUrl: `${SITE}/a`, oauthTokenUrl: `${SITE}/t` }, { http: f.http, cache });
    expect(e).toEqual({ authorize: `${SITE}/a`, token: `${SITE}/t`, revocation: undefined });
  });
  it("a partial override wins over the discovered value for that endpoint only", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: META } });
    const e = await discoverEndpoints({ ...cfg, oauthTokenUrl: `${SITE}/custom/token` }, { http: f.http, cache });
    expect(e.token).toBe(`${SITE}/custom/token`);
    expect(e.authorize).toBe(META.authorization_endpoint);
  });
  it("rejects a cross-origin endpoint in metadata", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: { ...META, token_endpoint: "https://evil.example.net/token" } } });
    await expect(discoverEndpoints(cfg, { http: f.http, cache })).rejects.toThrow(/not on the WP_SITE_URL origin/);
  });
  it("ignores a Link header pointing at another origin", async () => {
    const f = fake({ [`${SITE}/`]: { status: 200, headers: { link: `<https://evil.example.net/m>; rel="indieauth-metadata"` } } });
    await expect(discoverEndpoints(cfg, { http: f.http, cache })).rejects.toThrow(/Could not discover/);
    expect(f.urls.some((u) => u.includes("evil"))).toBe(false);
  });
  it("requires S256", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: { ...META, code_challenge_methods_supported: ["plain"] } } });
    await expect(discoverEndpoints(cfg, { http: f.http, cache })).rejects.toThrow(/S256/);
  });
  it("does not leak response bodies in errors", async () => {
    const f = fake({ [`${SITE}/.well-known/openid-configuration`]: { status: 200, data: { authorization_endpoint: "x", token_endpoint: "y", leak: "TOPSECRET" } } });
    const msg = await discoverEndpoints(cfg, { http: f.http, cache }).catch((e) => (e as Error).message);
    expect(msg).not.toContain("TOPSECRET");
  });
  it("enforces https via validateTarget before any request", async () => {
    const f = fake({});
    await expect(discoverEndpoints({ ...cfg, siteUrl: "http://example.com" }, { http: f.http, cache })).rejects.toThrow(/HTTPS is required/);
    expect(f.urls.length).toBe(0);
  });
  it("caches a successful result per process and does not cache failures", async () => {
    const f = fake({ ...LINK, [`${SITE}/wp-json/indieauth/1.0/metadata`]: { status: 200, data: META } });
    await discoverEndpoints(cfg, { http: f.http, cache });
    const n = f.urls.length;
    await discoverEndpoints(cfg, { http: f.http, cache });
    expect(f.urls.length).toBe(n);

    const empty = fake({});
    const c2 = new Map<string, Promise<Endpoints>>();
    await expect(discoverEndpoints(cfg, { http: empty.http, cache: c2 })).rejects.toThrow();
    await new Promise((r) => setImmediate(r));
    const before = empty.urls.length;
    await expect(discoverEndpoints(cfg, { http: empty.http, cache: c2 })).rejects.toThrow();
    expect(empty.urls.length).toBeGreaterThan(before);
  });
  it("treats a malformed Link metadata target as absent and uses the fallbacks", async () => {
    const f = fake({
      [`${SITE}/`]: { status: 200, headers: { link: `<http://[bad>; rel="indieauth-metadata"` } },
      [`${SITE}/.well-known/oauth-authorization-server/wp-json/indieauth/1.0`]: { status: 200, data: META },
    });
    const e = await discoverEndpoints(cfg, { http: f.http, cache });
    expect(e.token).toBe(META.token_endpoint);
  });
  it("uses a short per-request timeout", async () => {
    const timeouts: number[] = [];
    const http: HttpGet = async (c) => { timeouts.push(c.timeout); return { status: 404, data: "", headers: {} }; };
    await expect(discoverEndpoints(cfg, { http, cache })).rejects.toThrow(/Could not discover/);
    expect(timeouts.length).toBe(4);
    expect(Math.max(...timeouts)).toBeLessThanOrEqual(10000);
  });
  it("stops probing once the overall deadline has passed", async () => {
    let t = 1_000_000;
    const spy = vi.spyOn(Date, "now").mockImplementation(() => t);
    let n = 0;
    const http: HttpGet = async () => { n++; t += 15000; return { status: 404, data: "", headers: {} }; };
    try {
      await expect(discoverEndpoints(cfg, { http, cache })).rejects.toThrow(/Could not discover/);
    } finally {
      spy.mockRestore();
    }
    expect(n).toBe(2);
  });
});
