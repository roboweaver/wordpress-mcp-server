import { describe, it, expect } from "vitest";
import type { WPConfig } from "./config.js";
import type { HttpGet } from "./discovery.js";
import { checkClientDocument, ClientDocumentError } from "./client-document.js";
const config = {
  siteUrl: "https://example.com", authMethod: "oauth", oauthClientId: "https://example.com/client.json", oauthRedirectPort: 53682,
  allowInsecureHttp: false, allowPrivateHosts: true, allowDestructive: false,
} as WPConfig;
const doc = (data: unknown, status = 200): HttpGet => (async () => ({ status, data, headers: {} })) as HttpGet;
describe("checkClientDocument", () => {
  it("passes when the document lists the redirect URI", async () => {
    await expect(checkClientDocument(config, { http: doc({ redirect_uris: ["http://127.0.0.1:53682/callback"] }) })).resolves.toBeUndefined();
  });
  it("parses a JSON string body", async () => {
    await expect(checkClientDocument(config, { http: doc(JSON.stringify({ redirect_uris: ["http://127.0.0.1:53682/callback"] })) })).resolves.toBeUndefined();
  });
  it("fails early with a sanitized message naming the port when the URI is not listed", async () => {
    const err = await checkClientDocument({ ...config, oauthRedirectPort: 4000 }, { http: doc({ redirect_uris: ["http://127.0.0.1:53682/callback"] }) }).catch((e) => e as Error);
    expect(err).toBeInstanceOf(ClientDocumentError);
    expect((err as Error).message).toMatch(/WP_OAUTH_REDIRECT_PORT.*4000/);
    expect((err as Error).message).not.toMatch(/https?:\/\//);
  });
  it("sends one safe request: no redirects, timeout, size cap", async () => {
    const seen: Parameters<HttpGet>[0][] = [];
    await checkClientDocument(config, { http: (async (c) => { seen.push(c); return { status: 200, data: { redirect_uris: ["http://127.0.0.1:53682/callback"] }, headers: {} }; }) as HttpGet });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ url: config.oauthClientId, maxRedirects: 0 });
    expect(seen[0]!.timeout).toBeGreaterThan(0);
    expect(seen[0]!.maxContentLength).toBeGreaterThan(0);
  });
  it("skips an http client id unless insecure HTTP is allowed: no fetch, no throw, logs a skip line", async () => {
    let fetched = 0;
    const http = (async () => { fetched++; return { status: 200, data: {}, headers: {} }; }) as HttpGet;
    const lines: string[] = [];
    await expect(checkClientDocument({ ...config, oauthClientId: "http://example.com/c.json" }, { http, log: (l) => lines.push(l) })).resolves.toBeUndefined();
    expect(fetched).toBe(0);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/skipped.*not reachable/);
    expect(lines[0]).not.toMatch(/https?:\/\//);
  });
  it.each([
    ["a network error", (async () => { throw new Error("ECONNRESET https://example.com/secret"); }) as HttpGet],
    ["a 404", doc("not found", 404)],
    ["a non-JSON body", doc("<html></html>")],
    ["no redirect_uris list", doc({ client_id: "x" })],
  ])("continues and logs a fixed line for %s", async (_n, http) => {
    const lines: string[] = [];
    await expect(checkClientDocument(config, { http, log: (l) => lines.push(l) })).resolves.toBeUndefined();
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toMatch(/https?:\/\/|secret/);
  });
});
