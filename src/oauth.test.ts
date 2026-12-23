import { describe, it, expect, afterEach } from "vitest";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import type { WPConfig } from "./config.js";
import {
  challengeFor, generatePkce, buildAuthorizeUrl, buildSwitchUserUrl, exchangeCode, refreshTokens,
  parseTokenResponse, runLoopbackLogin, revokeToken, PortBusyError,
} from "./oauth.js";

const SECRET = "client-secret-XYZ";
const CODE = "auth-code-123";

const servers: http.Server[] = [];
afterEach(() => { for (const s of servers.splice(0)) s.close(); });

async function fakeTokenServer(handler: (body: URLSearchParams, res: http.ServerResponse, req: http.IncomingMessage) => void) {
  const bodies: URLSearchParams[] = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => { const p = new URLSearchParams(raw); bodies.push(p); handler(p, res, req); });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  servers.push(server);
  const port = (server.address() as AddressInfo).port;
  return { url: `http://127.0.0.1:${port}/oauth/token/`, bodies };
}

function cfg(tokenUrl: string, over: Partial<WPConfig> = {}): WPConfig {
  return {
    siteUrl: new URL(tokenUrl).origin, authMethod: "oauth", oauthClientId: "cid",
    oauthScope: "read create update delete media",
    oauthRedirectPort: 53682, oauthAutoLogin: true, allowInsecureHttp: true, allowPrivateHosts: true, allowDestructive: false, ...over,
  };
}

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => { const p = (s.address() as AddressInfo).port; s.close(() => resolve(p)); });
  });
}

describe("PKCE and URLs", () => {
  it("matches the RFC 7636 test vector", () => {
    expect(challengeFor("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
  it("generates a long verifier", () => {
    const p = generatePkce();
    expect(p.verifier.length).toBeGreaterThanOrEqual(43);
    expect(challengeFor(p.verifier)).toBe(p.challenge);
  });
  it("builds an authorize URL with S256 and state", () => {
    const u = new URL(buildAuthorizeUrl(cfg("http://127.0.0.1:1/oauth/token/"), "http://127.0.0.1:1/auth", "st8", "chal"));
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("code_challenge")).toBe("chal");
    expect(u.searchParams.get("state")).toBe("st8");
    expect(u.searchParams.get("redirect_uri")).toBe("http://127.0.0.1:53682/callback");
    expect(u.searchParams.get("response_type")).toBe("code");
    expect(u.searchParams.get("scope")).toBe("read create update delete media");
    // IndieAuth ignores these, so they must not be sent (false assurance).
    expect(u.searchParams.has("prompt")).toBe(false);
    expect(u.searchParams.has("max_age")).toBe(false);
  });
  it("builds a switch-user URL that logs out of WordPress then returns to the authorize URL", () => {
    const authorize = buildAuthorizeUrl(cfg("http://127.0.0.1:1/oauth/token/"), "http://127.0.0.1:1/auth", "st8", "chal");
    const u = new URL(buildSwitchUserUrl("http://127.0.0.1:1", authorize));
    expect(u.origin).toBe("http://127.0.0.1:1");
    expect(u.pathname).toBe("/wp-login.php");
    expect(u.searchParams.get("action")).toBe("logout");
    expect(u.searchParams.get("redirect_to")).toBe(authorize);
    expect(new URL(buildSwitchUserUrl("https://x.example/blog", "https://x.example/blog/a")).pathname).toBe("/blog/wp-login.php");
    expect(new URL(buildSwitchUserUrl("https://x.example/blog/", "https://x.example/blog/a")).pathname).toBe("/blog/wp-login.php");
  });
});

describe("parseTokenResponse", () => {
  it("parses expiry and bearer case-insensitively", () => {
    const r = parseTokenResponse({ access_token: "a", token_type: "Bearer", expires_in: 3600 }, 1000);
    expect(r).toEqual({ accessToken: "a", expiresAt: 1000 + 3600000 });
  });
  it("treats missing expires_in as unknown expiry", () => {
    expect(parseTokenResponse({ access_token: "a", token_type: "bearer" }).expiresAt).toBeUndefined();
  });
  it("rejects bad responses", () => {
    expect(() => parseTokenResponse({ token_type: "bearer" })).toThrow();
    expect(() => parseTokenResponse({ access_token: "a", token_type: "mac" })).toThrow();
  });
});

describe("token endpoint", () => {
  it("exchanges a code", async () => {
    const s = await fakeTokenServer((_b, res) => {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "AT", token_type: "Bearer", expires_in: 3600 }));
    });
    const r = await exchangeCode({ config: cfg(s.url), tokenUrl: s.url, clientSecret: SECRET }, CODE, "verifier-1");
    expect(r.accessToken).toBe("AT");
    expect(s.bodies[0].get("grant_type")).toBe("authorization_code");
    expect(s.bodies[0].get("code_verifier")).toBe("verifier-1");
    expect(s.bodies[0].get("client_secret")).toBe(SECRET);
  });
  it("omits client_secret when none is given", async () => {
    const s = await fakeTokenServer((_b, res) => {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "AT", token_type: "Bearer" }));
    });
    await exchangeCode({ config: cfg(s.url), tokenUrl: s.url }, CODE, "v");
    expect(s.bodies[0].has("client_secret")).toBe(false);
    expect(s.bodies[0].get("client_id")).toBe("cid");
  });
  it("refreshes", async () => {
    const s = await fakeTokenServer((_b, res) => {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "AT2", refresh_token: "RT2", token_type: "bearer", expires_in: 60 }));
    });
    const r = await refreshTokens({ config: cfg(s.url), tokenUrl: s.url, clientSecret: SECRET }, "RT1");
    expect(r.refreshToken).toBe("RT2");
    expect(s.bodies[0].get("grant_type")).toBe("refresh_token");
  });
  for (const code of ["unauthorized_client", "invalid_grant"]) {
    it(`sanitizes ${code}`, async () => {
      const s = await fakeTokenServer((_b, res) => {
        res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: code, error_description: `leak ${SECRET} ${CODE} verifier-1` }));
      });
      let msg = "";
      try { await exchangeCode({ config: cfg(s.url), tokenUrl: s.url, clientSecret: SECRET }, CODE, "verifier-1"); } catch (e) { msg = (e as Error).message; }
      expect(msg).toBe(`Token request failed (status 400, ${code})`);
      for (const v of [SECRET, CODE, "verifier-1"]) expect(msg).not.toContain(v);
    });
  }
  it("omits error codes that do not match the safe pattern", async () => {
    const s = await fakeTokenServer((_b, res) => { res.writeHead(500, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "Bad <Thing> " + SECRET })); });
    await expect(refreshTokens({ config: cfg(s.url), tokenUrl: s.url, clientSecret: SECRET }, "r")).rejects.toThrow(/^Token request failed \(status 500\)$/);
  });
  it("does not follow redirects", async () => {
    let hits = 0;
    const target = await fakeTokenServer((_b, res) => { hits++; res.writeHead(200).end("{}"); });
    const s = await fakeTokenServer((_b, res) => { res.writeHead(302, { Location: target.url }).end(); });
    await expect(refreshTokens({ config: cfg(s.url), tokenUrl: s.url, clientSecret: SECRET }, "r")).rejects.toThrow(/status 302/);
    expect(hits).toBe(0);
  });
  it("rejects http token URL when insecure http is not allowed", async () => {
    const s = await fakeTokenServer((_b, res) => { res.writeHead(200).end("{}"); });
    await expect(refreshTokens({ config: cfg(s.url, { allowInsecureHttp: false }), tokenUrl: s.url, clientSecret: SECRET }, "r")).rejects.toThrow(/HTTPS is required/);
    expect(s.bodies.length).toBe(0);
  });
});

describe("postForm size caps", () => {
  it("passes maxContentLength and maxBodyLength to the HTTP client", async () => {
    let seen: any;
    await revokeToken(
      { config: cfg("http://127.0.0.1:1/r"), revocationUrl: "http://127.0.0.1:1/r", http: async (c) => { seen = c; return { status: 200, data: {} }; } },
      "t", "access_token"
    );
    expect(seen.maxContentLength).toBe(1_048_576);
    expect(seen.maxBodyLength).toBe(1_048_576);
  });
});
describe("revokeToken", () => {
  it("posts token, hint and client_id", async () => {
    const s = await fakeTokenServer((_b, res) => { res.writeHead(200).end(); });
    await revokeToken({ config: cfg(s.url), revocationUrl: s.url }, "RT-1", "refresh_token");
    expect(s.bodies[0].get("token")).toBe("RT-1");
    expect(s.bodies[0].get("token_type_hint")).toBe("refresh_token");
    expect(s.bodies[0].get("client_id")).toBe("cid");
    expect(s.bodies[0].has("client_secret")).toBe(false);
  });
  it("sanitizes failures", async () => {
    const s = await fakeTokenServer((_b, res) => {
      res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "invalid_request", error_description: "leak RT-9" }));
    });
    let msg = "";
    try { await revokeToken({ config: cfg(s.url), revocationUrl: s.url }, "RT-9", "access_token"); } catch (e) { msg = (e as Error).message; }
    expect(msg).toBe("Token revocation failed (status 400, invalid_request)");
    expect(msg).not.toContain("RT-9");
  });
  it("does not follow redirects", async () => {
    let hits = 0;
    const target = await fakeTokenServer((_b, res) => { hits++; res.writeHead(200).end(); });
    const s = await fakeTokenServer((_b, res) => { res.writeHead(302, { Location: target.url }).end(); });
    await expect(revokeToken({ config: cfg(s.url), revocationUrl: s.url }, "t", "access_token")).rejects.toThrow(/status 302/);
    expect(hits).toBe(0);
  });
});
describe("loopback listener", () => {
  it("resolves with the code when state matches", async () => {
    const port = await freePort();
    const p = runLoopbackLogin({ port, state: "good", onListening: async () => {
      const r = await fetch(`http://127.0.0.1:${port}/callback?code=${CODE}&state=good`);
      expect(r.status).toBe(200);
    } });
    await expect(p).resolves.toBe(CODE);
  });
  it("answers 400 to a wrong or missing state and keeps waiting for the real callback", async () => {
    const port = await freePort();
    const statuses: number[] = [];
    const p = runLoopbackLogin({ port, state: "good", onListening: async () => {
      statuses.push((await fetch(`http://127.0.0.1:${port}/callback?code=${CODE}&state=bad`)).status);
      statuses.push((await fetch(`http://127.0.0.1:${port}/callback?code=${CODE}`)).status);
      await fetch(`http://127.0.0.1:${port}/callback?code=${CODE}&state=good`).catch(() => undefined);
    } });
    await expect(p).resolves.toBe(CODE);
    expect(statuses).toEqual([400, 400]);
  });
  it("times out when only wrong-state callbacks arrive", async () => {
    const port = await freePort();
    const p = runLoopbackLogin({ port, state: "good", timeoutMs: 300, onListening: async () => {
      await fetch(`http://127.0.0.1:${port}/callback?code=${CODE}&state=bad`);
    } });
    await expect(p).rejects.toThrow(/timed out/);
  });
  it("rejects an error parameter without echoing it", async () => {
    const port = await freePort();
    const p = runLoopbackLogin({ port, state: "good", onListening: async () => {
      await fetch(`http://127.0.0.1:${port}/callback?error=access_denied&state=good`);
    } });
    await expect(p).rejects.toThrow(/denied or failed/);
  });
  it("rejects when the port is busy", async () => {
    const port = await freePort();
    const blocker = net.createServer().listen(port, "127.0.0.1");
    await new Promise((r) => blocker.once("listening", r));
    try {
      await expect(runLoopbackLogin({ port, state: "s" })).rejects.toThrow(/busy/);
    } finally { blocker.close(); }
  });
  it("times out", async () => {
    const port = await freePort();
    await expect(runLoopbackLogin({ port, state: "s", timeoutMs: 50 })).rejects.toThrow(/timed out/);
  });
  it("throws PortBusyError with the unchanged message when the port is busy", async () => {
    const port = await freePort();
    const blocker = net.createServer().listen(port, "127.0.0.1");
    await new Promise((r) => blocker.once("listening", r));
    try {
      const err = await runLoopbackLogin({ port, state: "s" }).catch((e) => e as Error);
      expect(err).toBeInstanceOf(PortBusyError);
      expect(err.message).toBe(`Port ${port} is busy: another login may be in progress or the port is in use.`);
    } finally { blocker.close(); }
  });
  it("closes the port and rejects when the signal aborts", async () => {
    const port = await freePort();
    const ac = new AbortController();
    const p = runLoopbackLogin({ port, state: "s", signal: ac.signal, onListening: () => { setTimeout(() => ac.abort(), 20); } });
    await expect(p).rejects.toThrow("Login cancelled.");
    const probe = net.createServer();
    await new Promise<void>((r, j) => { probe.once("error", j); probe.listen(port, "127.0.0.1", r); });
    probe.close();
  });
  it("rejects without listening when the signal is already aborted", async () => {
    const port = await freePort();
    const ac = new AbortController();
    ac.abort();
    let listened = false;
    await expect(runLoopbackLogin({ port, state: "s", signal: ac.signal, onListening: () => { listened = true; } })).rejects.toThrow("Login cancelled.");
    expect(listened).toBe(false);
  });
});
