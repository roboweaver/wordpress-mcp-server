import { describe, it, expect, afterEach, vi } from "vitest";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import type { WPConfig } from "./config.js";
import type { HttpPost } from "./oauth.js";
import type { HttpGet } from "./discovery.js";
import { runLogin, runLogout, LoginSkipped, type LoginDeps } from "./login.js";
import { MemoryTokenStore } from "./token-store.js";

const SECRET = "client-secret-ABC";
const servers: http.Server[] = [];
afterEach(() => { for (const s of servers.splice(0)) s.close(); });

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => { const p = (s.address() as AddressInfo).port; s.close(() => resolve(p)); });
  });
}

async function setup(tokenStatus = 200) {
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(tokenStatus, { "Content-Type": "application/json" });
      res.end(JSON.stringify(tokenStatus === 200 ? { access_token: "AT-1", token_type: "Bearer", expires_in: 3600 } : { error: "invalid_grant" }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  servers.push(server);
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const port = await freePort();
  const config = {
    siteUrl: origin, authMethod: "oauth", oauthClientId: `${origin}/client.json`, oauthAuthorizeUrl: `${origin}/oauth/authorize/`,
    oauthTokenUrl: `${origin}/oauth/token/`, oauthRevocationUrl: `${origin}/oauth/revoke/`, oauthScope: "read create", oauthRedirectPort: port, oauthAutoLogin: true, allowInsecureHttp: true, allowPrivateHosts: true, allowDestructive: false,
  } as WPConfig;
  const out: string[] = [];
  let opened = 0;
  const deps: LoginDeps = {
    log: (l) => out.push(l),
    // Simulates the browser finishing the WordPress login: follow state back to the loopback.
    openBrowser: async (url) => {
      opened++;
      const state = new URL(url).searchParams.get("state");
      await fetch(`http://127.0.0.1:${port}/callback?code=thecode&state=${state}`);
    },
    env: {},
    noBrowser: false,
    httpGet: (async () => ({ status: 200, data: { redirect_uris: [`http://127.0.0.1:${port}/callback`] }, headers: {} })) as HttpGet,
  };
  return { config, deps, out, opened: () => opened, port };
}

describe("runLogin", () => {
  it("logs in with no secret, no prompt, and sends the scope", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(store.tokens?.accessToken).toBe("AT-1");
    expect(store.clientSecret).toBeNull();
    const text = s.out.join("\n");
    expect(new URL(s.out.find((l) => l.startsWith("http"))!).searchParams.get("scope")).toBe("read create");
    expect(text).not.toContain("AT-1");
    expect(text).toContain("Logged in to");
  });
  it("uses an env client secret if given, stores it, and prints no secret", async () => {
    const s = await setup();
    s.deps.env = { WP_OAUTH_CLIENT_SECRET: SECRET };
    const store = new MemoryTokenStore();
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(store.clientSecret).toBe(SECRET);
    const text = s.out.join("\n");
    expect(text).not.toContain(SECRET);
    expect(text).not.toContain("AT-1");
    expect(text).toContain("Logged in to");
  });

  it("does not open a browser with --no-browser", async () => {
    const s = await setup();
    s.deps.noBrowser = true;
    const store = new MemoryTokenStore();
    const p = runLogin({ config: s.config, store, deps: s.deps });
    // Drive the callback ourselves from the printed URL.
    await new Promise((r) => setTimeout(r, 100));
    const url = s.out.find((l) => l.startsWith("http"))!;
    await fetch(`http://127.0.0.1:${s.port}/callback?code=c&state=${new URL(url).searchParams.get("state")}`);
    await p;
    expect(s.opened()).toBe(0);
    expect(store.tokens).not.toBeNull();
  });

  it("fails clearly when the port is busy", async () => {
    const s = await setup();
    const blocker = net.createServer().listen(s.port, "127.0.0.1");
    await new Promise((r) => blocker.once("listening", r));
    try {
      await expect(runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps })).rejects.toThrow(/busy/);
    } finally { blocker.close(); }
  });

  it("stores nothing when the exchange fails", async () => {
    const s = await setup(400);
    const store = new MemoryTokenStore();
    await expect(runLogin({ config: s.config, store, deps: s.deps })).rejects.toThrow(/Token request failed \(status 400, invalid_grant\)/);
    expect(store.tokens).toBeNull();
    expect(store.clientSecret).toBeNull();
  });
});

describe("runLogin switchUser", () => {
  /** Browser stand-in: unwraps redirect_to from the WordPress logout URL, then completes the loopback callback. */
  const switchBrowser = (s: Awaited<ReturnType<typeof setup>>, seen: string[]) => async (url: string) => {
    seen.push(url);
    const target = new URL(url).searchParams.get("redirect_to") ?? url;
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode&state=${new URL(target).searchParams.get("state")}`);
  };
  const stubHttp = (calls: string[], exchangeStatus = 200) => (async (req: { url: string; data: string }) => {
    const url = req.url;
    const p = new URLSearchParams(req.data);
    if (url.endsWith("/oauth/revoke/")) { calls.push(`revoke:${p.get("token_type_hint")}`); return { status: 200, data: {}, headers: {} }; }
    calls.push("exchange");
    return exchangeStatus === 200
      ? { status: 200, data: { access_token: "AT-NEW", refresh_token: "RT-NEW", token_type: "Bearer", expires_in: 3600 }, headers: {} }
      : { status: 400, data: { error: "invalid_grant" }, headers: {} };
  }) as unknown as HttpPost;
  it("opens the WordPress logout URL wrapping the authorize URL, and still completes", async () => {
    const s = await setup();
    const seen: string[] = [];
    s.deps.openBrowser = switchBrowser(s, seen);
    s.deps.switchUser = true;
    s.deps.http = stubHttp([]);
    const store = new MemoryTokenStore();
    await runLogin({ config: s.config, store, deps: s.deps });
    const u = new URL(seen[0]);
    expect(u.pathname).toBe("/wp-login.php");
    expect(u.searchParams.get("action")).toBe("logout");
    const inner = new URL(u.searchParams.get("redirect_to")!);
    expect(inner.pathname).toBe("/oauth/authorize/");
    expect(inner.searchParams.has("prompt")).toBe(false);
    expect(store.tokens?.accessToken).toBe("AT-NEW");
  });
  it("revokes the previous tokens only after the new login succeeded, and logs no token", async () => {
    const s = await setup();
    const calls: string[] = [];
    s.deps.openBrowser = switchBrowser(s, []);
    s.deps.switchUser = true;
    s.deps.http = stubHttp(calls);
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-OLD", refreshToken: "RT-OLD" };
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(calls).toEqual(["exchange", "revoke:refresh_token", "revoke:access_token"]);
    expect(store.tokens?.accessToken).toBe("AT-NEW");
    expect(s.out.join("\n")).not.toMatch(/AT-OLD|RT-OLD|AT-NEW|RT-NEW/);
  });
  it("keeps the previous tokens when the new login fails", async () => {
    const s = await setup();
    const calls: string[] = [];
    s.deps.openBrowser = switchBrowser(s, []);
    s.deps.switchUser = true;
    s.deps.http = stubHttp(calls, 400);
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-OLD", refreshToken: "RT-OLD" };
    await expect(runLogin({ config: s.config, store, deps: s.deps })).rejects.toThrow(/Token request failed/);
    expect(calls).toEqual(["exchange"]);
    expect(store.tokens?.accessToken).toBe("AT-OLD");
  });
  it("without switchUser the authorize URL is opened directly and nothing is revoked", async () => {
    const s = await setup();
    const calls: string[] = [];
    const seen: string[] = [];
    s.deps.openBrowser = switchBrowser(s, seen);
    s.deps.http = stubHttp(calls);
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-OLD" };
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(new URL(seen[0]).pathname).toBe("/oauth/authorize/");
    expect(calls).toEqual(["exchange"]);
  });
});
describe("runLogin client document check", () => {
  it("fails before any browser opens or URL is printed when the document lacks the port", async () => {
    const s = await setup();
    s.deps.httpGet = (async () => ({ status: 200, data: { redirect_uris: ["http://127.0.0.1:1/callback"] }, headers: {} })) as HttpGet;
    await expect(runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps })).rejects.toThrow(/WP_OAUTH_REDIRECT_PORT/);
    expect(s.opened()).toBe(0);
    expect(s.out.join("\n")).not.toContain("authorize");
  });
  it("does not bind the loopback port or run beforeLaunch when the document check fails", async () => {
    const s = await setup();
    s.deps.httpGet = (async () => ({ status: 200, data: { redirect_uris: ["http://127.0.0.1:1/callback"] }, headers: {} })) as HttpGet;
    const beforeLaunch = vi.fn(async () => undefined);
    s.deps.beforeLaunch = beforeLaunch;
    await expect(runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps })).rejects.toThrow(/WP_OAUTH_REDIRECT_PORT/);
    expect(beforeLaunch).not.toHaveBeenCalled();
  });
  it("makes no request when the precheck skips the attempt", async () => {
    const s = await setup();
    const httpGet = vi.fn();
    s.deps.httpGet = httpGet as unknown as HttpGet;
    s.deps.precheck = async () => { throw new LoginSkipped(); };
    await expect(runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps })).rejects.toBeInstanceOf(LoginSkipped);
    expect(httpGet).not.toHaveBeenCalled();
  });
  it("fetches the client document once per login", async () => {
    const s = await setup();
    const inner = s.deps.httpGet!;
    const httpGet = vi.fn(inner);
    s.deps.httpGet = httpGet as unknown as HttpGet;
    await runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps });
    expect(httpGet).toHaveBeenCalledTimes(1);
  });
});
describe("runLogin save failure", () => {
  it("revokes the new tokens and throws a sanitized error when saving fails", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    store.save = async () => { throw new Error("keychain locked AT-1"); };
    const posts: URLSearchParams[] = [];
    const urls: string[] = [];
    const real = s.deps.http;
    const http: HttpPost = async (cfg) => {
      urls.push(cfg.url);
      if (cfg.url.endsWith("/oauth/revoke/")) { posts.push(new URLSearchParams(cfg.data)); return { status: 200, data: {} }; }
      return { status: 200, data: { access_token: "AT-1", refresh_token: "RT-1", token_type: "Bearer", expires_in: 3600 } };
    };
    void real;
    s.deps.http = http;
    const err = await runLogin({ config: s.config, store, deps: s.deps }).catch((e) => e as Error);
    expect(err.message).toMatch(/could not be saved/);
    expect(err.message).not.toMatch(/AT-1|RT-1|keychain/);
    expect(posts.map((p) => p.get("token"))).toEqual(["RT-1", "AT-1"]);
    expect(s.out.join("\n")).not.toMatch(/Logged in to/);
  });
  it("still throws the sanitized error when revocation fails", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    store.save = async () => { throw new Error("boom"); };
    s.deps.http = async (cfg) => {
      if (cfg.url.endsWith("/oauth/revoke/")) throw new Error("net AT-1");
      return { status: 200, data: { access_token: "AT-1", token_type: "Bearer", expires_in: 3600 } };
    };
    const err = await runLogin({ config: s.config, store, deps: s.deps }).catch((e) => e as Error);
    expect(err.message).toMatch(/could not be saved/);
    expect(err.message).not.toMatch(/AT-1|boom/);
  });
});
describe("runLogin logout during login", () => {
  it("stores nothing and exchanges no code when a logout happened after the login started", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    let exchanged = false;
    s.deps.http = async () => { exchanged = true; return { status: 200, data: { access_token: "AT-1", token_type: "Bearer", expires_in: 3600 } }; };
    s.deps.loggedOutSince = async (startedAt) => startedAt > 0;
    const err = await runLogin({ config: s.config, store, deps: s.deps }).catch((e) => e as Error);
    expect(err.message).toMatch(/logged out after this login started/);
    expect(store.tokens).toBeNull();
    expect(exchanged).toBe(false);
  });
  it("revokes the issued tokens and stores nothing when the logout lands during the exchange", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    const revoked: (string | null)[] = [];
    s.deps.http = async (cfg) => {
      if (cfg.url.endsWith("/oauth/revoke/")) { revoked.push(new URLSearchParams(cfg.data).get("token")); return { status: 200, data: {} }; }
      return { status: 200, data: { access_token: "AT-1", token_type: "Bearer", expires_in: 3600 } };
    };
    let calls = 0;
    s.deps.loggedOutSince = async () => ++calls > 1;
    await expect(runLogin({ config: s.config, store, deps: s.deps })).rejects.toThrow(/logged out/);
    expect(store.tokens).toBeNull();
    expect(revoked).toEqual(["AT-1"]);
  });
  it("stores tokens normally when no logout happened", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    s.deps.loggedOutSince = async () => false;
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(store.tokens?.accessToken).toBe("AT-1");
  });
});
describe("runLogout", () => {
  function fakeHttp(status = 200) {
    const calls: { url: string; body: URLSearchParams }[] = [];
    const http: HttpPost = async (cfg) => {
      calls.push({ url: cfg.url, body: new URLSearchParams(cfg.data) });
      return { status, data: {} };
    };
    return { http, calls };
  }
  const cfg = {
    siteUrl: "https://example.com", authMethod: "oauth", oauthClientId: "https://example.com/client",
    oauthAuthorizeUrl: "https://example.com/a", oauthTokenUrl: "https://example.com/t", oauthRevocationUrl: "https://example.com/r",
    oauthScope: "read", oauthRedirectPort: 53682, oauthAutoLogin: true, allowInsecureHttp: false, allowPrivateHosts: true, allowDestructive: false,
  } as WPConfig;
  it("revokes refresh then access token, then clears, printing no tokens", async () => {
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-SECRET", refreshToken: "RT-SECRET" };
    const f = fakeHttp();
    const out: string[] = [];
    const ok = await runLogout({ config: cfg, store, deps: { log: (l) => out.push(l), http: f.http } });
    expect(ok).toBe(true);
    expect(f.calls.map((c) => c.body.get("token_type_hint"))).toEqual(["refresh_token", "access_token"]);
    expect(f.calls.map((c) => c.body.get("token"))).toEqual(["RT-SECRET", "AT-SECRET"]);
    expect(f.calls[0].url).toBe("https://example.com/r");
    expect(store.tokens).toBeNull();
    const text = out.join("\n");
    expect(text).not.toContain("AT-SECRET");
    expect(text).not.toContain("RT-SECRET");
    expect(text).toContain("revoked at the server");
  });
  it("clears local tokens even when revocation fails, and returns false", async () => {
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-SECRET", refreshToken: "RT-SECRET" };
    const out: string[] = [];
    const ok = await runLogout({ config: cfg, store, deps: { log: (l) => out.push(l), http: fakeHttp(500).http } });
    expect(ok).toBe(false);
    expect(store.tokens).toBeNull();
    expect(out.join("\n")).toContain("removed locally only");
    expect(out.join("\n")).not.toContain("SECRET");
  });
  it("clears locally and returns false when there is no revocation endpoint", async () => {
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT" };
    const f = fakeHttp();
    const out: string[] = [];
    const ok = await runLogout({ config: { ...cfg, oauthRevocationUrl: undefined }, store, deps: { log: (l) => out.push(l), http: f.http, discover: async () => ({ authorize: "https://example.com/a", token: "https://example.com/t" }) } });
    expect(ok).toBe(false);
    expect(f.calls.length).toBe(0);
    expect(store.tokens).toBeNull();
    expect(out.join("\n")).toContain("no revocation endpoint");
  });
  it("reports local removal failure instead of claiming removed locally", async () => {
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT-SECRET", refreshToken: "RT-SECRET" };
    store.clear = async () => { throw new Error("Could not remove the item from the macOS Keychain (exit code 36)."); };
    const f = fakeHttp();
    const out: string[] = [];
    const ok = await runLogout({ config: cfg, store, deps: { log: (l) => out.push(l), http: f.http } });
    expect(ok).toBe(false);
    expect(f.calls.length).toBe(2);
    const text = out.join("\n");
    expect(text).toContain("could NOT be removed locally");
    expect(text).not.toContain("removed locally.");
    expect(text).not.toContain("SECRET");
  });
  it("when the store cannot be read, keeps the marker, reports incomplete and tells the user to run the CLI logout", async () => {
    const store = new MemoryTokenStore();
    store.load = async () => { throw new Error("keychain locked AT-SECRET"); };
    const cleared = vi.fn(async () => undefined);
    store.clear = cleared;
    const marked = vi.fn(async () => undefined);
    const out: string[] = [];
    const ok = await runLogout({ config: cfg, store, deps: { log: (l) => out.push(l), onLoggedOut: marked } });
    expect(ok).toBe(false);
    expect(marked).toHaveBeenCalledTimes(1);
    expect(cleared).toHaveBeenCalled();
    const text = out.join("\n");
    expect(text).toMatch(/incomplete/);
    expect(text).toMatch(/logout$/m);
    expect(text).not.toMatch(/SECRET|keychain locked/);
  });
  it("does nothing harmful when not logged in", async () => {
    const store = new MemoryTokenStore();
    const f = fakeHttp();
    expect(await runLogout({ config: cfg, store, deps: { log: () => {}, http: f.http } })).toBe(true);
    expect(f.calls.length).toBe(0);
  });
});
describe("login hooks", () => {
  async function portFree(port: number): Promise<boolean> {
    return new Promise((resolve) => {
      const p = net.createServer();
      p.once("error", () => resolve(false));
      p.listen(port, "127.0.0.1", () => p.close(() => resolve(true)));
    });
  }
  it("beforeLaunch throwing LoginSkipped opens no browser and releases the port", async () => {
    const s = await setup();
    s.deps.beforeLaunch = async () => { throw new LoginSkipped("already logged in"); };
    const err = await runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps }).catch((e) => e as Error);
    expect(err).toBeInstanceOf(LoginSkipped);
    expect(s.opened()).toBe(0);
    expect(s.out.join("\n")).not.toContain("http");
    expect(await portFree(s.port)).toBe(true);
  });
  it("onLoggedIn runs after a successful save only", async () => {
    const s = await setup();
    const store = new MemoryTokenStore();
    let saw: unknown = "unset";
    s.deps.onLoggedIn = async () => { saw = store.tokens?.accessToken; };
    await runLogin({ config: s.config, store, deps: s.deps });
    expect(saw).toBe("AT-1");
    const f = await setup();
    let called = false;
    f.deps.onLoggedIn = async () => { called = true; };
    const bad = new MemoryTokenStore();
    bad.save = async () => { throw new Error("locked"); };
    await runLogin({ config: f.config, store: bad, deps: f.deps }).catch(() => undefined);
    expect(called).toBe(false);
  });
  it("the abort signal cancels a pending login and frees the port", async () => {
    const s = await setup();
    s.deps.noBrowser = true;
    const ac = new AbortController();
    s.deps.signal = ac.signal;
    const p = runLogin({ config: s.config, store: new MemoryTokenStore(), deps: s.deps });
    await new Promise((r) => setTimeout(r, 100));
    ac.abort();
    await expect(p).rejects.toThrow("Login cancelled.");
    expect(await portFree(s.port)).toBe(true);
  });
  it("onLoggedOut runs before revocation", async () => {
    const store = new MemoryTokenStore();
    store.tokens = { accessToken: "AT", refreshToken: "RT" };
    const order: string[] = [];
    const http: HttpPost = async () => { order.push("revoke"); return { status: 200, data: {} }; };
    await runLogout({
      config: {
        siteUrl: "https://example.com", authMethod: "oauth", oauthClientId: "https://example.com/c",
        oauthRevocationUrl: "https://example.com/r", oauthTokenUrl: "https://example.com/t", oauthAuthorizeUrl: "https://example.com/a",
        oauthScope: "read", oauthRedirectPort: 53682, oauthAutoLogin: true, allowInsecureHttp: false, allowPrivateHosts: true, allowDestructive: false,
      },
      store,
      deps: { log: () => {}, http, onLoggedOut: async () => { order.push("loggedOut"); } },
    });
    expect(order[0]).toBe("loggedOut");
    expect(order).toContain("revoke");
  });
});
