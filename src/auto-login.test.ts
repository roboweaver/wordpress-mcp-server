import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import net from "node:net";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { WPConfig } from "./config.js";
import type { HttpPost } from "./oauth.js";
import type { HttpGet } from "./discovery.js";
import { MemoryTokenStore, type StoredTokens } from "./token-store.js";
import { markLoggedOut, isLoggedOut, loggedOutSince, writeLastLaunch, readLastLaunch, stateKey } from "./login-state.js";
import {
  AutoLoginManager, assessTokens, confirmWithClient, runLoginTool, runLogoutTool, guiOpenBrowser, validateOpenUrl, PENDING_STATUSES, STARTUP_REFRESH_GRACE_MS, MIN_PROMPT_INTERVAL_MS,
  type AutoLoginDeps,
} from "./auto-login.js";
const NOW = 10_000_000_000;
let siteCounter = 0;
async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => { const p = (s.address() as AddressInfo).port; s.close(() => resolve(p)); });
  });
}
async function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const p = net.createServer();
    p.once("error", () => resolve(false));
    p.listen(port, "127.0.0.1", () => p.close(() => resolve(true)));
  });
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let dir: string;
let managers: AutoLoginManager[];
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "wp-autologin-")); managers = []; });
afterEach(async () => { for (const m of managers) m.cancel(); await sleep(30); rmSync(dir, { recursive: true, force: true }); });
async function setup(over: Partial<WPConfig> = {}) {
  const port = await freePort();
  const SITE = `http://127.0.0.1:${9000 + siteCounter++}`;
  const config = {
    siteUrl: SITE, authMethod: "oauth", oauthClientId: `${SITE}/client.json`, oauthScope: "read", oauthRedirectPort: port,
    oauthAutoLogin: true, allowInsecureHttp: true, allowPrivateHosts: true, allowDestructive: false, ...over,
  } as WPConfig;
  const store = new MemoryTokenStore();
  const opened: string[] = [];
  const logs: string[] = [];
  const discovered = { n: 0 };
  const base = (): AutoLoginDeps => ({
    config, store, stateDir: dir, platform: "darwin", env: {}, now: () => NOW, log: (l) => logs.push(l),
    openBrowser: async (url) => { opened.push(url); },
    discover: async () => { discovered.n++; return { authorize: `${SITE}/oauth/authorize/`, token: `${SITE}/oauth/token/` }; },
    httpGet: (async () => ({ status: 200, data: { redirect_uris: [`http://127.0.0.1:${port}/callback`] }, headers: {} })) as HttpGet,
    http: (async () => ({ status: 200, data: { access_token: "AT-NEW", token_type: "Bearer", expires_in: 3600 } })) as HttpPost,
  });
  const make = (extra: Partial<AutoLoginDeps> = {}) => {
    const m = new AutoLoginManager({ ...base(), ...extra });
    managers.push(m);
    return m;
  };
  return { port, config, store, opened, logs, discovered, make };
}
describe("assessTokens", () => {
  const o = { hasEndpointOverrides: false };
  const t = (p: Partial<StoredTokens>): StoredTokens => ({ accessToken: "a", ...p });
  it("missing tokens are dead", () => expect(assessTokens(null, NOW, o)).toBe("dead"));
  it("a fresh access token is valid", () => expect(assessTokens(t({ expiresAt: NOW + 3_600_000 }), NOW, o)).toBe("valid"));
  it("a token with no expiry is valid", () => expect(assessTokens(t({}), NOW, o)).toBe("valid"));
  it("expired without a refresh token is dead", () => expect(assessTokens(t({ expiresAt: NOW - 1000 }), NOW, o)).toBe("dead"));
  it("expired under the grace period with a refresh token is refreshable", () => {
    expect(assessTokens(t({ expiresAt: NOW - 1000, refreshToken: "r" }), NOW, o)).toBe("refreshable");
    expect(assessTokens(t({ expiresAt: NOW - STARTUP_REFRESH_GRACE_MS + 1000, refreshToken: "r" }), NOW, o)).toBe("refreshable");
  });
  it("expired over the grace period with a refresh token is dead on default discovery", () => {
    expect(assessTokens(t({ expiresAt: NOW - STARTUP_REFRESH_GRACE_MS - 1000, refreshToken: "r" }), NOW, o)).toBe("dead");
  });
  it("with endpoint overrides it does not guess", () => {
    expect(assessTokens(t({ expiresAt: NOW - STARTUP_REFRESH_GRACE_MS - 1000, refreshToken: "r" }), NOW, { hasEndpointOverrides: true })).toBe("refreshable");
  });
});
describe("validateOpenUrl and guiOpenBrowser", () => {
  const cfg = { siteUrl: "https://example.com", allowInsecureHttp: false };
  it("accepts a same-origin https URL", () => {
    expect(() => validateOpenUrl("https://example.com/oauth/authorize/?a=1", cfg)).not.toThrow();
  });
  it("rejects other origins, non-https, options, whitespace and garbage", () => {
    for (const u of ["https://evil.example.net/x", "http://example.com/x", "-a /bin/sh", "file:///etc/passwd", "https://example.com/x y", "https://example.com/x\n", "nope"]) {
      expect(() => validateOpenUrl(u, cfg), u).toThrow();
    }
  });
  it("allows http only when insecure http is enabled", () => {
    expect(() => validateOpenUrl("http://example.com/x", { siteUrl: "http://example.com", allowInsecureHttp: true })).not.toThrow();
  });
  it("calls the opener once for a valid URL", async () => {
    const opener = vi.fn(async () => undefined);
    await guiOpenBrowser("https://example.com/a", cfg, {}, opener);
    expect(opener).toHaveBeenCalledTimes(1);
  });
  it("does not open in an SSH session or for an invalid URL", async () => {
    const opener = vi.fn(async () => undefined);
    for (const k of ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]) {
      await expect(guiOpenBrowser("https://example.com/a", cfg, { [k]: "1" }, opener)).rejects.toThrow();
    }
    await expect(guiOpenBrowser("https://evil.example.net/a", cfg, {}, opener)).rejects.toThrow();
    expect(opener).not.toHaveBeenCalled();
  });
});
describe("AutoLoginManager.onStartup trigger matrix", () => {
  it("missing tokens start a login", async () => {
    const s = await setup();
    const r = await s.make().onStartup();
    expect(r?.status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("expired with no refresh token starts a login", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "a", expiresAt: NOW - 1000 };
    expect((await s.make().onStartup())?.status).toBe("opened");
  });
  it("expired over 10 minutes with a refresh token starts a login on default discovery", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "a", refreshToken: "r", expiresAt: NOW - STARTUP_REFRESH_GRACE_MS - 1000 };
    expect((await s.make().onStartup())?.status).toBe("opened");
  });
  it("makes no network call, no discovery call and opens nothing when no login is needed", async () => {
    const s = await setup();
    const http = vi.fn();
    const cases: StoredTokens[] = [
      { accessToken: "a", expiresAt: NOW + 3_600_000 },
      { accessToken: "a", refreshToken: "r", expiresAt: NOW - 1000 },
    ];
    for (const t of cases) {
      s.store.tokens = t;
      expect(await s.make({ http: http as unknown as HttpPost }).onStartup()).toBeNull();
    }
    expect(s.discovered.n).toBe(0);
    expect(http).not.toHaveBeenCalled();
    expect(s.opened).toHaveLength(0);
  });
  it("does not guess with endpoint overrides", async () => {
    const s = await setup({ oauthTokenUrl: "http://127.0.0.1:9000/oauth/token/" });
    s.store.tokens = { accessToken: "a", refreshToken: "r", expiresAt: NOW - STARTUP_REFRESH_GRACE_MS - 1000 };
    expect(await s.make().onStartup()).toBeNull();
    expect(s.opened).toHaveLength(0);
  });
});
describe("AutoLoginManager.requestLogin", () => {
  it("two managers on one port open exactly one browser; the loser reports pending-elsewhere", async () => {
    const s = await setup();
    const a = s.make();
    const b = s.make();
    const ra = await a.requestLogin("tool");
    const rb = await b.requestLogin("tool");
    expect(ra.status).toBe("opened");
    expect(rb.status).toBe("pending-elsewhere");
    expect(s.opened).toHaveLength(1);
  });
  it("opens only once when two managers race concurrently", async () => {
    const s = await setup();
    const [r1, r2] = await Promise.all([s.make().requestLogin("tool"), s.make().requestLogin("tool")]);
    expect([r1.status, r2.status].sort()).toEqual(["opened", "pending-elsewhere"]);
    expect(s.opened).toHaveLength(1);
  });
  it("a second request while the login is pending opens no second browser", async () => {
    const s = await setup();
    const m = s.make();
    await m.requestLogin("tool");
    expect((await m.requestLogin("tool")).status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("respects the in-process cooldown and allows a new login after it", async () => {
    const s = await setup();
    let now = NOW;
    const m = s.make({ now: () => now });
    await m.requestLogin("tool");
    m.cancel();
    await sleep(50);
    now += 60_000;
    expect((await m.requestLogin("tool")).status).toBe("cooldown");
    expect(s.opened).toHaveLength(1);
    now += 61_000;
    expect((await m.requestLogin("tool")).status).toBe("opened");
    expect(s.opened).toHaveLength(2);
  });
  it("respects the cooldown marker written by another manager, then allows a login after it", async () => {
    const s = await setup();
    let now = NOW;
    const a = s.make({ now: () => now });
    await a.requestLogin("tool");
    a.cancel();
    await sleep(50);
    const b = s.make({ now: () => now });
    now += 30_000;
    expect((await b.requestLogin("tool")).status).toBe("cooldown");
    expect(s.opened).toHaveLength(1);
    expect(await portFree(s.port)).toBe(true);
    now += 100_000;
    expect((await b.requestLogin("tool")).status).toBe("opened");
    expect(s.opened).toHaveLength(2);
  });
  it("returns within launchWait when the user never approves, and a later approval stores tokens", async () => {
    const s = await setup();
    const m = s.make({ launchWaitMs: 5000 });
    const t0 = Date.now();
    const r = await m.requestLogin("tool");
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(r.status).toBe("opened");
    const state = new URL(s.opened[0]).searchParams.get("state");
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode&state=${state}`);
    await vi.waitFor(() => expect(s.store.tokens?.accessToken).toBe("AT-NEW"));
  });
  it("caps the wait at launchWait when the launch is slow", async () => {
    const s = await setup();
    const m = s.make({ launchWaitMs: 100, discover: () => new Promise(() => undefined) });
    const t0 = Date.now();
    const r = await m.requestLogin("tool");
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(r.status).toBe("starting");
    expect(PENDING_STATUSES).toContain(r.status);
  });
  it("makes no client document request when the attempt is skipped as valid", async () => {
    const s = await setup();
    let calls = 0;
    s.store.load = async () => (++calls === 1 ? null : { accessToken: "AT-OTHER", expiresAt: NOW + 3_600_000 });
    const httpGet = vi.fn();
    const r = await s.make({ httpGet: httpGet as unknown as HttpGet }).requestLogin("tool");
    expect(r.status).toBe("valid");
    expect(httpGet).not.toHaveBeenCalled();
  });
  it("a client document mismatch fails, writes no launch marker and does not extend the cooldown", async () => {
    const s = await setup();
    const bad = (async () => ({ status: 200, data: { redirect_uris: ["http://127.0.0.1:1/callback"] }, headers: {} })) as HttpGet;
    const m = s.make({ httpGet: bad });
    expect((await m.requestLogin("tool")).status).toBe("failed");
    expect(await readLastLaunch(s.config.siteUrl, dir)).toBeNull();
    expect(await portFree(s.port)).toBe(true);
    // The in-process cooldown was cleared, so a second request tries again instead of reporting cooldown.
    expect((await m.requestLogin("tool")).status).toBe("failed");
  });
  it("reports valid and opens nothing when tokens appeared before the launch", async () => {
    const s = await setup();
    const real = s.store.load.bind(s.store);
    let calls = 0;
    s.store.load = async () => {
      calls++;
      if (calls === 1) return null;
      return { accessToken: "AT-OTHER", expiresAt: NOW + 3_600_000 };
    };
    void real;
    const r = await s.make().requestLogin("tool");
    expect(r.status).toBe("valid");
    expect(s.opened).toHaveLength(0);
    expect(await portFree(s.port)).toBe(true);
  });
  it("still logs in when the stored access token is unexpired but the server rejected it", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT-REJECTED", expiresAt: NOW + 3_600_000 };
    expect((await s.make().requestLogin("tool")).status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
});
describe("no GUI", () => {
  it("SSH env reports no-browser, keeps the listener, names the login command and has no URL", async () => {
    const s = await setup();
    const m = s.make({ openBrowser: undefined, env: { SSH_CONNECTION: "1 2 3 4" } });
    const r = await m.requestLogin("tool");
    expect(r.status).toBe("no-browser");
    expect(r.message).toMatch(/login/);
    expect(r.message).not.toMatch(/https?:\/\//);
    expect(await portFree(s.port)).toBe(false);
  });
  it("a failing open reports no-browser", async () => {
    const s = await setup();
    const m = s.make({ openBrowser: async () => { throw new Error("open failed"); } });
    const r = await m.requestLogin("tool");
    expect(r.status).toBe("no-browser");
    expect(r.message).not.toMatch(/https?:\/\//);
  });
});
describe("suppression", () => {
  it("a logged-out marker suppresses tool-triggered auto login and is kept", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const m = s.make();
    expect((await m.requestLogin("tool")).status).toBe("logged-out");
    expect(s.opened).toHaveLength(0);
    expect(await portFree(s.port)).toBe(true);
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
  });
  it("startup after a logout consumes the marker and opens the switch-user URL once", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const m = s.make();
    expect((await m.onStartup())?.status).toBe("opened");
    expect(s.opened).toHaveLength(1);
    const u = new URL(s.opened[0]);
    expect(u.pathname).toBe("/wp-login.php");
    expect(u.searchParams.get("action")).toBe("logout");
    expect(new URL(u.searchParams.get("redirect_to")!).pathname).toBe("/oauth/authorize/");
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(false);
    // Tool-triggered requests in the same process do not relaunch (a login is pending).
    expect((await m.requestLogin("tool")).status).not.toBe("failed");
    expect(s.opened).toHaveLength(1);
  });
  it("a second process after the consumed marker does not open again", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    await s.make().onStartup();
    expect(s.opened).toHaveLength(1);
    const r = await s.make().onStartup();
    expect(s.opened).toHaveLength(1);
    expect(["pending-elsewhere", "cooldown"]).toContain(r?.status);
  });
  it("startup with WP_OAUTH_AUTO_LOGIN=false or on non-macOS keeps the marker and opens nothing", async () => {
    const off = await setup({ oauthAutoLogin: false });
    await markLoggedOut(off.config.siteUrl, dir);
    expect((await off.make().onStartup())?.status).toBe("disabled");
    expect(await isLoggedOut(off.config.siteUrl, dir)).toBe(true);
    const lin = await setup();
    await markLoggedOut(lin.config.siteUrl, dir);
    expect((await lin.make({ platform: "linux" }).onStartup())?.status).toBe("unsupported");
    expect(await isLoggedOut(lin.config.siteUrl, dir)).toBe(true);
    expect(off.opened.length + lin.opened.length).toBe(0);
  });
  it("startup without a logout keeps the plain authorize URL and the cooldown", async () => {
    const s = await setup();
    await writeLastLaunch(s.config.siteUrl, NOW - 1000, dir);
    expect((await s.make().onStartup())?.status).toBe("cooldown");
    expect(s.opened).toHaveLength(0);
    const s2 = await setup();
    await s2.make().onStartup();
    expect(new URL(s2.opened[0]).pathname).toBe("/oauth/authorize/");
  });
  it("oauthAutoLogin=false disables it", async () => {
    const s = await setup({ oauthAutoLogin: false });
    expect((await s.make().requestLogin("tool")).status).toBe("disabled");
    expect((await s.make().onStartup())?.status).toBe("disabled");
    expect(s.opened).toHaveLength(0);
  });
  it("non-darwin platforms and app-password mode are skipped", async () => {
    const s = await setup();
    expect((await s.make({ platform: "linux" }).requestLogin("tool")).status).toBe("unsupported");
    const p = await setup({ authMethod: "app-password" });
    expect((await p.make().requestLogin("tool")).status).toBe("disabled");
    expect(s.opened.length + p.opened.length).toBe(0);
  });
  it("a successful login clears the logged-out marker", async () => {
    const s = await setup();
    const m = s.make({ confirmOverride: async () => true });
    await markLoggedOut(s.config.siteUrl, dir);
    await new Promise((r) => setTimeout(r, 5));
    await m.loginNow({});
    const state = new URL(s.opened[0]).searchParams.get("state");
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode&state=${state}`);
    await vi.waitFor(async () => expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(false));
  });
  it("a logout after the login started (any process) stores no tokens and keeps the marker", async () => {
    const s = await setup();
    const m = s.make();
    await m.requestLogin("tool");
    await new Promise((r) => setTimeout(r, 5));
    await markLoggedOut(s.config.siteUrl, dir);
    const state = new URL(s.opened[0]).searchParams.get("state");
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode&state=${state}`).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 200));
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
    expect(s.store.tokens?.accessToken).not.toBe("AT-NEW");
  });
});
describe("reason messages", () => {
  const noSecrets = (m?: string) => { expect(m).toBeTruthy(); expect(m).not.toMatch(/https?:\/\/|code=|token/i); };
  it("logged-out says the user logged out and names the login tool and the CLI command", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const r = await s.make().requestLogin("tool");
    expect(r.message).toMatch(/logged out of this WordPress site/);
    expect(r.message).toMatch(/next time the MCP server reconnects or restarts/);
    expect(r.message).toMatch(/node .* login/);
    expect(r.message).toMatch(/Ask the user whether/);
    expect(r.message).not.toMatch(/use the login tool/i);
    noSecrets(r.message);
  });
  it("disabled tells the model to ask the user, not to call the login tool", async () => {
    const s = await setup({ oauthAutoLogin: false });
    const r = await s.make().requestLogin("tool");
    expect(r.status).toBe("disabled");
    expect(r.message).toMatch(/user turned automatic WordPress login off/);
    expect(r.message).toMatch(/Ask the user whether/);
    expect(r.message).toMatch(/Do not call the login tool/);
    expect(r.message).not.toMatch(/use the login tool/i);
    expect(r.message).toMatch(/node .* login/);
    noSecrets(r.message);
  });
  it("auto login disabled names WP_OAUTH_AUTO_LOGIN=false", async () => {
    const s = await setup({ oauthAutoLogin: false });
    const r = await s.make().requestLogin("tool");
    expect(r.message).toMatch(/WP_OAUTH_AUTO_LOGIN=false/);
    noSecrets(r.message);
  });
  it("non-macOS says macOS only", async () => {
    const s = await setup();
    const r = await s.make({ platform: "linux" }).requestLogin("tool");
    expect(r.message).toMatch(/only works on macOS/);
    noSecrets(r.message);
  });
  it("cooldown, no-browser and pending-elsewhere keep distinct messages", async () => {
    const s = await setup();
    let now = NOW;
    const a = s.make({ now: () => now });
    expect((await a.requestLogin("tool")).message).toMatch(/opened in your browser/);
    expect((await s.make({ now: () => now }).requestLogin("tool")).message).toMatch(/already in progress/);
    a.cancel();
    await sleep(50);
    now += 30_000;
    const c = await s.make({ now: () => now }).requestLogin("tool");
    expect(c.status).toBe("cooldown");
    expect(c.message).toMatch(/started a moment ago/);
    const n = await setup();
    const r = await n.make({ openBrowser: async () => { throw new Error("x"); } }).requestLogin("tool");
    expect(r.message).toMatch(/no browser could be opened/);
  });
  it("failed has a message without secrets", async () => {
    const s = await setup();
    const r = await s.make({ discover: async () => { throw new Error("secret-detail"); } }).requestLogin("tool");
    expect(r.status).toBe("failed");
    expect(r.message).not.toMatch(/secret-detail/);
    noSecrets(r.message);
  });
});
describe("AutoLoginManager.loginNow (login tool)", () => {
  it("opens despite the logged-out marker and clears it on success", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const m = s.make();
    const r = await m.loginNow();
    expect(r.status).toBe("opened");
    expect(r.message).not.toMatch(/https?:\/\//);
    expect(s.opened).toHaveLength(1);
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
    const state = new URL(s.opened[0]).searchParams.get("state");
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode&state=${state}`);
    await vi.waitFor(async () => expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(false));
  });
  it("works when WP_OAUTH_AUTO_LOGIN=false", async () => {
    const s = await setup({ oauthAutoLogin: false });
    expect((await s.make().loginNow()).status).toBe("opened");
  });
  it("opens no browser when already logged in, unless force is set", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const r = await s.make().loginNow();
    expect(r.status).toBe("logged-in");
    expect(r.message).toMatch(/Already logged in/);
    expect(s.opened).toHaveLength(0);
    expect(await portFree(s.port)).toBe(true);
    expect((await s.make().loginNow({ force: true })).status).toBe("opened");
  });
  it("a pending login gets the prompt reply and no second browser", async () => {
    const s = await setup();
    const m = s.make();
    await m.loginNow();
    const r = await m.loginNow();
    expect(r.status).toBe("opened");
    expect(r.message).toMatch(/Approve it/);
    expect(s.opened).toHaveLength(1);
  });
  it("two processes open exactly one browser; the other reports pending-elsewhere", async () => {
    const s = await setup();
    const [a, b] = [s.make(), s.make()];
    const rs = await Promise.all([a.loginNow(), b.loginNow()]);
    expect(rs.map((r) => r.status).sort()).toEqual(["opened", "pending-elsewhere"]);
    expect(s.opened).toHaveLength(1);
  });
  it("bypasses the 120 s cooldown but enforces the minimum interval across processes", async () => {
    const s = await setup();
    let now = NOW;
    await writeLastLaunch(s.config.siteUrl, now - 5_000, dir);
    const m = s.make({ now: () => now });
    expect((await m.loginNow()).status).toBe("cooldown");
    expect(s.opened).toHaveLength(0);
    expect(await portFree(s.port)).toBe(true);
    now += 25_000; // 30 s since the last launch: inside the 120 s cooldown, past the minimum interval
    expect((await m.requestLogin("tool")).status).toBe("cooldown");
    expect((await m.loginNow()).status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("enforces the minimum interval in-process and does not loop", async () => {
    const s = await setup();
    const now = NOW;
    const m = s.make({ now: () => now });
    await m.loginNow();
    m.cancel();
    await sleep(50);
    expect((await m.loginNow()).status).toBe("cooldown");
    expect(s.opened).toHaveLength(1);
  });
  it("is skipped on non-macOS and in app-password mode", async () => {
    const s = await setup();
    expect((await s.make({ platform: "linux" }).loginNow()).status).toBe("unsupported");
    const p = await setup({ authMethod: "app-password" });
    expect((await p.make().loginNow()).message).toMatch(/application password/);
    expect(s.opened.length + p.opened.length).toBe(0);
  });
});
describe("elicitation fallback", () => {
  it("is used only when the open failed during a tool call", async () => {
    const s = await setup();
    const elicit = vi.fn(async () => undefined);
    await s.make({ elicit }).requestLogin("tool");
    expect(elicit).not.toHaveBeenCalled();
    const f = await setup();
    const elicit2 = vi.fn(async () => undefined);
    await f.make({ elicit: elicit2, openBrowser: async () => { throw new Error("x"); } }).requestLogin("tool");
    expect(elicit2).toHaveBeenCalledTimes(1);
    expect(String(elicit2.mock.calls[0][0])).toMatch(/^http/);
    const g = await setup();
    const elicit3 = vi.fn(async () => undefined);
    await g.make({ elicit: elicit3, openBrowser: async () => { throw new Error("x"); } }).requestLogin("startup");
    expect(elicit3).not.toHaveBeenCalled();
  });
  it("a hanging elicit never blocks longer than launchWait and an error is ignored", async () => {
    const s = await setup();
    const t0 = Date.now();
    const r = await s.make({ launchWaitMs: 200, elicit: () => new Promise(() => undefined), openBrowser: async () => { throw new Error("x"); } }).requestLogin("tool");
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(r.status).toBe("no-browser");
    const e = await setup();
    const r2 = await e.make({ elicit: async () => { throw new Error("nope"); }, openBrowser: async () => { throw new Error("x"); } }).requestLogin("tool");
    expect(r2.status).toBe("no-browser");
  });
});
describe("secrets", () => {
  it("logs and replies contain no token, code or secret", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT-OLD-SECRET", refreshToken: "RT-OLD-SECRET", expiresAt: NOW - STARTUP_REFRESH_GRACE_MS - 5000 };
    const m = s.make();
    const r = await m.onStartup();
    const state = new URL(s.opened[0]).searchParams.get("state");
    await fetch(`http://127.0.0.1:${s.port}/callback?code=thecode-SECRET&state=${state}`);
    await vi.waitFor(() => expect(s.store.tokens?.accessToken).toBe("AT-NEW"));
    const text = [...s.logs, r?.message ?? ""].join("\n");
    for (const secret of ["AT-OLD-SECRET", "RT-OLD-SECRET", "AT-NEW", "thecode-SECRET"]) expect(text).not.toContain(secret);
    expect(r?.message).not.toMatch(/https?:\/\//);
  });
});

describe("login tool: server-rejected credentials (finding 1)", () => {
  it("starts a login without force when the server rejected a locally valid token", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: NOW + 3_600_000 };
    const r = await s.make({ loginRequired: async () => true }).loginNow();
    expect(r.status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("still says already logged in when the token is genuinely usable", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const r = await s.make({ loginRequired: async () => false }).loginNow();
    expect(r.status).toBe("logged-in");
    expect(s.opened).toHaveLength(0);
  });
  it("a throwing loginRequired is treated as not required", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const r = await s.make({ loginRequired: async () => { throw new Error("x"); } }).loginNow();
    expect(r.status).toBe("logged-in");
  });
});
describe("login tool: confirmation before overriding a logout (finding 2)", () => {
  it("declined confirmation opens nothing", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const confirmOverride = vi.fn(async () => false);
    const r = await s.make({ confirmOverride }).loginNow();
    expect(r.status).toBe("declined");
    expect(confirmOverride).toHaveBeenCalledTimes(1);
    expect(s.opened).toHaveLength(0);
    expect(await portFree(s.port)).toBe(true);
  });
  it("a throwing confirmation counts as declined", async () => {
    const s = await setup({ oauthAutoLogin: false });
    const r = await s.make({ confirmOverride: async () => { throw new Error("x"); } }).loginNow();
    expect(r.status).toBe("declined");
    expect(s.opened).toHaveLength(0);
  });
  it("accepted confirmation opens the login after a logout", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    expect((await s.make({ confirmOverride: async () => true }).loginNow()).status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("is not asked when nothing is overridden (no logout marker, auto login on)", async () => {
    const s = await setup();
    const confirmOverride = vi.fn(async () => false);
    expect((await s.make({ confirmOverride }).loginNow()).status).toBe("opened");
    expect(confirmOverride).not.toHaveBeenCalled();
  });
});
describe("runLoginTool (finding 3)", () => {
  it("logs a sanitized message to stderr when loginNow throws", async () => {
    const logs: unknown[][] = [];
    const text = await runLoginTool({ loginNow: async () => { throw new Error("boom"); } }, false, (...a) => logs.push(a));
    expect(text).toMatch(/could not be started/);
    expect(logs).toEqual([["Login tool failed:", "boom"]]);
  });
  it("logs a generic line for non-Error throws and returns the manager message otherwise", async () => {
    const logs: unknown[][] = [];
    await runLoginTool({ loginNow: async () => { throw "tok-secret"; } }, false, (...a) => logs.push(a));
    expect(JSON.stringify(logs)).not.toMatch(/tok-secret/);
    expect(await runLoginTool({ loginNow: async () => ({ status: "opened", message: "hi" }) }, true, () => {})).toBe("hi");
  });
});
describe("login tool: review findings (single flight, return cap, force confirmation)", () => {
  it("concurrent loginNow calls launch once", async () => {
    const s = await setup();
    const m = s.make();
    const [a, b] = await Promise.all([m.loginNow(), m.loginNow()]);
    expect(s.opened).toHaveLength(1);
    expect([a.status, b.status]).toContain("opened");
  });
  it("loginNow and requestLogin racing launch once, even while a confirmation is outstanding", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    let release!: (v: boolean) => void;
    const m = s.make({ confirmOverride: () => new Promise<boolean>((r) => { release = r; }) });
    const tool = m.loginNow();
    await vi.waitFor(() => expect(release).toBeTypeOf("function"));
    const other = await m.requestLogin("tool");
    expect(other.status).toBe("confirming");
    release(true);
    expect((await tool).status).toBe("opened");
    expect(s.opened).toHaveLength(1);
  });
  it("returns within launchWait while confirmation is outstanding, then launches after acceptance", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    let release!: (v: boolean) => void;
    const m = s.make({ launchWaitMs: 100, confirmOverride: () => new Promise<boolean>((r) => { release = r; }) });
    const t0 = Date.now();
    const r = await m.loginNow();
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(r.status).toBe("confirming");
    expect(r.message).toMatch(/waiting for the user to confirm/);
    expect(s.opened).toHaveLength(0);
    release(true);
    await vi.waitFor(() => expect(s.opened).toHaveLength(1));
  });
  it("a background decline opens nothing and frees the guard", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    let release!: (v: boolean) => void;
    const m = s.make({ launchWaitMs: 50, confirmOverride: () => new Promise<boolean>((r) => { release = r; }) });
    expect((await m.loginNow()).status).toBe("confirming");
    release(false);
    await sleep(20);
    expect(s.opened).toHaveLength(0);
    // The prompt was shown a moment ago, so it is not shown again (prompt rate limit).
    expect((await m.loginNow()).status).toBe("declined");
  });
  it("force on a logged-in session asks for confirmation; declined opens nothing", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const confirmOverride = vi.fn(async () => false);
    const r = await s.make({ confirmOverride }).loginNow({ force: true });
    expect(r.status).toBe("declined");
    expect(confirmOverride).toHaveBeenCalledWith("force");
    expect(s.opened).toHaveLength(0);
  });
  it("force accepted opens once, and a second force within the minimum interval is not even asked", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const confirmOverride = vi.fn(async () => true);
    const m = s.make({ confirmOverride });
    expect((await m.loginNow({ force: true })).status).toBe("opened");
    m.cancel();
    await sleep(30);
    expect((await m.loginNow({ force: true })).status).toBe("cooldown");
    expect(confirmOverride).toHaveBeenCalledTimes(1);
    expect(s.opened).toHaveLength(1);
  });
  it("force with no usable login needs no confirmation", async () => {
    const s = await setup();
    const confirmOverride = vi.fn(async () => false);
    expect((await s.make({ confirmOverride }).loginNow({ force: true })).status).toBe("opened");
    expect(confirmOverride).not.toHaveBeenCalled();
  });
});

describe("busy and confirming states", () => {
  it("a busy call with no confirmation outstanding gets a neutral starting reply, not confirming", async () => {
    const s = await setup();
    let release!: () => void;
    const m = s.make({ discover: () => new Promise((r) => { release = () => r({ authorize: `${s.config.siteUrl}/a/`, token: `${s.config.siteUrl}/t/` }); }) });
    const first = m.loginNow();
    const second = await m.requestLogin("tool");
    expect(second.status).toBe("starting");
    expect(second.message).not.toMatch(/confirm/);
    await vi.waitFor(() => expect(release).toBeTypeOf("function"));
    release();
    await first;
  });
  it("loginNow cap reports starting when no confirmation is outstanding", async () => {
    const s = await setup();
    const m = s.make({ launchWaitMs: 50, loginRequired: () => new Promise<boolean>(() => undefined) });
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const r = await m.loginNow();
    expect(r.status).toBe("starting");
  });
  it("busy status is confirming only while confirmOverride is pending, and not after a decline", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    let release!: (v: boolean) => void;
    const m = s.make({ confirmOverride: () => new Promise<boolean>((r) => { release = r; }) });
    const tool = m.loginNow();
    await vi.waitFor(() => expect(release).toBeTypeOf("function"));
    expect((await m.requestLogin("tool")).status).toBe("confirming");
    release(false);
    expect((await tool).status).toBe("declined");
  });
});
describe("fail closed when the client cannot confirm", () => {
  it("confirmOverride 'unavailable' blocks the login, opens nothing and says not to retry", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const r = await s.make({ confirmOverride: async () => "unavailable" }).loginNow();
    expect(r.status).toBe("declined");
    expect(s.opened).toHaveLength(0);
    expect(r.message).toMatch(/Do not retry/);
    expect(r.message).toMatch(/node .* login/);
    expect(r.message).not.toMatch(/https?:\/\//);
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
  });
  it("unavailable also blocks force on a logged-in session", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const r = await s.make({ confirmOverride: async () => "unavailable" }).loginNow({ force: true });
    expect(r.status).toBe("declined");
    expect(s.opened).toHaveLength(0);
  });
});
describe("confirmWithClient", () => {
  const mk = (cap: { form?: object; url?: object } | undefined, ask: () => Promise<{ action: string }>, env: Record<string, string> = {}) => {
    const logs: string[] = [];
    const ask2 = vi.fn(ask);
    return { logs, ask: ask2, run: (kind: "override" | "force" = "force") => confirmWithClient({ capability: () => cap, ask: ask2, env, log: (l) => logs.push(l) }, kind) };
  };
  it("no elicitation declared: unavailable, never asks, logs it", async () => {
    const c = mk(undefined, async () => ({ action: "accept" }));
    expect(await c.run()).toBe("unavailable");
    expect(c.ask).not.toHaveBeenCalled();
    expect(c.logs).toEqual([expect.stringMatching(/unavailable.*login blocked/)]);
  });
  it("url-only elicitation: unavailable", async () => {
    const c = mk({ url: {} }, async () => ({ action: "accept" }));
    expect(await c.run("override")).toBe("unavailable");
    expect(c.ask).not.toHaveBeenCalled();
  });
  it("WP_MCP_LOGIN_NO_CONFIRM=true lets a client without form elicitation proceed, and logs it", async () => {
    const c = mk(undefined, async () => ({ action: "accept" }), { WP_MCP_LOGIN_NO_CONFIRM: "true" });
    expect(await c.run()).toBe(true);
    expect(c.logs[0]).toMatch(/skipped.*WP_MCP_LOGIN_NO_CONFIRM/);
    const other = mk({ url: {} }, async () => ({ action: "accept" }), { WP_MCP_LOGIN_NO_CONFIRM: "yes" });
    expect(await other.run()).toBe("unavailable");
  });
  it("form declared: asks, and logs asked then accepted", async () => {
    const c = mk({ form: {} }, async () => ({ action: "accept" }));
    expect(await c.run()).toBe(true);
    expect(c.logs).toEqual(["Login confirmation (force): asked", "Login confirmation (force): accepted"]);
  });
  it("an empty capability object counts as form support", async () => {
    const c = mk({}, async () => ({ action: "accept" }));
    expect(await c.run()).toBe(true);
  });
  it("logs declined and cancelled, and returns false", async () => {
    const d = mk({ form: {} }, async () => ({ action: "decline" }));
    expect(await d.run("override")).toBe(false);
    expect(d.logs[1]).toBe("Login confirmation (override): declined");
    const x = mk({ form: {} }, async () => ({ action: "cancel" }));
    expect(await x.run()).toBe(false);
    expect(x.logs[1]).toMatch(/cancelled/);
  });
  it("logs timed out and failed, returns false, and logs no secrets", async () => {
    const t = mk({ form: {} }, async () => { throw new Error("Request timed out"); });
    expect(await t.run()).toBe(false);
    expect(t.logs[1]).toBe("Login confirmation (force): timed out");
    const f = mk({ form: {} }, async () => { throw new Error("boom https://x.example/?code=abc"); });
    expect(await f.run()).toBe(false);
    expect(f.logs[1]).toBe("Login confirmation (force): failed");
    for (const l of [...t.logs, ...f.logs]) expect(l).not.toMatch(/https?:|code=/);
  });
});
describe("review findings: prompt rate limit and blocked-before-busy", () => {
  it("does not show a second confirmation within the minimum interval after a decline, and logs why", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    let t = NOW;
    const confirmOverride = vi.fn(async () => false);
    const m = s.make({ confirmOverride, now: () => t });
    expect((await m.loginNow()).status).toBe("declined");
    t += 5_000;
    const r = await m.loginNow();
    expect(r.status).toBe("declined");
    expect(r.message).toMatch(/Stop calling the login tool until the user asks/);
    expect(confirmOverride).toHaveBeenCalledTimes(1);
    expect(s.logs.some((l) => /not shown again/.test(l))).toBe(true);
    expect(s.logs.join("\n")).not.toMatch(/https?:\/\//);
    t += MIN_PROMPT_INTERVAL_MS;
    await m.loginNow();
    expect(confirmOverride).toHaveBeenCalledTimes(2);
  });
  it("rate-limits prompts after an 'unavailable' result and after a throwing prompt", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const confirmOverride = vi.fn(async () => "unavailable" as const);
    const m = s.make({ confirmOverride });
    expect((await m.loginNow()).status).toBe("declined");
    expect((await m.loginNow()).status).toBe("declined");
    expect(confirmOverride).toHaveBeenCalledTimes(1);
    const s2 = await setup();
    await markLoggedOut(s2.config.siteUrl, dir);
    const throwing = vi.fn(async () => { throw new Error("x"); });
    const m2 = s2.make({ confirmOverride: throwing });
    await m2.loginNow();
    await m2.loginNow();
    expect(throwing).toHaveBeenCalledTimes(1);
  });
  it("a parallel call while the gate is checked reports the block, not 'starting'", async () => {
    const s = await setup();
    await markLoggedOut(s.config.siteUrl, dir);
    const m = s.make();
    const rs = await Promise.all([m.requestLogin("tool"), m.requestLogin("tool")]);
    expect(rs.map((r) => r.status)).toEqual(["logged-out", "logged-out"]);
  });
});

describe("login tool switchUser", () => {
  it("asks for confirmation even when logged in, then opens the switch-user URL", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    const confirmOverride = vi.fn(async () => true);
    const r = await s.make({ confirmOverride }).loginNow({ switchUser: true });
    expect(r.status).toBe("opened");
    expect(confirmOverride).toHaveBeenCalledWith("switch");
    expect(new URL(s.opened[0]).pathname).toBe("/wp-login.php");
    expect(r.message).not.toMatch(/https?:\/\//);
  });
  it("declined opens nothing; unavailable fails closed", async () => {
    const s = await setup();
    s.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    expect((await s.make({ confirmOverride: async () => false }).loginNow({ switchUser: true })).status).toBe("declined");
    const s2 = await setup();
    s2.store.tokens = { accessToken: "AT", expiresAt: NOW + 3_600_000 };
    expect((await s2.make({ confirmOverride: async () => "unavailable" }).loginNow({ switchUser: true })).status).toBe("declined");
    expect(s.opened.length + s2.opened.length).toBe(0);
  });
  it("does not show the prompt again within the minimum interval", async () => {
    const s = await setup();
    const confirmOverride = vi.fn(async () => false);
    const m = s.make({ confirmOverride });
    await m.loginNow({ switchUser: true });
    expect((await m.loginNow({ switchUser: true })).status).toBe("declined");
    expect(confirmOverride).toHaveBeenCalledTimes(1);
  });
  it("runLoginTool forwards switchUser", async () => {
    const loginNow = vi.fn(async () => ({ status: "opened" as const, message: "ok" }));
    await runLoginTool({ loginNow }, false, () => undefined, true);
    expect(loginNow).toHaveBeenCalledWith({ force: false, switchUser: true });
  });
  it("confirmWithClient accepts kind switch and logout", async () => {
    const ask = vi.fn(async () => ({ action: "accept" }));
    const d = { capability: () => ({ form: {} }), ask, log: () => undefined };
    expect(await confirmWithClient(d, "switch")).toBe(true);
    expect(await confirmWithClient(d, "logout")).toBe(true);
    expect(ask).toHaveBeenNthCalledWith(1, "switch");
  });
});
describe("logout tool", () => {
  const SECRETS = /AT-OLD|RT-OLD/;
  async function withLogin(over: Partial<AutoLoginDeps> = {}) {
    const s = await setup();
    s.store.tokens = { accessToken: "AT-OLD", refreshToken: "RT-OLD", expiresAt: NOW + 3_600_000 };
    const revoked: string[] = [];
    const http = (async (req: { data: string }) => {
      const p = new URLSearchParams(req.data);
      revoked.push(`${p.get("token_type_hint")}`);
      return { status: 200, data: {}, headers: {} };
    }) as unknown as HttpPost;
    const discover = async () => ({ authorize: `${s.config.siteUrl}/a`, token: `${s.config.siteUrl}/t`, revocation: `${s.config.siteUrl}/r` });
    const onLoggedOut = vi.fn();
    const m = s.make({ http, discover, onLoggedOut, ...over });
    return { s, m, revoked, onLoggedOut };
  }
  it("revokes refresh then access token, clears the store, marks logged out, clears the launch record", async () => {
    const { s, m, revoked, onLoggedOut } = await withLogin();
    await writeLastLaunch(s.config.siteUrl, NOW, dir);
    const out = await runLogoutTool(m);
    expect(revoked).toEqual(["refresh_token", "access_token"]);
    expect(await s.store.load()).toBeNull();
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
    expect(await readLastLaunch(s.config.siteUrl, dir)).toBeNull();
    expect(onLoggedOut).toHaveBeenCalledTimes(1);
    expect(out).toMatch(/revoked at the server and removed locally/);
    expect(out).toMatch(/next time the MCP server reconnects or restarts/);
    expect(out).not.toMatch(SECRETS);
    expect(s.logs.join("\n")).not.toMatch(SECRETS);
  });
  it("cancels a pending login", async () => {
    const { s, m } = await withLogin();
    s.store.tokens = null as never;
    await m.requestLogin("tool");
    expect(await portFree(s.port)).toBe(false);
    s.store.tokens = { accessToken: "AT-OLD", expiresAt: NOW + 3_600_000 };
    await m.logoutNow();
    await vi.waitFor(async () => expect(await portFree(s.port)).toBe(true));
  });
  it("a declined confirmation changes nothing", async () => {
    const confirmOverride = vi.fn(async () => false);
    const { s, m, revoked, onLoggedOut } = await withLogin({ confirmOverride });
    const out = await runLogoutTool(m);
    expect(confirmOverride).toHaveBeenCalledWith("logout");
    expect(revoked).toEqual([]);
    expect(await s.store.load()).not.toBeNull();
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(false);
    expect(onLoggedOut).not.toHaveBeenCalled();
    expect(out).toMatch(/did not confirm/);
  });
  it("still logs out when the client cannot ask", async () => {
    const { s, m } = await withLogin({ confirmOverride: async () => "unavailable" });
    await runLogoutTool(m);
    expect(await s.store.load()).toBeNull();
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
  });
  it("says removed locally only when revocation fails", async () => {
    const { s, m } = await withLogin({ http: (async () => { throw new Error("down"); }) as unknown as HttpPost });
    const out = await runLogoutTool(m);
    expect(out).toMatch(/removed locally only/);
    expect(await s.store.load()).toBeNull();
  });
  it("says nothing to revoke when there is no stored login", async () => {
    const { s, m } = await withLogin();
    s.store.tokens = null as never;
    const out = await runLogoutTool(m);
    expect(out).toMatch(/nothing to revoke/);
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
  });
  it("after the tool, startup opens the login automatically and tool calls stay blocked", async () => {
    const { s, m } = await withLogin();
    await m.logoutNow();
    expect((await m.requestLogin("tool")).status).toBe("logged-out");
    expect(s.opened).toHaveLength(0);
    expect((await s.make({ http: undefined }).onStartup())?.status).toBe("opened");
    expect(s.opened).toHaveLength(1);
    expect(stateKey(s.config.siteUrl)).toBeTruthy();
  });
  it("does not show the logout prompt again within the minimum interval", async () => {
    const confirmOverride = vi.fn(async () => false);
    const { m } = await withLogin({ confirmOverride });
    await m.logoutNow();
    const out = await m.logoutNow();
    expect(confirmOverride).toHaveBeenCalledTimes(1);
    expect(out).toMatch(/not asked again/);
  });
  it("a logout after a login started makes that login store nothing, across managers", async () => {
    const { s, m } = await withLogin();
    const startedAt = Date.now() - 1;
    await m.logoutNow();
    expect(await loggedOutSince(s.config.siteUrl, startedAt, dir)).toBe(true);
    expect(await loggedOutSince(s.config.siteUrl, Date.now() + 10_000, dir)).toBe(false);
    // The record survives the startup that consumes the marker.
    await s.make({ http: undefined }).onStartup();
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(false);
    expect(await loggedOutSince(s.config.siteUrl, startedAt, dir)).toBe(true);
  });
  it("a throwing token store leaves the marker and tells the user to run the CLI logout", async () => {
    const { s, m } = await withLogin();
    s.store.load = async () => { throw new Error("locked AT-OLD"); };
    const out = await runLogoutTool(m);
    expect(await isLoggedOut(s.config.siteUrl, dir)).toBe(true);
    expect(out).toMatch(/incomplete/);
    expect(out).toMatch(/logout/);
    expect(out).not.toMatch(/reconnects or restarts/);
    expect(out).not.toMatch(SECRETS);
  });
  it("the failure message of a throwing logout tells the user to run the CLI logout", async () => {
    const out = await runLogoutTool({ logoutNow: async () => { throw new Error("x"); } }, vi.fn());
    expect(out).toMatch(/logout command from a terminal/);
  });
  it("reports an application-password server and logs a throwing logout without detail", async () => {
    const s = await setup({ authMethod: "app-password" });
    expect(await s.make().logoutNow()).toMatch(/application password/);
    const logErr = vi.fn();
    const out = await runLogoutTool({ logoutNow: async () => { throw new Error("boom AT-OLD"); } }, logErr);
    expect(out).toMatch(/logout failed/i);
    expect(out).not.toMatch(/AT-OLD/);
  });
});
