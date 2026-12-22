import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, utimesSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promises as fsp } from "node:fs";
import type { WPConfig } from "./config.js";
import { EndpointError } from "./oauth.js";
import { AppPasswordProvider, AutoLoginProvider, LOCK_STALE_MS, LOCK_WAIT_MS, LoginPendingError, LoginRequiredError, OAuthProvider, TOKEN_CACHE_TTL_MS, type RefreshFn } from "./auth.js";
import { AutoLoginManager } from "./auto-login.js";
import { createWPRequester } from "./wp-client.js";
import { MemoryTokenStore } from "./token-store.js";

const config = {
  siteUrl: "https://example.com", authMethod: "oauth", oauthClientId: "cid",
  oauthScope: "read",
  oauthRedirectPort: 53682, oauthAutoLogin: true, allowInsecureHttp: false, allowPrivateHosts: false, allowDestructive: false,
} as WPConfig;

let dir: string;
let store: MemoryTokenStore;
let now: number;
let calls: string[];
let deps: { tokenUrl?: string; secret?: string | null }[];
let refreshImpl: RefreshFn;

function provider() {
  return new OAuthProvider({ config, store, discover: async () => ({ authorize: "https://example.com/a", token: "https://example.com/t" }), refresh: (d, r) => { calls.push(r); deps.push({ tokenUrl: d.tokenUrl, secret: d.clientSecret }); return refreshImpl(d, r); }, now: () => now, lockDir: dir, sleep: async () => {} });
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "wp-auth-"));
  store = new MemoryTokenStore();
    now = 1_000_000;
  calls = [];
  deps = [];
  refreshImpl = async () => ({ accessToken: "NEW", refreshToken: "RT-NEW", expiresAt: now + 3_600_000 });
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("OAuthProvider", () => {
  it("returns a valid token header", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    expect(await provider().getAuthHeader()).toBe("Bearer AT");
  });

  it("throws LoginRequiredError with no tokens and makes no network calls", async () => {
    await expect(provider().getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(0);
  });

  it("login-required message names the login command and has no secrets", async () => {
    store.tokens = null;
    const err = await provider().getAuthHeader().catch((e) => e as Error);
    expect(err.message).toMatch(/Run: node .* login$/);
  });

  it("expired token without refresh token throws without network", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now - 1 };
    await expect(provider().getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(0);
  });

  it("expired token with refresh token refreshes once and persists", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    expect(await provider().getAuthHeader()).toBe("Bearer NEW");
    expect(calls).toEqual(["RT"]);
    expect(store.tokens).toMatchObject({ accessToken: "NEW", refreshToken: "RT-NEW" });
    expect(existsSync(join(dir, "oauth.lock"))).toBe(false);
  });

  it("refreshes with no client secret using the discovered token URL", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    expect(await provider().getAuthHeader()).toBe("Bearer NEW");
    expect(deps).toEqual([{ tokenUrl: "https://example.com/t", secret: null }]);
  });
  it("a revoked refresh token gives LoginRequiredError once, with no retry loop", async () => {
    refreshImpl = async () => { throw new EndpointError("Token request failed (status 400, invalid_grant)", 400, "invalid_grant"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(1);
  });
  it("isLoginRequired: false for a usable token, true after the server rejects it with no refresh path", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    const p = provider();
    expect(await p.isLoginRequired()).toBe(false);
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    expect(await p.isLoginRequired()).toBe(true);
  });
  it("isLoginRequired: true after a revoked refresh token even though the access token looks fresh", async () => {
    refreshImpl = async () => { throw new EndpointError("Token request failed (status 400, invalid_grant)", 400, "invalid_grant"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    const p = provider();
    expect(await p.isLoginRequired()).toBe(false);
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    expect(await p.isLoginRequired()).toBe(true);
    store.tokens = { accessToken: "AT2", refreshToken: "RT2", expiresAt: now + 3_600_000 };
    now += TOKEN_CACHE_TTL_MS; // another process's login is seen after the cache TTL
    expect(await p.isLoginRequired()).toBe(false);
  });
  it("isLoginRequired: true with no tokens; a transient refresh failure does not require login", async () => {
    expect(await provider().isLoginRequired()).toBe(true);
    refreshImpl = async () => { throw new Error("timeout"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    const p = provider();
    await p.onUnauthorized("Bearer AT").catch(() => undefined);
    expect(await p.isLoginRequired()).toBe(false);
  });
  it("uses WP_OAUTH_TOKEN_URL directly and skips discovery on refresh", async () => {
    let discovered = 0;
    const p = new OAuthProvider({ config: { ...config, oauthTokenUrl: "https://example.com/custom-token" }, store, refresh: (d, r) => { calls.push(r); deps.push({ tokenUrl: d.tokenUrl }); return refreshImpl(d, r); }, discover: async () => { discovered++; throw new Error("must not run"); }, now: () => now, lockDir: dir, sleep: async () => {} });
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    await p.getAuthHeader();
    expect(discovered).toBe(0);
    expect(deps[0]?.tokenUrl).toBe("https://example.com/custom-token");
  });
  it("a failed discovery is a retryable error, not a latched login-required", async () => {
    let fail = true;
    const p = new OAuthProvider({ config, store, refresh: async (_d, r) => { calls.push(r); return { accessToken: "N", expiresAt: now + 3_600_000 }; }, discover: async () => { if (fail) throw new Error("nope"); return { authorize: "https://example.com/a", token: "https://example.com/t" }; }, now: () => now, lockDir: dir, sleep: async () => {} });
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const err = await p.getAuthHeader().catch((e) => e as Error);
    expect(err).not.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(0);
    fail = false;
    expect(await p.getAuthHeader()).toBe("Bearer N");
  });
  it.each([
    ["a timeout", new Error("Token request failed: no response received from the WordPress site.")],
    ["a 503", new EndpointError("Token request failed (status 503)", 503)],
    ["a 400 without an OAuth error code", new EndpointError("Token request failed (status 400)", 400)],
    ["a 400 invalid_request", new EndpointError("Token request failed (status 400, invalid_request)", 400, "invalid_request")],
  ])("%s does not latch login-required and can be retried", async (_n, failure) => {
    let first = true;
    refreshImpl = async () => { if (first) { first = false; throw failure; } return { accessToken: "NEW", refreshToken: "RT-NEW", expiresAt: now + 3_600_000 }; };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = provider();
    const err = await p.getAuthHeader().catch((e) => e as Error);
    expect(err).not.toBeInstanceOf(LoginRequiredError);
    expect(err.message).not.toMatch(/RT|AT/);
    expect(await p.getAuthHeader()).toBe("Bearer NEW");
    expect(calls).toEqual(["RT", "RT"]);
  });
  it("a 401 invalid_grant latches login-required", async () => {
    refreshImpl = async () => { throw new EndpointError("Token request failed (status 401, invalid_grant)", 401, "invalid_grant"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = provider();
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(1);
  });
  it("discovery runs before the lock is taken", async () => {
    let lockedDuringDiscovery: boolean | null = null;
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => { lockedDuringDiscovery = existsSync(join(dir, "oauth.lock")); return { authorize: "https://example.com/a", token: "https://example.com/t" }; }, now: () => now, lockDir: dir, sleep: async () => {} });
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    await p.getAuthHeader();
    expect(lockedDuringDiscovery).toBe(false);
  });
  it("keeps rotated tokens in memory when the Keychain save fails, and warns without secrets", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    store.save = async () => { throw new Error("keychain locked: RT-NEW"); };
    const warned: string[] = [];
    const spy = vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => { warned.push(a.join(" ")); });
    try {
      const p = provider();
      expect(await p.getAuthHeader()).toBe("Bearer NEW");
      // Next call uses the in-memory tokens, not the old stored ones, and does not refresh again.
      expect(await p.getAuthHeader()).toBe("Bearer NEW");
      expect(calls).toEqual(["RT"]);
      expect(warned.length).toBe(1);
      expect(warned[0]).toMatch(/could not save/i);
      expect(warned[0]).not.toMatch(/RT-NEW|NEW"|keychain locked/);
    } finally {
      spy.mockRestore();
    }
  });
  it("prefers newer stored tokens over unsaved in-memory ones", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const realSave = store.save.bind(store);
    store.save = async () => { throw new Error("x"); };
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const p = provider();
      await p.getAuthHeader();
      store.save = realSave;
      store.tokens = { accessToken: "LOGIN2", refreshToken: "RT2", expiresAt: now + 3_600_000 };
      expect(await p.getAuthHeader()).toBe("Bearer LOGIN2");
    } finally {
      spy.mockRestore();
    }
  });
  it("10 concurrent callers trigger one refresh", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = provider();
    const headers = await Promise.all(Array.from({ length: 10 }, () => p.getAuthHeader()));
    expect(new Set(headers)).toEqual(new Set(["Bearer NEW"]));
    expect(calls.length).toBe(1);
  });

  it("a refused refresh throws LoginRequiredError and is not retried", async () => {
    refreshImpl = async () => { throw new EndpointError("Token request failed (status 400, invalid_grant)", 400, "invalid_grant"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = provider();
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(1);
  });

  it("onUnauthorized refreshes once and returns the new header", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    const p = provider();
    expect(await p.getAuthHeader()).toBe("Bearer AT");
    expect(await p.onUnauthorized("Bearer AT")).toBe("Bearer NEW");
    expect(calls.length).toBe(1);
  });

  it("onUnauthorized without a refresh token throws, then makes no further calls", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(0);
  });

  it("picks up a newly stored token without restart", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    store.tokens = { accessToken: "AT2", expiresAt: now + 3_600_000 };
    now += TOKEN_CACHE_TTL_MS;
    expect(await p.getAuthHeader()).toBe("Bearer AT2");
  });

  it("a transient refresh failure after a 401 does not latch login-required", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    refreshImpl = async () => { throw new EndpointError("boom", 503); };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toThrow(/temporary failure/);
    refreshImpl = async () => ({ accessToken: "NEW", refreshToken: "R2", expiresAt: now + 3_600_000 });
    expect(await p.getAuthHeader()).toBe("Bearer NEW");
  });
  it("a rejected access token without a refresh token still requires login", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
  });
  it("waits longer than the longest lock hold and treats the lock as stale only after the wait", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "other");
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    let slept = 0;
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => ({ authorize: "a", token: "https://example.com/t" }), now: () => now, lockDir: dir, sleep: async () => { slept++; if (slept === 10) rmSync(lock); } });
    expect(await p.getAuthHeader()).toBe("Bearer NEW");
  });
  it("gives up on a stale lock with a leftover fresh claim file instead of spinning", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 240_000);
    utimesSync(lock, old, old);
    writeFileSync(join(dir, "oauth.lock.claim"), "");
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => ({ authorize: "a", token: "https://example.com/t" }), now: () => now, lockDir: dir, sleep: async () => {}, lockWaitMs: 0 });
    await expect(p.getAuthHeader()).rejects.toThrow(/busy/);
  });
  it("sleeps and exits at the deadline when a stale takeover cannot make progress", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 10 * 60_000);
    utimesSync(lock, old, old);
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const realWrite = fsp.writeFile;
    // The claim file can never be created (e.g. EACCES), so every takeover fails without removing the lock.
    const spy = vi.spyOn(fsp, "writeFile").mockImplementation(((path: any, ...rest: any[]) =>
      String(path).endsWith(".claim") ? Promise.reject(Object.assign(new Error("denied"), { code: "EACCES" })) : (realWrite as any)(path, ...rest)) as any);
    let sleeps = 0;
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => ({ authorize: "a", token: "https://example.com/t" }), now: () => now, lockDir: dir, lockWaitMs: 200, sleep: async (ms) => { sleeps++; expect(ms).toBeGreaterThanOrEqual(100); await new Promise((r) => setTimeout(r, 20)); } });
    try {
      await expect(p.getAuthHeader()).rejects.toThrow(/busy/);
    } finally {
      spy.mockRestore();
    }
    expect(sleeps).toBeGreaterThan(0);
    expect(sleeps).toBeLessThan(50);
  });
  it("caps the lock wait below a typical MCP client timeout and well under the stale threshold", () => {
    expect(LOCK_WAIT_MS).toBe(45_000);
    expect(LOCK_WAIT_MS).toBeLessThan(60_000);
    expect(LOCK_STALE_MS).toBeGreaterThan(60_000);
  });
  it("a waiter that gives up with the busy error leaves the holder's lock alone and does not latch login-required", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "holder");
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => ({ authorize: "a", token: "https://example.com/t" }), now: () => now, lockDir: dir, sleep: async () => {}, lockWaitMs: 0 });
    const err = await p.getAuthHeader().catch((e) => e);
    expect(err).not.toBeInstanceOf(LoginRequiredError);
    expect(String(err.message)).toMatch(/busy/);
    expect(readFileSync(lock, "utf8")).toBe("holder");
    rmSync(lock);
    expect(await p.getAuthHeader()).toBe("Bearer NEW");
  });
  it("takes over a stale lock file", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 240_000);
    utimesSync(lock, old, old);
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    expect(await provider().getAuthHeader()).toBe("Bearer NEW");
  });

  it("does not release a lock now owned by someone else", async () => {
    const lock = join(dir, "oauth.lock");
    refreshImpl = async () => { writeFileSync(lock, "someone-else"); return { accessToken: "NEW", refreshToken: "R2", expiresAt: now + 3_600_000 }; };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    expect(await provider().getAuthHeader()).toBe("Bearer NEW");
    expect(existsSync(lock)).toBe(true);
    expect(readFileSync(lock, "utf8")).toBe("someone-else");
  });
  it("a fresh lock is not taken over, and a stale takeover claim is cleaned up", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "other");
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = new OAuthProvider({ config, store, refresh: refreshImpl, discover: async () => ({ authorize: "a", token: "https://example.com/t" }), now: () => now, lockDir: dir, sleep: async () => {}, lockWaitMs: 0 });
    await expect(p.getAuthHeader()).rejects.toThrow(/busy/);
    expect(readFileSync(lock, "utf8")).toBe("other");
    expect(existsSync(join(dir, "oauth.lock.claim"))).toBe(false);
  });
  it("re-reads the store after taking the lock and skips the refresh if another process refreshed", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const real = store.load.bind(store);
    let n = 0;
    store.load = async () => {
      n++;
      if (n === 2) store.tokens = { accessToken: "OTHER", refreshToken: "RT2", expiresAt: now + 3_600_000 };
      return real();
    };
    expect(await provider().getAuthHeader()).toBe("Bearer OTHER");
    expect(calls.length).toBe(0);
  });
});

describe("AppPasswordProvider", () => {
  it("builds the Basic header and never retries", async () => {
    const p = new AppPasswordProvider({ username: "u", password: "p" });
    expect(await p.getAuthHeader()).toBe(`Basic ${Buffer.from("u:p").toString("base64")}`);
    expect(await p.onUnauthorized()).toBeNull();
  });
});
describe("LoginRequiredError and AutoLoginProvider", () => {
  const login = (status: string, message?: string) => ({ requestLogin: vi.fn(async () => ({ status: status as never, message })) });
  it("LoginRequiredError keeps its default message and accepts a custom one", () => {
    expect(new LoginRequiredError().message).toMatch(/Run: node .* login$/);
    expect(new LoginRequiredError("custom").message).toBe("custom");
    expect(new LoginPendingError("p")).toBeInstanceOf(LoginRequiredError);
  });
  it("passes through a working inner provider without asking the manager", async () => {
    store.tokens = { accessToken: "AT", expiresAt: now + 3_600_000 };
    const m = login("opened", "pending");
    expect(await new AutoLoginProvider(provider(), m).getAuthHeader()).toBe("Bearer AT");
    expect(m.requestLogin).not.toHaveBeenCalled();
  });
  it("turns login-required into a pending error for pending statuses (getAuthHeader and onUnauthorized)", async () => {
    const m = login("opened", "Login page opened. Approve it, then retry.");
    const p = new AutoLoginProvider(provider(), m);
    await expect(p.getAuthHeader()).rejects.toThrow(LoginPendingError);
    await expect(p.getAuthHeader()).rejects.toThrow("Login page opened. Approve it, then retry.");
    await expect(p.onUnauthorized("Bearer X")).rejects.toThrow(LoginPendingError);
    expect(m.requestLogin).toHaveBeenCalledWith("tool");
  });
  it("keeps the original message for disabled, logged-out and failed", async () => {
    for (const status of ["disabled", "logged-out", "failed"]) {
      const err = await new AutoLoginProvider(provider(), login(status)).getAuthHeader().catch((e) => e as Error);
      expect(err).toBeInstanceOf(LoginRequiredError);
      expect(err).not.toBeInstanceOf(LoginPendingError);
      expect(err.message).toMatch(/Not logged in to WordPress.*login$/);
    }
  });
  it("uses the manager's reason message for blocked statuses", async () => {
    for (const status of ["disabled", "logged-out", "unsupported", "failed"]) {
      const err = await new AutoLoginProvider(provider(), login(status, `reason ${status}`)).getAuthHeader().catch((e) => e as Error);
      expect(err).toBeInstanceOf(LoginRequiredError);
      expect(err).not.toBeInstanceOf(LoginPendingError);
      expect(err.message).toBe(`reason ${status}`);
    }
  });
  it("keeps the original error when the manager throws", async () => {
    const m = { requestLogin: vi.fn(async () => { throw new Error("boom"); }) };
    await expect(new AutoLoginProvider(provider(), m).getAuthHeader()).rejects.toThrow(/Not logged in/);
  });
  it("does not intercept non-login errors", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1000 };
    refreshImpl = async () => { throw new Error("net"); };
    const m = login("opened", "pending");
    await expect(new AutoLoginProvider(provider(), m).getAuthHeader()).rejects.toThrow(/temporary failure/);
    expect(m.requestLogin).not.toHaveBeenCalled();
  });
  it("returns the pending message through createWPRequester unchanged", async () => {
    const auth = new AutoLoginProvider(provider(), login("opened", "Login page opened. Approve it, then retry."));
    const req = createWPRequester({ config, auth, http: (async () => ({ data: {} })) as never, validate: async () => undefined });
    await expect(req({ endpoint: "posts" })).rejects.toThrow("Login page opened. Approve it, then retry.");
  });
  it("succeeds after the login stores tokens, without recreating the provider", async () => {
    const m = new AutoLoginManager({
      config, store, stateDir: dir, platform: "darwin", env: {}, log: () => undefined,
      openBrowser: async () => undefined,
      discover: async () => ({ authorize: "https://example.com/a", token: "https://example.com/t" }),
    });
    const auth = new AutoLoginProvider(provider(), m);
    const http = vi.fn(async () => ({ data: { ok: true } }));
    const req = createWPRequester({ config, auth, http: http as never, validate: async () => undefined });
    // The loopback port 53682 may be taken on a dev machine; only the pending path matters here.
    const first = await req({ endpoint: "posts" }).catch((e) => e as Error);
    m.cancel();
    expect(first).toBeInstanceOf(LoginRequiredError);
    expect(http).not.toHaveBeenCalled();
    store.tokens = { accessToken: "AT-LATER", expiresAt: now + 3_600_000 };
    expect(await req({ endpoint: "posts" })).toEqual({ ok: true });
    expect((http.mock.calls[0] as unknown[])[0]).toMatchObject({ headers: { Authorization: "Bearer AT-LATER" } });
  });
});
describe("token cache", () => {
  function counted() {
    let loads = 0;
    const orig = store.load.bind(store);
    store.load = async () => { loads++; return orig(); };
    return () => loads;
  }
  beforeEach(() => { store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 }; });
  it("reads the store once for requests within the TTL", async () => {
    const loads = counted();
    const p = provider();
    await p.getAuthHeader(); await p.getAuthHeader(); await p.getAuthHeader();
    expect(loads()).toBe(1);
  });
  it("reads again after the TTL and sees a change made by another process", async () => {
    const loads = counted();
    const p = provider();
    expect(await p.getAuthHeader()).toBe("Bearer AT");
    store.tokens = { accessToken: "AT2", refreshToken: "RT", expiresAt: now + 3_600_000 };
    expect(await p.getAuthHeader()).toBe("Bearer AT");
    now += TOKEN_CACHE_TTL_MS;
    expect(await p.getAuthHeader()).toBe("Bearer AT2");
    expect(loads()).toBe(2);
  });
  it("does not cache missing tokens, so a login is seen at once", async () => {
    store.tokens = null;
    const p = provider();
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    store.tokens = { accessToken: "NEW", refreshToken: "RT", expiresAt: now + 3_600_000 };
    expect(await p.getAuthHeader()).toBe("Bearer NEW");
  });
  it("onUnauthorized and invalidateTokenCache force a fresh read", async () => {
    const loads = counted();
    const p = provider();
    await p.getAuthHeader();
    store.tokens = { accessToken: "AT2", refreshToken: "RT", expiresAt: now + 3_600_000 };
    expect(await p.onUnauthorized("Bearer AT")).toBe("Bearer AT2");
    store.tokens = { accessToken: "AT3", refreshToken: "RT", expiresAt: now + 3_600_000 };
    p.invalidateTokenCache();
    expect(await p.getAuthHeader()).toBe("Bearer AT3");
    expect(loads()).toBe(3);
  });
  it("a load in flight during invalidation does not repopulate the cache", async () => {
    const p = provider();
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const orig = store.load.bind(store);
    let first = true;
    store.load = async () => {
      const v = await orig();
      if (first) { first = false; await gate; }
      return v;
    };
    const slow = p.getAuthHeader(); // loads AT, then waits
    await Promise.resolve();
    store.tokens = { accessToken: "AT2", refreshToken: "RT", expiresAt: now + 3_600_000 };
    p.invalidateTokenCache();
    release();
    expect(await slow).toBe("Bearer AT"); // the in-flight caller still gets what it loaded
    expect(await p.getAuthHeader()).toBe("Bearer AT2"); // but the stale value was not cached
  });
  it("a refresh reads the store uncached inside the lock and the next request sees the saved tokens", async () => {
    const p = provider();
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 30_000 }; // inside the skew: needs refresh
    refreshImpl = async () => ({ accessToken: "N", refreshToken: "RT2", expiresAt: now + 3_600_000 });
    expect(await p.getAuthHeader()).toBe("Bearer N");
    expect(await p.getAuthHeader()).toBe("Bearer N");
    expect(store.tokens?.accessToken).toBe("N");
  });
});
