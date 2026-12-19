import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, utimesSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { WPConfig } from "./config.js";
import { AppPasswordProvider, LoginRequiredError, OAuthProvider, type RefreshFn } from "./auth.js";
import { MemoryTokenStore } from "./token-store.js";

const config = {
  siteUrl: "https://example.com", authMethod: "oauth", oauthClientId: "cid",
  oauthScope: "read",
  oauthRedirectPort: 53682, allowInsecureHttp: false, allowPrivateHosts: false, allowDestructive: false,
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
    refreshImpl = async () => { throw new Error("Token request failed (status 400, invalid_grant)"); };
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now + 3_600_000 };
    const p = provider();
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.onUnauthorized("Bearer AT")).rejects.toBeInstanceOf(LoginRequiredError);
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(1);
  });
  it("a failed discovery is a login-required error without calling refresh", async () => {
    const p = new OAuthProvider({ config, store, refresh: async () => { calls.push("x"); return { accessToken: "N" }; }, discover: async () => { throw new Error("nope"); }, now: () => now, lockDir: dir, sleep: async () => {} });
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    await expect(p.getAuthHeader()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(calls.length).toBe(0);
  });
  it("10 concurrent callers trigger one refresh", async () => {
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    const p = provider();
    const headers = await Promise.all(Array.from({ length: 10 }, () => p.getAuthHeader()));
    expect(new Set(headers)).toEqual(new Set(["Bearer NEW"]));
    expect(calls.length).toBe(1);
  });

  it("a refused refresh throws LoginRequiredError and is not retried", async () => {
    refreshImpl = async () => { throw new Error("Token request failed (status 400, invalid_grant)"); };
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
    expect(await p.getAuthHeader()).toBe("Bearer AT2");
  });

  it("takes over a stale lock file", async () => {
    const lock = join(dir, "oauth.lock");
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    store.tokens = { accessToken: "AT", refreshToken: "RT", expiresAt: now - 1 };
    expect(await provider().getAuthHeader()).toBe("Bearer NEW");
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
