import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import type { WPConfig } from "./config.js";
import { logLine } from "./logger.js";
import type { StoredTokens, TokenStore } from "./token-store.js";
import { refreshTokens as defaultRefresh, EndpointError, type TokenResult } from "./oauth.js";
import { discoverEndpoints, type Endpoints } from "./discovery.js";
import { BLOCKED_STATUSES, PENDING_STATUSES, type AutoLoginManager } from "./auto-login.js";

export interface AuthProvider {
  /** Authorization header value for the next request. May throw LoginRequiredError. */
  getAuthHeader(): Promise<string>;
  /**
   * Called after a 401. Returns a replacement header for one retry, null when the
   * provider has nothing better, or throws LoginRequiredError.
   */
  onUnauthorized(rejectedHeader: string): Promise<string | null>;
}

export class LoginRequiredError extends Error {
  constructor(message?: string) {
    const script = process.argv[1] ? resolve(process.argv[1]) : "<path>/build/index.js";
    super(message ?? `Not logged in to WordPress, or the login expired. Run: node ${script} login`);
    this.name = "LoginRequiredError";
  }
}
/** A login was started (or is already running); the message tells the user what to do. Never contains a URL. */
export class LoginPendingError extends LoginRequiredError {
  constructor(message: string) {
    super(message);
    this.name = "LoginPendingError";
  }
}
/**
 * Decorates an AuthProvider: when it needs a login, asks the manager to start one in the browser and
 * replies "pending" instead of the plain login-required error. The inner provider is consulted on every call,
 * so tokens stored by a finished login are picked up without recreating anything.
 */
export class AutoLoginProvider implements AuthProvider {
  constructor(
    private readonly inner: AuthProvider,
    private readonly manager: Pick<AutoLoginManager, "requestLogin">
  ) {}
  private async handle(e: unknown): Promise<never> {
    if (!(e instanceof LoginRequiredError) || e instanceof LoginPendingError) throw e;
    const r = await this.manager.requestLogin("tool").catch(() => null);
    if (r && PENDING_STATUSES.includes(r.status) && r.message) throw new LoginPendingError(r.message);
    // Tell the user why no login page opened (logged out, auto login off, unsupported); the text has no secrets or URLs.
    if (r && BLOCKED_STATUSES.includes(r.status) && r.message) throw new LoginRequiredError(r.message);
    throw e;
  }
  async getAuthHeader(): Promise<string> {
    try {
      return await this.inner.getAuthHeader();
    } catch (e) {
      return this.handle(e);
    }
  }
  async onUnauthorized(rejectedHeader: string): Promise<string | null> {
    try {
      return await this.inner.onUnauthorized(rejectedHeader);
    } catch (e) {
      return this.handle(e);
    }
  }
}

/** Legacy provider: Basic header from app-password credentials, built per call. */
export class AppPasswordProvider implements AuthProvider {
  constructor(private readonly config: Pick<WPConfig, "username" | "password">) {}
  async getAuthHeader(): Promise<string> {
    const raw = `${this.config.username}:${this.config.password}`;
    return `Basic ${Buffer.from(raw).toString("base64")}`;
  }
  async onUnauthorized(): Promise<string | null> {
    return null;
  }
}

export type RefreshFn = (
  deps: { config: WPConfig; tokenUrl: string; clientSecret?: string | null },
  refreshToken: string
) => Promise<TokenResult>;

export interface OAuthProviderDeps {
  config: WPConfig;
  store: TokenStore;
  refresh?: RefreshFn;
  discover?: (config: WPConfig) => Promise<Endpoints>;
  now?: () => number;
  lockDir?: string;
  sleep?: (ms: number) => Promise<void>;
  lockWaitMs?: number;
}

const EXPIRY_SKEW_MS = 60_000;
/**
 * How long tokens read from the store are reused before the next read. Each read spawns `security` on macOS, so
 * every request would otherwise pay for a process spawn. A logout or login done by another process is seen after at
 * most this long; own saves, onUnauthorized and refreshes invalidate at once. Missing tokens are never cached.
 */
export const TOKEN_CACHE_TTL_MS = 5_000;
// Longest legitimate lock hold: one token POST (30 s timeout) plus up to three Keychain calls (10 s timeout each,
// see token-store.ts), about 60 s. Discovery runs before the lock is taken.
// A waiter gives up after 45 s on purpose, before a typical ~60 s MCP client request timeout, so the client does not
// abandon the call. It returns the "busy, try again" error (which does not latch login-required), and the holder's
// refresh still completes for the next call. The stale threshold (120 s) stays above the longest legitimate hold
// (about 60 s), so a working holder is never taken over; after a crashed holder refreshes fail for at most 2 minutes.
export const LOCK_STALE_MS = 120_000;
export const LOCK_WAIT_MS = 45_000;
const RETRYABLE_REFRESH_MESSAGE = "Could not refresh the WordPress login (temporary failure). Try again shortly.";
const PERSIST_WARNING =
  "Warning: could not save the refreshed WordPress login tokens to the Keychain. They are kept in memory for this process only; run the login command again if this persists.";
/** The token endpoint said the refresh token itself is no good. Anything else is transient. */
function isRefreshTokenRejected(e: unknown): boolean {
  return (
    e instanceof EndpointError &&
    (e.status === 400 || e.status === 401) &&
    (e.code === "invalid_grant" || e.code === "invalid_token" || e.code === "unauthorized_client")
  );
}

export class OAuthProvider implements AuthProvider {
  private readonly config: WPConfig;
  private readonly store: TokenStore;
  private readonly refresh: RefreshFn;
  private readonly discover: (config: WPConfig) => Promise<Endpoints>;
  private readonly now: () => number;
  private readonly lockPath: string;
  private readonly lockDir: string;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly lockWaitMs: number;
  private inflight: Promise<string> | null = null;
  private rejectedAccessToken: string | null = null;
  private failedRefreshToken: string | null = null;
  /** Rotated tokens that could not be saved. Used until the store has something newer. */
  private unsaved: { tokens: StoredTokens; replacedRefresh?: string; replacedAccess: string } | null = null;

  constructor(deps: OAuthProviderDeps) {
    this.config = deps.config;
    this.store = deps.store;
    this.refresh = deps.refresh ?? defaultRefresh;
    this.discover = deps.discover ?? ((c) => discoverEndpoints(c));
    this.now = deps.now ?? Date.now;
    this.lockDir = deps.lockDir ?? join(homedir(), ".wordpress-mcp");
    this.lockPath = join(this.lockDir, "oauth.lock");
    this.sleep = deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.lockWaitMs = deps.lockWaitMs ?? LOCK_WAIT_MS;
  }

  private isFresh(t: StoredTokens): boolean {
    return t.expiresAt === undefined || t.expiresAt - EXPIRY_SKEW_MS > this.now();
  }

  private cache: { stored: StoredTokens; at: number } | null = null;
  /** Bumped on invalidation so a load that was in flight at the time does not repopulate the cache with stale tokens. */
  private cacheGeneration = 0;
  /** Drops the cached tokens so the next read goes to the store (after a save, clear, 401 or an in-process login). */
  invalidateTokenCache(): void {
    this.cacheGeneration++;
    this.cache = null;
  }
  /** `fresh` skips the cache (used inside the refresh lock, where the store is the source of truth). */
  private async loadTokens(fresh = false): Promise<StoredTokens | null> {
    let stored: StoredTokens | null;
    const c = this.cache;
    if (!fresh && c && this.now() - c.at >= 0 && this.now() - c.at < TOKEN_CACHE_TTL_MS) {
      stored = c.stored;
    } else {
      const generation = this.cacheGeneration;
      stored = await this.store.load();
      if (generation === this.cacheGeneration) this.cache = stored ? { stored, at: this.now() } : null;
    }
    const u = this.unsaved;
    if (!u) return stored;
    const stillOld =
      !stored ||
      (u.replacedRefresh !== undefined && stored.refreshToken === u.replacedRefresh) ||
      stored.accessToken === u.replacedAccess;
    if (stillOld) return u.tokens;
    this.unsaved = null; // a new login or another process stored newer tokens
    return stored;
  }
  /**
   * True when only a new login can help: no tokens, or the server rejected the current access token or refresh token
   * and no other usable refresh path remains. Local state only; makes no network call.
   */
  async isLoginRequired(): Promise<boolean> {
    const tokens = await this.loadTokens();
    if (!tokens) return true;
    const refreshDead = !tokens.refreshToken || tokens.refreshToken === this.failedRefreshToken;
    if (!refreshDead) return false;
    return tokens.accessToken === this.rejectedAccessToken || !this.isFresh(tokens);
  }
  async getAuthHeader(): Promise<string> {
    const tokens = await this.loadTokens();
    if (!tokens) throw new LoginRequiredError();
    if (tokens.accessToken === this.rejectedAccessToken) {
      // The server rejected this access token. Refresh if a usable refresh token exists, so a transient refresh
      // failure stays retryable; doRefresh throws LoginRequiredError when there is none or it was rejected.
      return this.refreshSingleFlight(tokens);
    }
    if (this.isFresh(tokens)) return `Bearer ${tokens.accessToken}`;
    return this.refreshSingleFlight(tokens);
  }

  async onUnauthorized(rejectedHeader: string): Promise<string | null> {
    const rejected = rejectedHeader.replace(/^Bearer /, "");
    this.rejectedAccessToken = rejected;
    this.invalidateTokenCache();
    const tokens = await this.loadTokens();
    if (!tokens) throw new LoginRequiredError();
    // A different, usable token appeared (new login or another process refreshed).
    if (tokens.accessToken !== rejected && this.isFresh(tokens)) return `Bearer ${tokens.accessToken}`;
    return this.refreshSingleFlight(tokens);
  }

  private refreshSingleFlight(current: StoredTokens): Promise<string> {
    if (!this.inflight) {
      this.inflight = this.doRefresh(current).finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  private async doRefresh(current: StoredTokens): Promise<string> {
    if (!current.refreshToken || current.refreshToken === this.failedRefreshToken) {
      throw new LoginRequiredError();
    }
    // An explicit token URL needs no discovery. Otherwise discovery is cached and can take several requests, so do
    // it before holding the lock.
    let tokenUrl: string;
    if (this.config.oauthTokenUrl) {
      tokenUrl = this.config.oauthTokenUrl;
    } else {
      try {
        tokenUrl = (await this.discover(this.config)).token;
      } catch {
        throw new Error(RETRYABLE_REFRESH_MESSAGE);
      }
    }
    const release = await this.acquireLock();
    try {
      // Another process may have refreshed while we waited for the lock.
      const latest = await this.loadTokens(true);
      if (!latest) throw new LoginRequiredError();
      if (latest.accessToken !== current.accessToken && latest.accessToken !== this.rejectedAccessToken && this.isFresh(latest)) {
        return `Bearer ${latest.accessToken}`;
      }
      const refreshToken = latest.refreshToken ?? current.refreshToken;
      // The secret is optional: IndieAuth is a public client.
      const clientSecret = await this.store.loadClientSecret();
      let result: TokenResult;
      try {
        result = await this.refresh({ config: this.config, tokenUrl, clientSecret }, refreshToken);
      } catch (e) {
        // Latch login-required only when the server rejected the refresh token; timeouts, DNS and 5xx stay retryable.
        if (isRefreshTokenRejected(e)) {
          this.failedRefreshToken = refreshToken;
          throw new LoginRequiredError();
        }
        throw new Error(RETRYABLE_REFRESH_MESSAGE);
      }
      const next: StoredTokens = {
        accessToken: result.accessToken,
        refreshToken: result.refreshToken ?? refreshToken,
        expiresAt: result.expiresAt,
      };
      try {
        await this.store.save(next);
        this.unsaved = null;
        this.invalidateTokenCache();
      } catch {
        this.invalidateTokenCache();
        // The old refresh token is already rotated away, so keep the new ones for this process.
        this.unsaved = { tokens: next, replacedRefresh: refreshToken, replacedAccess: latest.accessToken };
        logLine(PERSIST_WARNING);
      }
      this.rejectedAccessToken = null;
      return `Bearer ${result.accessToken}`;
    } finally {
      await release();
    }
  }
  private async acquireLock(): Promise<() => Promise<void>> {
    await fs.mkdir(this.lockDir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + this.lockWaitMs;
    const claimPath = `${this.lockPath}.claim`;
    for (let attempt = 0; ; attempt++) {
      // Checked on every pass, including after a stale takeover, so a leftover claim file cannot make this spin.
      if (attempt > 0 && Date.now() >= deadline) throw new Error("Token refresh is busy in another process; try again shortly.");
      const owner = randomBytes(16).toString("hex");
      try {
        await fs.writeFile(this.lockPath, owner, { flag: "wx", mode: 0o600 });
        return async () => {
          // Release only a lock that still carries our owner token.
          const held = await fs.readFile(this.lockPath, "utf8").catch(() => null);
          if (held === owner) await fs.unlink(this.lockPath).catch(() => undefined);
        };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new Error("Could not take the token refresh lock.");
      }
      try {
        const st = await fs.stat(this.lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          // Retry at once only if the stale lock was actually removed; otherwise fall through to the sleep.
          if (await this.takeOverStale(claimPath, st.ino)) continue;
        }
      } catch {
        continue; // lock vanished; retry immediately
      }
      await this.sleep(100 + Math.floor(Math.random() * 50));
    }
  }
  /** Removes a stale lock. A claim file serializes takeovers so two processes cannot both delete and then both own it. */
  /** Returns true only when the stale lock file was removed. */
  private async takeOverStale(claimPath: string, ino: number): Promise<boolean> {
    try {
      await fs.writeFile(claimPath, "", { flag: "wx", mode: 0o600 });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") {
        // Another process is taking over; clear its claim only if that process died.
        const c = await fs.stat(claimPath).catch(() => null);
        if (c && Date.now() - c.mtimeMs > LOCK_STALE_MS) await fs.unlink(claimPath).catch(() => undefined);
      }
      return false;
    }
    try {
      const st = await fs.stat(this.lockPath).catch(() => null);
      // Delete only the same, still-stale lock we saw; a fresh lock from another process stays.
      if (st && st.ino === ino && Date.now() - st.mtimeMs > LOCK_STALE_MS) {
        return await fs.unlink(this.lockPath).then(() => true, () => false);
      }
      return false;
    } finally {
      await fs.unlink(claimPath).catch(() => undefined);
    }
  }
}
