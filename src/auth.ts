import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import type { WPConfig } from "./config.js";
import type { StoredTokens, TokenStore } from "./token-store.js";
import { refreshTokens as defaultRefresh, type TokenResult } from "./oauth.js";
import { discoverEndpoints, type Endpoints } from "./discovery.js";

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
  constructor() {
    const script = process.argv[1] ? resolve(process.argv[1]) : "<path>/build/index.js";
    super(`Not logged in to WordPress, or the login expired. Run: node ${script} login`);
    this.name = "LoginRequiredError";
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
const LOCK_STALE_MS = 60_000;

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

  constructor(deps: OAuthProviderDeps) {
    this.config = deps.config;
    this.store = deps.store;
    this.refresh = deps.refresh ?? defaultRefresh;
    this.discover = deps.discover ?? ((c) => discoverEndpoints(c));
    this.now = deps.now ?? Date.now;
    this.lockDir = deps.lockDir ?? join(homedir(), ".wordpress-mcp");
    this.lockPath = join(this.lockDir, "oauth.lock");
    this.sleep = deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.lockWaitMs = deps.lockWaitMs ?? 15_000;
  }

  private isFresh(t: StoredTokens): boolean {
    return t.expiresAt === undefined || t.expiresAt - EXPIRY_SKEW_MS > this.now();
  }

  async getAuthHeader(): Promise<string> {
    const tokens = await this.store.load();
    if (!tokens) throw new LoginRequiredError();
    if (tokens.accessToken === this.rejectedAccessToken) throw new LoginRequiredError();
    if (this.isFresh(tokens)) return `Bearer ${tokens.accessToken}`;
    return this.refreshSingleFlight(tokens);
  }

  async onUnauthorized(rejectedHeader: string): Promise<string | null> {
    const rejected = rejectedHeader.replace(/^Bearer /, "");
    this.rejectedAccessToken = rejected;
    const tokens = await this.store.load();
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
    const release = await this.acquireLock();
    try {
      // Another process may have refreshed while we waited for the lock.
      const latest = await this.store.load();
      if (!latest) throw new LoginRequiredError();
      if (latest.accessToken !== current.accessToken && latest.accessToken !== this.rejectedAccessToken && this.isFresh(latest)) {
        return `Bearer ${latest.accessToken}`;
      }
      const refreshToken = latest.refreshToken ?? current.refreshToken;
      // The secret is optional: IndieAuth is a public client.
      const clientSecret = await this.store.loadClientSecret();
      let result: TokenResult;
      try {
        const endpoints = await this.discover(this.config);
        result = await this.refresh({ config: this.config, tokenUrl: endpoints.token, clientSecret }, refreshToken);
      } catch {
        this.failedRefreshToken = refreshToken;
        throw new LoginRequiredError();
      }
      await this.store.save({
        accessToken: result.accessToken,
        refreshToken: result.refreshToken ?? refreshToken,
        expiresAt: result.expiresAt,
      });
      this.rejectedAccessToken = null;
      return `Bearer ${result.accessToken}`;
    } finally {
      await release();
    }
  }

  private async acquireLock(): Promise<() => Promise<void>> {
    await fs.mkdir(this.lockDir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + this.lockWaitMs;
    for (;;) {
      try {
        const fh = await fs.open(this.lockPath, "wx", 0o600);
        await fh.close();
        return async () => {
          await fs.unlink(this.lockPath).catch(() => undefined);
        };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new Error("Could not take the token refresh lock.");
      }
      try {
        const st = await fs.stat(this.lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          await fs.unlink(this.lockPath).catch(() => undefined);
          continue;
        }
      } catch {
        continue; // lock vanished; retry immediately
      }
      if (Date.now() > deadline) throw new Error("Token refresh is busy in another process; try again shortly.");
      await this.sleep(100);
    }
  }
}
