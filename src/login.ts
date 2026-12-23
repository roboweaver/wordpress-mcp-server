import { execFile } from "node:child_process";
import type { WPConfig } from "./config.js";
import type { TokenStore } from "./token-store.js";
import {
  buildAuthorizeUrl, buildSwitchUserUrl, exchangeCode, generatePkce, generateState, revokeToken, runLoopbackLogin,
  type HttpPost,
} from "./oauth.js";
import { discoverEndpoints, type Endpoints } from "./discovery.js";
import { validateTarget } from "./security.js";
import { loginCommandFor } from "./launch.js";
import { checkClientDocument } from "./client-document.js";
import type { HttpGet } from "./discovery.js";

export interface LoginDeps {
  /** Writes a line to stderr (stdout is the MCP channel). */
  log: (line: string) => void;
  openBrowser: (url: string) => Promise<void>;
  env: Record<string, string | undefined>;
  noBrowser: boolean;
  http?: HttpPost;
  /** GET used for the client document check; defaults to axios. */
  httpGet?: HttpGet;
  /** Endpoint resolution; defaults to overrides then discovery. */
  discover?: (config: WPConfig) => Promise<Endpoints>;
  timeoutMs?: number;
  /** Aborting cancels a pending login and releases the loopback port. */
  signal?: AbortSignal;
  /**
   * Read-only skip check run before the port is bound and before the client document is fetched. Throw LoginSkipped
   * when this attempt is not needed, so a skipped attempt makes no request. Must not write any launch marker.
   */
  precheck?: () => Promise<void>;
  /** Awaited first in onListening (port already bound). Throw LoginSkipped to abort before any browser opens. */
  beforeLaunch?: () => Promise<void>;
  /**
   * Force a fresh WordPress sign-in instead of reusing the browser's WordPress session: the browser is sent through
   * WordPress logout first. After the new tokens are saved, the previous tokens are revoked (best effort).
   */
  switchUser?: boolean;
  /**
   * Resolves true when a logout happened (in any process) after `startedAt`, the epoch ms when this login began.
   * Then the login stores nothing, and tokens already issued are revoked.
   */
  loggedOutSince?: (startedAt: number) => Promise<boolean>;
  /** Called after the tokens were saved successfully. */
  onLoggedIn?: () => Promise<void>;
}
/** Thrown from beforeLaunch to abandon a login on purpose. */
export class LoginSkipped extends Error {
  constructor(message = "Login skipped.") {
    super(message);
    this.name = "LoginSkipped";
  }
}

export async function runLogin({ config, store, deps }: { config: WPConfig; store: TokenStore; deps: LoginDeps }): Promise<void> {
  if (config.authMethod !== "oauth") {
    throw new Error("Login applies to WP_AUTH_METHOD=oauth only.");
  }
  const startedAt = Date.now();
  const endpoints = await (deps.discover ?? ((c) => discoverEndpoints(c)))(config);
  await validateTarget(endpoints.authorize, config);
  await validateTarget(endpoints.token, config);
  // The client secret is optional (IndieAuth is a public client); use one only if stored or in the env.
  const storedSecret = await store.loadClientSecret();
  const envSecret = deps.env.WP_OAUTH_CLIENT_SECRET || undefined;
  const clientSecret = storedSecret ?? envSecret ?? null;
  const secretIsNew = !storedSecret && !!envSecret;

  // Before the port is bound and before beforeLaunch writes the launch marker, so a slow or failing document neither
  // holds the port nor counts as a launch. A skipped attempt (valid tokens, cooldown) returns here with no request.
  await deps.precheck?.();
  await checkClientDocument(config, { http: deps.httpGet, log: deps.log });
  const { verifier, challenge } = generatePkce();
  const state = generateState();
  const authorizeUrl = buildAuthorizeUrl(config, endpoints.authorize, state, challenge);
  const openUrl = deps.switchUser ? buildSwitchUserUrl(config.siteUrl, authorizeUrl) : authorizeUrl;
  const previous = deps.switchUser ? await store.load().catch(() => null) : null;

  const code = await runLoopbackLogin({
    port: config.oauthRedirectPort,
    state,
    timeoutMs: deps.timeoutMs,
    signal: deps.signal,
    onListening: async () => {
      await deps.beforeLaunch?.();
      deps.log("Open this URL to log in to WordPress:");
      deps.log(openUrl);
      if (!deps.noBrowser) {
        try {
          await deps.openBrowser(openUrl);
        } catch {
          deps.log("Could not open a browser automatically; open the URL above manually.");
        }
      }
    },
  });

  const cancelledByLogout = () => new Error("Login cancelled: you logged out after this login started, so nothing was stored.");
  const loggedOutMeanwhile = () => deps.loggedOutSince?.(startedAt).catch(() => false) ?? Promise.resolve(false);
  if (await loggedOutMeanwhile()) throw cancelledByLogout();
  const tokens = await exchangeCode({ config, tokenUrl: endpoints.token, clientSecret, http: deps.http }, code, verifier);
  if (await loggedOutMeanwhile()) {
    await revokeIssued(config, endpoints, clientSecret, tokens, deps.http);
    throw cancelledByLogout();
  }
  // Save only after a successful exchange; a failed login stores nothing.
  try {
    if (secretIsNew && clientSecret) await store.saveClientSecret(clientSecret);
    await store.save(tokens);
  } catch {
    // The tokens are valid server-side but would be lost; revoke them once, best effort.
    await revokeIssued(config, endpoints, clientSecret, tokens, deps.http);
    throw new Error("Logged in, but the tokens could not be saved to the secure store; they were revoked. Try logging in again.");
  }
  if (previous && previous.accessToken !== tokens.accessToken) {
    await revokeIssued(config, endpoints, clientSecret, previous, deps.http);
  }
  await deps.onLoggedIn?.().catch(() => undefined);
  deps.log(`Logged in to ${config.siteUrl}`);
}

async function revokeIssued(
  config: WPConfig,
  endpoints: Endpoints,
  clientSecret: string | null,
  tokens: { accessToken: string; refreshToken?: string },
  http: HttpPost | undefined
): Promise<void> {
  if (!endpoints.revocation) return;
  try {
    await validateTarget(endpoints.revocation, config);
    const rdeps = { config, revocationUrl: endpoints.revocation, clientSecret, http };
    if (tokens.refreshToken) await revokeToken(rdeps, tokens.refreshToken, "refresh_token").catch(() => undefined);
    await revokeToken(rdeps, tokens.accessToken, "access_token").catch(() => undefined);
  } catch {
    // Best effort only.
  }
}
export const systemOpenBrowser = (url: string): Promise<void> =>
  new Promise((resolve, reject) => {
    execFile("open", [url], (err) => (err ? reject(new Error("open failed")) : resolve()));
  });

export interface LogoutDeps {
  log: (line: string) => void;
  http?: HttpPost;
  discover?: (config: WPConfig) => Promise<Endpoints>;
  /** Called first, before anything is revoked or cleared. */
  onLoggedOut?: () => Promise<void>;
}

/**
 * Revokes the stored refresh token then access token at the server, then always clears
 * the local entry. Returns true only when the server revoked everything it was given.
 * Never logs tokens.
 */
export async function runLogout({ config, store, deps }: { config: WPConfig; store: TokenStore; deps: LogoutDeps }): Promise<boolean> {
  if (config.authMethod !== "oauth") {
    throw new Error("Logout applies to WP_AUTH_METHOD=oauth only.");
  }
  await deps.onLoggedOut?.();
  let tokens;
  try {
    tokens = await store.load();
  } catch {
    // The marker is already written, so no login starts; the tokens may still be stored and unrevoked.
    await store.clear().catch(() => undefined);
    deps.log(
      `Logout of ${config.siteUrl} incomplete: the stored tokens could not be read from the macOS Keychain, so they were not revoked at the server` +
        ` and may still be stored. Unlock the Keychain and run the logout command from a terminal to finish: ${loginCommandFor("logout")}`
    );
    return false;
  }
  if (!tokens) {
    deps.log(`No stored login for ${config.siteUrl}; nothing to revoke.`);
    await store.clear();
    return true;
  }
  let revoked = false;
  let reason = "";
  try {
    const endpoints = await (deps.discover ?? ((c) => discoverEndpoints(c)))(config);
    if (!endpoints.revocation) {
      reason = "the server has no revocation endpoint";
    } else {
      const clientSecret = await store.loadClientSecret();
      const rdeps = { config, revocationUrl: endpoints.revocation, clientSecret, http: deps.http };
      let failed = false;
      if (tokens.refreshToken) {
        await revokeToken(rdeps, tokens.refreshToken, "refresh_token").catch(() => { failed = true; });
      }
      await revokeToken(rdeps, tokens.accessToken, "access_token").catch(() => { failed = true; });
      revoked = !failed;
      if (failed) reason = "the server did not accept the revocation request";
    }
  } catch {
    reason = "the revocation endpoint could not be reached";
  }
  let cleared = true;
  await store.clear().catch(() => { cleared = false; });
  if (!cleared) {
    deps.log(
      `Logout of ${config.siteUrl} incomplete: the stored tokens could NOT be removed locally from the macOS Keychain` +
        (revoked ? " (they were revoked at the server)." : `, and they were not revoked at the server (${reason}).`)
    );
    return false;
  }
  deps.log(
    revoked
      ? `Logged out of ${config.siteUrl}: tokens revoked at the server and removed locally.`
      : `Logged out of ${config.siteUrl}: tokens were removed locally only, because ${reason}.`
  );
  return revoked;
}
