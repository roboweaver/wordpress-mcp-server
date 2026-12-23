import { createServer } from "node:net";
import { loginCommandFor } from "./launch.js";
import type { WPConfig } from "./config.js";
import type { StoredTokens, TokenStore } from "./token-store.js";
import type { Endpoints, HttpGet } from "./discovery.js";
import type { HttpPost } from "./oauth.js";
import { PortBusyError } from "./oauth.js";
import { LoginSkipped, runLogin as defaultRunLogin, runLogout as defaultRunLogout, systemOpenBrowser, type LoginDeps } from "./login.js";
import { ClientDocumentError } from "./client-document.js";
import { logLine, logLocation } from "./logger.js";
import { clearLastLaunch, clearLoggedOut, defaultStateDir, isLoggedOut, loggedOutSince, markLoggedOut, readLastLaunch, writeLastLaunch } from "./login-state.js";
/** After this long past access-token expiry an IndieAuth refresh token (about 300 s lifetime) is certainly dead. */
export const STARTUP_REFRESH_GRACE_MS = 600_000;
export const COOLDOWN_MS = 120_000;
export const LAUNCH_WAIT_MS = 15_000;
/** An explicit login request skips the cooldown but not this minimum gap between launches (across processes). */
export const MIN_EXPLICIT_INTERVAL_MS = 10_000;
/**
 * Minimum gap between confirmation prompts shown by the login tool, counted from when a prompt is shown whatever
 * its outcome. One minute is long enough that a looping or prompt-injected model cannot turn Kiro's confirmation
 * question into a nuisance, and short enough that a user who dismissed it by accident can ask again.
 */
export const MIN_PROMPT_INTERVAL_MS = 60_000;
const EXPIRY_SKEW_MS = 60_000;
export type TokenAssessment = "valid" | "refreshable" | "dead";
/**
 * Pure decision: does this token set need a new browser login?
 * valid: access token usable. refreshable: a refresh may still work. dead: only a login helps.
 */
export function assessTokens(
  tokens: StoredTokens | null,
  now: number,
  opts: { hasEndpointOverrides: boolean }
): TokenAssessment {
  if (!tokens) return "dead";
  if (tokens.expiresAt === undefined || tokens.expiresAt - EXPIRY_SKEW_MS > now) return "valid";
  if (!tokens.refreshToken) return "dead";
  if (!opts.hasEndpointOverrides && now - tokens.expiresAt > STARTUP_REFRESH_GRACE_MS) return "dead";
  return "refreshable";
}
/** Throws unless the URL is safe to hand to the OS opener: same origin as the site, https (http only if allowed). */
export function validateOpenUrl(url: string, config: Pick<WPConfig, "siteUrl" | "allowInsecureHttp">): void {
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(url)) throw new Error("Refusing to open a URL with whitespace or control characters.");
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error("Refusing to open an invalid URL.");
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && config.allowInsecureHttp)) {
    throw new Error("Refusing to open a URL that is not https.");
  }
  if (u.origin !== new URL(config.siteUrl).origin) throw new Error("Refusing to open a URL outside the WordPress site origin.");
}
/** Opens the URL with the macOS opener unless this looks like a remote (SSH) session. */
export async function guiOpenBrowser(
  url: string,
  config: Pick<WPConfig, "siteUrl" | "allowInsecureHttp">,
  env: Record<string, string | undefined> = process.env,
  opener: (url: string) => Promise<void> = systemOpenBrowser
): Promise<void> {
  validateOpenUrl(url, config);
  if (env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY) throw new Error("No GUI available (SSH session).");
  await opener(url);
}
export type AutoLoginStatus =
  | "opened"
  | "starting"
  | "pending-elsewhere"
  | "cooldown"
  | "no-browser"
  | "valid"
  | "failed"
  | "disabled"
  | "unsupported"
  | "logged-in"
  | "declined"
  | "logged-out"
  | "confirming";
export interface AutoLoginResult {
  status: AutoLoginStatus;
  /** Text for the tool reply on the statuses that mean "a login is pending". Never contains a URL. */
  message?: string;
}
export const PENDING_STATUSES: readonly AutoLoginStatus[] = ["opened", "starting", "pending-elsewhere", "cooldown", "no-browser", "valid", "confirming"];
/** Statuses where no login was started and the message explains why. */
export const BLOCKED_STATUSES: readonly AutoLoginStatus[] = ["disabled", "unsupported", "logged-out", "declined", "failed"];
function loginCommand(): string {
  return loginCommandFor("login");
}
/** Reply when the client cannot show a confirmation, so the login tool fails closed. Contains no URL. */
export function unconfirmableMessage(): string {
  return (
    "The WordPress login was not started: this action needs the user's confirmation and the MCP client cannot ask for it. " +
    `Do not retry. Tell the user to sign in themselves by running: ${loginCommand()}`
  );
}
function messageFor(status: AutoLoginStatus): string | undefined {
  switch (status) {
    case "opened":
      return "A WordPress login page was opened in your browser. Approve it, then retry this request.";
    case "starting":
      return "A WordPress login is being started. If a login page opens in your browser, approve it, then retry this request shortly.";
    case "pending-elsewhere":
      return "Another WordPress login is already in progress (started by another session). Approve it, then retry this request.";
    case "cooldown":
      return `A WordPress login was started a moment ago. Approve it and retry this request, or run: ${loginCommand()}`;
    case "no-browser":
      return `A WordPress login is waiting, but no browser could be opened from this session. Run in a terminal: ${loginCommand()}`;
    case "confirming":
      return "A WordPress login request is waiting for the user to confirm it, so no login page has been opened yet. Do not call login again; if the user accepts, a login page opens. Approve it, then retry this request.";
    case "valid":
      return "You are logged in to WordPress now. Retry this request.";
    case "logged-out":
      return (
        "The user logged out of this WordPress site, so no login page is opened now. " +
        "The login page opens by itself the next time the MCP server reconnects or restarts. " +
        "Do not call the login tool to undo that. Ask the user whether they want to sign in again; " +
        `they can run: ${loginCommand()}`
      );
    case "disabled":
      return (
        "The user turned automatic WordPress login off (WP_OAUTH_AUTO_LOGIN=false), so no login page was opened. " +
        "Do not call the login tool to work around that. Ask the user whether they want to sign in; " +
        `they can run: ${loginCommand()}`
      );
    case "unsupported":
      return `Automatic WordPress login only works on macOS, so no login page was opened. Run in a terminal: ${loginCommand()}`;
    case "declined":
      return "The user did not confirm the WordPress login, so no login page was opened. Stop calling the login tool until the user asks you to log in.";
    case "failed":
      return `The WordPress login could not be started (see ${logLocation()}). Try the login tool again, or run: ${loginCommand()}`;
    default:
      return undefined;
  }
}
export interface AutoLoginDeps {
  config: WPConfig;
  store: TokenStore;
  runLogin?: typeof defaultRunLogin;
  openBrowser?: (url: string) => Promise<void>;
  discover?: (config: WPConfig) => Promise<Endpoints>;
  http?: HttpPost;
  /** GET for the client document check at login (tests inject it). */
  httpGet?: HttpGet;
  /** Directory for the cooldown and logged-out markers. */
  stateDir?: string;
  cooldownMs?: number;
  launchWaitMs?: number;
  listenerTimeoutMs?: number;
  log?: (line: string) => void;
  /** Called after this process stored new tokens from a login. */
  onLoggedIn?: () => void;
  platform?: string;
  env?: Record<string, string | undefined>;
  now?: () => number;
  /** Fallback used only when the browser could not be opened during a tool call. Must bound its own duration. */
  elicit?: (url: string) => Promise<void>;
  /**
   * True when the server rejected the stored credentials (a 401 on the access token or a revoked refresh token) even
   * though they look usable locally. Lets the login tool start a login without `force`.
   */
  loginRequired?: () => Promise<boolean>;
  /**
   * Asked before the login tool overrides a logout or WP_OAUTH_AUTO_LOGIN=false, or logs in again with `force`. Resolves true to proceed,
   * false when the user declined, "unavailable" when the client cannot ask (fails closed). Must bound its own duration.
   */
  confirmOverride?: (kind: ConfirmKind) => Promise<boolean | "unavailable">;
  /** Called after the logout tool removed the stored tokens, so cached tokens are dropped at once. */
  onLoggedOut?: () => void;
  /** Replaces the logout routine (tests inject it). */
  runLogout?: typeof defaultRunLogout;
}
/** override: login after a logout or opt-out. force: login again while logged in. switch: sign in as another user. logout: the logout tool. */
export type ConfirmKind = "override" | "force" | "switch" | "logout";
/** True when something already listens on the loopback port (a login in another process). Binds and releases at once. */
function portInUse(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = createServer();
    probe.once("error", (e: NodeJS.ErrnoException) => resolve(e.code === "EADDRINUSE"));
    probe.listen(port, "127.0.0.1", () => probe.close(() => resolve(false)));
  });
}
class Skip extends LoginSkipped {
  constructor(readonly reason: "cooldown" | "valid") {
    super(`Login skipped: ${reason}`);
  }
}
export class AutoLoginManager {
  private readonly stateDir: string;
  private readonly cooldownMs: number;
  private readonly launchWaitMs: number;
  private readonly log: (line: string) => void;
  private readonly now: () => number;
  private lastAttemptAt: number | null = null;
  /** When the login tool last showed a confirmation prompt, whatever the outcome. */
  private lastPromptAt: number | null = null;
  private lastLogoutPromptAt: number | null = null;
  private pending: { status: AutoLoginStatus } | null = null;
  private abort: AbortController | null = null;
  /** In-process single-flight guard: set synchronously before the first await of a login attempt. */
  private busy = false;
  /** True only while confirmOverride is awaiting the user. */
  private confirming = false;
  constructor(private readonly deps: AutoLoginDeps) {
    this.stateDir = deps.stateDir ?? defaultStateDir();
    this.cooldownMs = deps.cooldownMs ?? COOLDOWN_MS;
    this.launchWaitMs = deps.launchWaitMs ?? LAUNCH_WAIT_MS;
    this.log = deps.log ?? ((l) => logLine(l));
    this.now = deps.now ?? Date.now;
  }
  private get hasEndpointOverrides(): boolean {
    const c = this.deps.config;
    return !!(c.oauthAuthorizeUrl || c.oauthTokenUrl || c.oauthRevocationUrl);
  }
  private result(status: AutoLoginStatus): AutoLoginResult {
    return { status, message: messageFor(status) };
  }
  private async loadTokens(): Promise<StoredTokens | null> {
    try {
      return await this.deps.store.load();
    } catch {
      return null;
    }
  }
  private isDarwin(): boolean {
    return (this.deps.platform ?? process.platform) === "darwin";
  }
  /** Gates shared by both triggers. Returns a result when auto login must not run. */
  private async gate(opts: { ignoreLoggedOut?: boolean } = {}): Promise<AutoLoginResult | null> {
    const { config } = this.deps;
    if (config.authMethod !== "oauth") return { status: "disabled" };
    if (!config.oauthAutoLogin) return this.result("disabled");
    if (!this.isDarwin()) return this.result("unsupported");
    if (!opts.ignoreLoggedOut && (await isLoggedOut(config.siteUrl, this.stateDir))) return this.result("logged-out");
    return null;
  }
  /**
   * Startup trigger (Reconnect). Reads only the local store: no network and no discovery unless a login is launched.
   * Returns null when no login is needed.
   */
  async onStartup(): Promise<AutoLoginResult | null> {
    const { config } = this.deps;
    // The logged-out marker means "explicit logout and no process has started since": a start consumes it, once,
    // and then opens a fresh sign-in (switch user) so the browser's old WordPress session is not reused silently.
    // Disabled and unsupported setups keep the marker.
    const blocked = await this.gate({ ignoreLoggedOut: true });
    if (blocked) return blocked;
    const afterLogout = await isLoggedOut(config.siteUrl, this.stateDir);
    if (afterLogout) await clearLoggedOut(config.siteUrl, this.stateDir);
    const tokens = await this.loadTokens();
    if (assessTokens(tokens, this.now(), { hasEndpointOverrides: this.hasEndpointOverrides }) !== "dead") return null;
    return this.requestLogin("startup", { switchUser: afterLogout, ignoreLoggedOut: afterLogout });
  }
  /** Status for a call that hit the busy guard with no launch pending: confirming only while a confirmation is outstanding. */
  private busyStatus(): AutoLoginStatus {
    return this.confirming ? "confirming" : "starting";
  }
  /** Starts a login in the background and waits only for the launch decision (capped at launchWaitMs). */
  async requestLogin(
    reason: "startup" | "tool",
    opts: { switchUser?: boolean; ignoreLoggedOut?: boolean } = {}
  ): Promise<AutoLoginResult> {
    // A real in-flight login or confirmation is reported as such. Otherwise the cheap gate runs before the busy guard,
    // so a blocked login is reported as blocked, not as "being started" by a parallel call that is only checking the gate.
    if (this.pending || this.confirming) return this.result(this.pending?.status ?? this.busyStatus());
    const blocked = await this.gate({ ignoreLoggedOut: opts.ignoreLoggedOut });
    if (blocked) return blocked;
    // State may have changed while the gate awaited, so re-read it through a widened type.
    const racing = this.pending as { status: AutoLoginStatus } | null;
    if (this.busy || racing) return this.result(racing?.status ?? this.busyStatus());
    this.busy = true;
    try {
      const now = this.now();
      if (this.lastAttemptAt !== null && now - this.lastAttemptAt < this.cooldownMs) return this.result("cooldown");
      this.lastAttemptAt = now;
      const trigger = await this.loadTokens();
      return await this.launch(reason, trigger?.accessToken, this.cooldownMs, opts.switchUser === true);
    } finally {
      this.busy = false;
    }
  }
  /**
   * Explicit user request (the login tool). Ignores the logged-out marker, the cooldown and WP_OAUTH_AUTO_LOGIN
   * (calling it is consent), but keeps the single-flight port guard and a short minimum interval between launches.
   * Returns within launchWaitMs and never waits for the user: when a confirmation is still outstanding at that point
   * it replies "confirming" and the confirmation and launch continue in the background.
   */
  async loginNow(opts: { force?: boolean; switchUser?: boolean } = {}): Promise<AutoLoginResult> {
    const { config } = this.deps;
    if (config.authMethod !== "oauth") {
      return { status: "disabled", message: "Login applies to WP_AUTH_METHOD=oauth only; this server uses an application password." };
    }
    if (!this.isDarwin()) return this.result("unsupported");
    if (this.busy || this.pending) return this.result(this.pending?.status ?? this.busyStatus());
    this.busy = true;
    const run = this.loginNowGuarded(opts).finally(() => { this.busy = false; });
    let timer: NodeJS.Timeout | undefined;
    const capped = new Promise<AutoLoginResult>((r) => { timer = setTimeout(() => r(this.result(this.busyStatus())), this.launchWaitMs); });
    // If the cap wins, a later failure of the background run is logged instead of becoming an unhandled rejection.
    run.catch((e: unknown) => this.log(`Login did not start: ${e instanceof Error ? e.message : "unknown error"}`));
    try {
      return await Promise.race([run, capped]);
    } finally {
      clearTimeout(timer);
    }
  }
  private async loginNowGuarded(opts: { force?: boolean; switchUser?: boolean }): Promise<AutoLoginResult> {
    const { config } = this.deps;
    const tokens = await this.loadTokens();
    const loggedIn =
      assessTokens(tokens, this.now(), { hasEndpointOverrides: this.hasEndpointOverrides }) !== "dead" &&
      !(await this.serverRejectedTokens());
    if (loggedIn && !opts.force && !opts.switchUser) {
      return {
        status: "logged-in",
        message: "Already logged in to WordPress, so no login page was opened. Set force to true only if the user wants to log in again.",
      };
    }
    // The tool may override the user's logout or the auto-login opt-out; ask first when the client can be asked.
    const overrides = !config.oauthAutoLogin || (await isLoggedOut(config.siteUrl, this.stateDir));
    // `force` and `switchUser` are model-supplied, so they need the same confirmation; the minimum interval is checked first so a
    // prompt-injected caller cannot also spam confirmation prompts.
    if ((overrides || opts.switchUser || (opts.force && loggedIn)) && this.deps.confirmOverride) {
      const early = this.now();
      if (this.lastAttemptAt !== null && early - this.lastAttemptAt < MIN_EXPLICIT_INTERVAL_MS) return this.result("cooldown");
      if (this.lastPromptAt !== null && early - this.lastPromptAt < MIN_PROMPT_INTERVAL_MS) {
        this.log(`Login confirmation not shown again: last prompt was ${Math.round((early - this.lastPromptAt) / 1000)}s ago (minimum ${MIN_PROMPT_INTERVAL_MS / 1000}s).`);
        return {
          status: "declined",
          message: "The WordPress login was not started and the user was not asked again, because a confirmation was shown a moment ago. Stop calling the login tool until the user asks you to log in.",
        };
      }
      this.lastPromptAt = early;
      let ok: boolean | "unavailable" = false;
      this.confirming = true;
      try {
        ok = await this.deps.confirmOverride(opts.switchUser ? "switch" : overrides ? "override" : "force");
      } catch {
        ok = false;
      } finally {
        this.confirming = false;
      }
      if (ok === "unavailable") {
        this.log("Login confirmation unavailable: the client cannot ask the user.");
        return { status: "declined", message: unconfirmableMessage() };
      }
      if (!ok) {
        this.log("Login confirmation declined or cancelled.");
        return this.result("declined");
      }
    }
    const now = this.now();
    if (this.lastAttemptAt !== null && now - this.lastAttemptAt < MIN_EXPLICIT_INTERVAL_MS) return this.result("cooldown");
    this.lastAttemptAt = now;
    return this.launch("explicit", tokens?.accessToken, MIN_EXPLICIT_INTERVAL_MS, opts.switchUser === true);
  }
  private async serverRejectedTokens(): Promise<boolean> {
    try {
      return (await this.deps.loginRequired?.()) === true;
    } catch {
      return false;
    }
  }
  cancel(): void {
    this.abort?.abort();
  }
  /**
   * The logout tool: same semantics as the logout subcommand (revoke at the server, clear the Keychain item, leave
   * the logged-out marker), plus cancelling a pending login, clearing the launch record so the next start is not held
   * back by the cooldown, and dropping cached tokens. Asks first when the client can; proceeds when it cannot,
   * because logging out only reduces access. Never logs token values.
   */
  async logoutNow(): Promise<string> {
    const { config, store } = this.deps;
    if (config.authMethod !== "oauth") return "Logout applies to WP_AUTH_METHOD=oauth only; this server uses an application password.";
    if (this.deps.confirmOverride) {
      const early = this.now();
      if (this.lastLogoutPromptAt !== null && early - this.lastLogoutPromptAt < MIN_PROMPT_INTERVAL_MS) {
        this.log(`Logout confirmation not shown again: last prompt was ${Math.round((early - this.lastLogoutPromptAt) / 1000)}s ago (minimum ${MIN_PROMPT_INTERVAL_MS / 1000}s).`);
        return "The user was not asked again and nothing was changed, because a logout confirmation was shown a moment ago. Do not call logout again unless the user asks you to.";
      }
      this.lastLogoutPromptAt = early;
      let ok: boolean | "unavailable" = false;
      this.confirming = true;
      try {
        ok = await this.deps.confirmOverride("logout");
      } catch {
        ok = false;
      } finally {
        this.confirming = false;
      }
      if (ok === false) {
        this.log("Logout declined or cancelled.");
        return "The user did not confirm the logout, so nothing was changed. Do not call logout again unless the user asks you to.";
      }
    }
    this.cancel();
    const lines: string[] = [];
    let revoked = false;
    try {
      revoked = await (this.deps.runLogout ?? defaultRunLogout)({
        config,
        store,
        deps: {
          log: (l) => { lines.push(l); this.log(l); },
          http: this.deps.http,
          discover: this.deps.discover,
          onLoggedOut: async () => {
            await markLoggedOut(config.siteUrl, this.stateDir);
            await clearLastLaunch(config.siteUrl, this.stateDir);
          },
        },
      });
    } finally {
      this.deps.onLoggedOut?.();
    }
    if (!revoked && lines.some((l) => l.includes("could not be read"))) return lines[lines.length - 1];
    const outcome = lines[lines.length - 1] ?? (revoked ? "Logged out." : "Logout incomplete.");
    return `${outcome} The login page opens by itself the next time the MCP server reconnects or restarts.`;
  }
  private launch(
    reason: "startup" | "tool" | "explicit",
    triggerAccessToken: string | undefined,
    minIntervalMs: number,
    switchUser = false
  ): Promise<AutoLoginResult> {
    const { config, store } = this.deps;
    const ac = new AbortController();
    this.abort = ac;
    const attempt: { status: AutoLoginStatus } = { status: "starting" };
    this.pending = attempt;
    let settleLaunch!: (s: AutoLoginStatus) => void;
    const launched = new Promise<AutoLoginStatus>((r) => { settleLaunch = r; });
    const decide = (s: AutoLoginStatus) => {
      if (attempt.status === "starting") attempt.status = s;
      settleLaunch(s);
    };
    const open = this.deps.openBrowser ?? ((url: string) => guiOpenBrowser(url, config, this.deps.env ?? process.env));
    const skipCheck = async (early = false): Promise<void> => {
      const current = await this.loadTokens();
      if (
        current && current.accessToken !== triggerAccessToken &&
        assessTokens(current, this.now(), { hasEndpointOverrides: this.hasEndpointOverrides }) === "valid"
      ) {
        throw new Skip("valid");
      }
      const last = await readLastLaunch(config.siteUrl, this.stateDir);
      if (last !== null && this.now() - last < minIntervalMs) {
        // Before the port is bound, a marker may belong to a login another process is still running: report that.
        if (early && (await portInUse(config.oauthRedirectPort))) throw new PortBusyError(config.oauthRedirectPort);
        throw new Skip("cooldown");
      }
    };
    const loginDeps: LoginDeps = {
      log: this.log,
      env: this.deps.env ?? process.env,
      noBrowser: false,
      http: this.deps.http,
      httpGet: this.deps.httpGet,
      discover: this.deps.discover,
      timeoutMs: this.deps.listenerTimeoutMs,
      signal: ac.signal,
      switchUser,
      // Early read-only pass so a skipped attempt makes no request; repeated under the port, where the marker is written.
      precheck: () => skipCheck(true),
      // A logout in any process after this login began means its tokens must not be stored.
      loggedOutSince: (startedAt) => loggedOutSince(config.siteUrl, startedAt, this.stateDir),
      beforeLaunch: async () => {
        // Runs while this process holds the loopback port, so the checks and the marker write cannot race.
        await skipCheck();
        await writeLastLaunch(config.siteUrl, this.now(), this.stateDir);
      },
      openBrowser: async (url) => {
        try {
          await open(url);
          decide("opened");
        } catch {
          decide("no-browser");
          this.log("Could not open a browser automatically; run the login command.");
          if (reason !== "startup" && this.deps.elicit) await this.deps.elicit(url).catch(() => undefined);
        }
      },
      onLoggedIn: async () => {
        this.deps.onLoggedIn?.();
        await clearLoggedOut(config.siteUrl, this.stateDir);
      },
    };
    (this.deps.runLogin ?? defaultRunLogin)({ config, store, deps: loginDeps }).then(
      () => decide("opened"),
      (e: unknown) => {
        // Nothing was launched here, so this attempt must not extend the cooldown.
        if (e instanceof PortBusyError) {
          this.lastAttemptAt = null;
          decide("pending-elsewhere");
        } else if (e instanceof Skip) {
          this.lastAttemptAt = null;
          decide(e.reason === "cooldown" ? "cooldown" : "valid");
        } else {
          // A client document mismatch happens before any marker is written and nothing was launched.
          if (e instanceof ClientDocumentError) this.lastAttemptAt = null;
          decide("failed");
          if (!(e instanceof Error && e.message === "Login cancelled.")) {
            this.log(`Automatic WordPress login did not complete: ${e instanceof Error ? e.message : "unknown error"}`);
          }
        }
      }
    ).finally(() => {
      if (this.pending === attempt) this.pending = null;
      if (this.abort === ac) this.abort = null;
    });
    let timer: NodeJS.Timeout | undefined;
    const capped = new Promise<AutoLoginStatus>((r) => { timer = setTimeout(() => r("starting"), this.launchWaitMs); });
    return Promise.race([launched, capped]).then((s) => {
      clearTimeout(timer);
      return this.result(s);
    });
  }
}

const loginToolFailed = () => `The WordPress login could not be started. See ${logLocation()}.`;
/** Body of the login tool. Logs a sanitized line (message only, never tokens, codes or URLs) when the login fails to start. */
export async function runLoginTool(
  manager: Pick<AutoLoginManager, "loginNow">,
  force: boolean,
  logErr: (...args: unknown[]) => void = logLine,
  switchUser = false
): Promise<string> {
  try {
    const r = await manager.loginNow({ force, switchUser });
    return r.message ?? loginToolFailed();
  } catch (e) {
    logErr("Login tool failed:", e instanceof Error ? e.message : "unknown error");
    return loginToolFailed();
  }
}

const loginToolFailedLogout = () =>
  `The WordPress logout failed or is incomplete. See ${logLocation()}. Ask the user to run the logout command from a terminal to finish: ${loginCommandFor("logout")}`;
/** Body of the logout tool. Logs a sanitized line (message only, never tokens) when the logout throws. */
export async function runLogoutTool(
  manager: Pick<AutoLoginManager, "logoutNow">,
  logErr: (...args: unknown[]) => void = logLine
): Promise<string> {
  try {
    return await manager.logoutNow();
  } catch (e) {
    logErr("Logout tool failed:", e instanceof Error ? e.message : "unknown error");
    return loginToolFailedLogout();
  }
}
export interface ConfirmDeps {
  /** The elicitation capability the client declared at initialize, if any. */
  capability: () => { form?: object; url?: object } | undefined;
  /** Shows a form confirmation; resolves the user's action. Rejects on timeout or transport error. */
  ask: (kind: ConfirmKind) => Promise<{ action: string }>;
  env?: Record<string, string | undefined>;
  log?: (line: string) => void;
}
/**
 * Confirmation for the login tool overriding a logout, WP_OAUTH_AUTO_LOGIN=false or an existing login (`force`).
 * Fails closed: a client that does not declare form elicitation (none, or url-only) gets "unavailable" and no login
 * opens, unless WP_MCP_LOGIN_NO_CONFIRM=true is set. Logs the outcome (no URLs, no secrets).
 */
export async function confirmWithClient(d: ConfirmDeps, kind: ConfirmKind): Promise<boolean | "unavailable"> {
  const log = d.log ?? ((l: string) => logLine(l));
  const env = d.env ?? process.env;
  const e = d.capability();
  if (!e || e.form === undefined) {
    // An empty capability object ({}) means form support by the MCP convention; url-only does not.
    if (e && Object.keys(e).length === 0) {
      // fall through to ask
    } else if (env.WP_MCP_LOGIN_NO_CONFIRM?.trim().toLowerCase() === "true") {
      log(`Login confirmation (${kind}): skipped, client cannot ask and WP_MCP_LOGIN_NO_CONFIRM=true`);
      return true;
    } else {
      log(`Login confirmation (${kind}): unavailable, client does not declare form elicitation; login blocked`);
      return "unavailable";
    }
  }
  log(`Login confirmation (${kind}): asked`);
  try {
    const r = await d.ask(kind);
    const outcome = r.action === "accept" ? "accepted" : r.action === "decline" ? "declined" : "cancelled";
    log(`Login confirmation (${kind}): ${outcome}`);
    return r.action === "accept";
  } catch (err) {
    const m = err instanceof Error ? err.message : "";
    log(`Login confirmation (${kind}): ${/time.?d? ?out/i.test(m) ? "timed out" : "failed"}`);
    return false;
  }
}
