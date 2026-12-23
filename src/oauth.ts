import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import axios from "axios";
import type { WPConfig } from "./config.js";
import { validateTarget } from "./security.js";

export interface Pkce {
  verifier: string;
  challenge: string;
}

export interface TokenResult {
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
}

/** A token/revocation endpoint answered with an HTTP error. Carries only the status and a safe error code. */
export class EndpointError extends Error {
  constructor(message: string, readonly status: number, readonly code?: string) {
    super(message);
    this.name = "EndpointError";
  }
}
/** Minimal axios-like client used for token requests. */
export type HttpPost = (config: {
  method: "POST";
  url: string;
  data: string;
  headers: Record<string, string>;
  maxRedirects: 0;
  timeout: number;
  maxContentLength: number;
  maxBodyLength: number;
}) => Promise<{ status: number; data: any }>;

/** Cap on token/refresh/revocation request and response bodies (1 MiB). */
export const MAX_TOKEN_RESPONSE_BYTES = 1_048_576;
export const defaultHttp: HttpPost = (cfg) => axios(cfg);

const b64url = (buf: Buffer): string => buf.toString("base64url");

export function challengeFor(verifier: string): string {
  return b64url(createHash("sha256").update(verifier, "ascii").digest());
}

export function generatePkce(): Pkce {
  const verifier = b64url(randomBytes(48));
  return { verifier, challenge: challengeFor(verifier) };
}

export function generateState(): string {
  return b64url(randomBytes(24));
}

export function redirectUri(config: Pick<WPConfig, "oauthRedirectPort">): string {
  return `http://127.0.0.1:${config.oauthRedirectPort}/callback`;
}

export function buildAuthorizeUrl(
  config: Pick<WPConfig, "oauthClientId" | "oauthRedirectPort" | "oauthScope">,
  authorizeUrl: string,
  state: string,
  challenge: string
): string {
  const url = new URL(authorizeUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.oauthClientId ?? "");
  url.searchParams.set("redirect_uri", redirectUri(config));
  url.searchParams.set("state", state);
  if (config.oauthScope) url.searchParams.set("scope", config.oauthScope);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/**
 * URL that signs the browser out of WordPress and then continues to the authorize URL, so a different user can
 * sign in. IndieAuth ignores prompt=login and max_age, so they are not sent. Without a nonce, WordPress shows its
 * "Do you really want to log out?" page and keeps redirect_to; confirming it fires wp_logout, which revokes the
 * previous user's tokens. The URL stays on the site origin.
 */
export function buildSwitchUserUrl(siteUrl: string, authorizeUrl: string): string {
  const base = new URL(siteUrl);
  if (!base.pathname.endsWith("/")) base.pathname += "/";
  const url = new URL("wp-login.php", base);
  url.searchParams.set("action", "logout");
  url.searchParams.set("redirect_to", authorizeUrl);
  return url.toString();
}

export function parseTokenResponse(data: unknown, now: number = Date.now()): TokenResult {
  const d = data as Record<string, unknown> | null;
  if (!d || typeof d !== "object" || typeof d.access_token !== "string" || d.access_token.length === 0) {
    throw new Error("Token response was not valid (no access_token).");
  }
  if (typeof d.token_type !== "string" || d.token_type.toLowerCase() !== "bearer") {
    throw new Error("Token response was not valid (token_type is not bearer).");
  }
  const result: TokenResult = { accessToken: d.access_token };
  if (typeof d.refresh_token === "string" && d.refresh_token.length > 0) result.refreshToken = d.refresh_token;
  const exp = typeof d.expires_in === "string" && /^\d+$/.test(d.expires_in) ? Number(d.expires_in) : d.expires_in;
  if (typeof exp === "number" && Number.isFinite(exp) && exp > 0) result.expiresAt = now + exp * 1000;
  return result;
}

export interface TokenRequestDeps {
  config: WPConfig;
  /** Resolved token endpoint (from discovery or override). */
  tokenUrl: string;
  /** Optional: the IndieAuth flow uses a public client and sends none. */
  clientSecret?: string | null;
  http?: HttpPost;
  now?: () => number;
}

/** POSTs a form without following redirects; errors carry only a status and a safe error code. */
async function postForm(
  what: string,
  deps: { config: WPConfig; http?: HttpPost },
  url: string,
  params: Record<string, string>,
  clientSecret?: string | null
): Promise<{ status: number; data: any }> {
  const { config, http: client = defaultHttp } = deps;
  await validateTarget(url, config);
  const body = new URLSearchParams({
    ...params,
    client_id: config.oauthClientId ?? "",
    ...(clientSecret ? { client_secret: clientSecret } : {}),
  }).toString();
  let res: { status: number; data: any };
  try {
    res = await client({
      method: "POST",
      url,
      data: body,
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      maxRedirects: 0,
      timeout: 30000,
      maxContentLength: MAX_TOKEN_RESPONSE_BYTES,
      maxBodyLength: MAX_TOKEN_RESPONSE_BYTES,
    });
  } catch (error) {
    if (axios.isAxiosError(error) && error.response) {
      const raw = (error.response.data as any)?.error;
      const code = typeof raw === "string" && /^[a-z_]{1,40}$/.test(raw) ? raw : undefined;
      throw new EndpointError(`${what} failed (status ${error.response.status}${code ? `, ${code}` : ""})`, error.response.status, code);
    }
    throw new Error(`${what} failed: no response received from the WordPress site.`);
  }
  if (res.status < 200 || res.status >= 300) {
    throw new EndpointError(`${what} failed (status ${res.status})`, res.status);
  }
  return res;
}

async function tokenRequest(deps: TokenRequestDeps, params: Record<string, string>): Promise<TokenResult> {
  const res = await postForm("Token request", deps, deps.tokenUrl, params, deps.clientSecret);
  return parseTokenResponse(res.data, (deps.now ?? Date.now)());
}

/** RFC 7009 token revocation. No retry; the caller decides what a failure means. */
export async function revokeToken(
  deps: { config: WPConfig; revocationUrl: string; clientSecret?: string | null; http?: HttpPost },
  token: string,
  hint: "access_token" | "refresh_token"
): Promise<void> {
  await postForm("Token revocation", deps, deps.revocationUrl, { token, token_type_hint: hint }, deps.clientSecret);
}

export function exchangeCode(
  deps: TokenRequestDeps,
  code: string,
  verifier: string
): Promise<TokenResult> {
  return tokenRequest(deps, {
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri(deps.config),
    code_verifier: verifier,
  });
}

export function refreshTokens(deps: TokenRequestDeps, refreshToken: string): Promise<TokenResult> {
  return tokenRequest(deps, { grant_type: "refresh_token", refresh_token: refreshToken });
}

export interface LoopbackOptions {
  port: number;
  state: string;
  /** Called once the listener is bound, e.g. to open the browser. */
  onListening?: () => void | Promise<void>;
  timeoutMs?: number;
  /** Aborting closes the listener and rejects with "Login cancelled.". */
  signal?: AbortSignal;
}
/** The loopback port is already bound (another login may be in progress). */
export class PortBusyError extends Error {
  constructor(port: number) {
    super(`Port ${port} is busy: another login may be in progress or the port is in use.`);
    this.name = "PortBusyError";
  }
}

const PAGE = "<!doctype html><meta charset=utf-8><title>WordPress MCP</title><p>You can close this tab and return to the terminal.</p>";

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** One-shot 127.0.0.1 listener. Resolves with the authorization code. */
export function runLoopbackLogin(opts: LoopbackOptions): Promise<string> {
  const timeoutMs = opts.timeoutMs ?? 5 * 60 * 1000;
  return new Promise<string>((resolve, reject) => {
    if (opts.signal?.aborted) {
      reject(new Error("Login cancelled."));
      return;
    }
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    const server = http.createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      if (req.method !== "GET" || u.pathname !== "/callback") {
        res.writeHead(404).end();
        return;
      }
      const state = u.searchParams.get("state") ?? "";
      const error = u.searchParams.get("error");
      const code = u.searchParams.get("code");
      if (!safeEqual(state, opts.state)) {
        // Ignore stray or forged requests; keep waiting for the real callback until the timeout.
        res.writeHead(400, { "Content-Type": "text/plain" }).end("Invalid state.");
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(PAGE);
      if (error) finish(new Error("Authorization was denied or failed at WordPress."));
      else if (!code) finish(new Error("The callback did not include an authorization code."));
      else finish(undefined, code);
    });
    function finish(err?: Error, code?: string) {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
      server.close();
      server.closeAllConnections?.();
      if (err) reject(err);
      else resolve(code as string);
    }
    const onAbort = () => finish(new Error("Login cancelled."));
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    server.on("error", (e: NodeJS.ErrnoException) => {
      if (e.code === "EADDRINUSE") {
        finish(new PortBusyError(opts.port));
      } else {
        finish(new Error("Could not start the local login listener."));
      }
    });
    server.listen(opts.port, "127.0.0.1", () => {
      timer = setTimeout(() => finish(new Error("Login timed out waiting for the browser callback.")), timeoutMs);
      Promise.resolve(opts.onListening?.()).catch((e) => finish(e instanceof Error ? e : new Error("Login failed.")));
    });
  });
}
