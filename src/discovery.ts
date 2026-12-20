import axios from "axios";
import type { WPConfig } from "./config.js";
import { validateTarget } from "./security.js";

export interface Endpoints {
  authorize: string;
  token: string;
  revocation?: string;
}

/** Minimal axios-like GET used for discovery. Never follows redirects. */
export type HttpGet = (config: {
  method: "GET";
  url: string;
  headers: Record<string, string>;
  maxRedirects: 0;
  timeout: number;
  maxContentLength: number;
  validateStatus: () => boolean;
}) => Promise<{ status: number; data: any; headers: Record<string, any> }>;

export const defaultGet: HttpGet = (cfg) => axios(cfg);

export type DiscoveryConfig = Pick<
  WPConfig,
  "siteUrl" | "oauthAuthorizeUrl" | "oauthTokenUrl" | "oauthRevocationUrl" | "allowInsecureHttp" | "allowPrivateHosts" | "allowedHosts"
>;

export interface DiscoveryDeps {
  http?: HttpGet;
  /** Per-process cache; defaults to a module-level map. */
  cache?: Map<string, Promise<Endpoints>>;
}

const moduleCache = new Map<string, Promise<Endpoints>>();

/** Test helper: forget all cached discovery results. */
export function clearDiscoveryCache(): void {
  moduleCache.clear();
}

/** Path-suffixed RFC 8414 location of the IndieAuth plugin's metadata (issuer {origin}/wp-json/indieauth/1.0). */
const INDIEAUTH_WELLKNOWN = "/.well-known/oauth-authorization-server/wp-json/indieauth/1.0";

/** Per-request and overall limits so a slow site cannot block a tool call for minutes. */
const DISCOVERY_REQUEST_TIMEOUT_MS = 8000;
const DISCOVERY_TOTAL_MS = 20000;
class DiscoveryFailed extends Error {}

async function getJson(
  url: string,
  config: DiscoveryConfig,
  http: HttpGet,
  accept: string,
  deadline: number
): Promise<{ status: number; data: any; headers: Record<string, any> }> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new DiscoveryFailed("deadline exceeded");
  await validateTarget(url, config as WPConfig);
  try {
    return await http({
      method: "GET",
      url,
      headers: { Accept: accept },
      maxRedirects: 0,
      timeout: Math.min(DISCOVERY_REQUEST_TIMEOUT_MS, remaining),
      maxContentLength: 2 * 1024 * 1024,
      validateStatus: () => true,
    });
  } catch {
    throw new DiscoveryFailed("request failed");
  }
}

/** Extracts the indieauth-metadata target from Link header value(s). */
export function parseLinkMetadata(header: unknown): string | undefined {
  const values = Array.isArray(header) ? header.map(String) : typeof header === "string" ? [header] : [];
  for (const value of values) {
    for (const m of value.matchAll(/<([^>]*)>([^<]*)/g)) {
      const rel = /;\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))/i.exec(m[2]);
      const rels = (rel?.[1] ?? rel?.[2] ?? "").toLowerCase().split(/\s+/);
      if (rels.includes("indieauth-metadata")) return m[1];
    }
  }
  return undefined;
}

function sameOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

/** Validates a metadata document. Throws a plain Error (not DiscoveryFailed) on policy violations. */
function endpointsFromMetadata(data: any, origin: string): Endpoints | null {
  if (!data || typeof data !== "object") return null;
  if (typeof data.authorization_endpoint !== "string" || typeof data.token_endpoint !== "string") return null;
  const methods = data.code_challenge_methods_supported;
  if (!Array.isArray(methods) || !methods.includes("S256")) {
    throw new Error("The authorization server does not advertise PKCE S256 support; refusing to log in.");
  }
  const revocation = typeof data.revocation_endpoint === "string" ? data.revocation_endpoint : undefined;
  for (const [name, url] of [
    ["authorization", data.authorization_endpoint],
    ["token", data.token_endpoint],
    ["revocation", revocation],
  ] as const) {
    if (url !== undefined && !sameOrigin(url, origin)) {
      throw new Error(`The discovered ${name} endpoint is not on the WP_SITE_URL origin; refusing to use it.`);
    }
  }
  return { authorize: data.authorization_endpoint, token: data.token_endpoint, revocation };
}

async function fetchMetadata(url: string, origin: string, config: DiscoveryConfig, http: HttpGet, deadline: number): Promise<Endpoints | null> {
  if (!sameOrigin(url, origin)) return null;
  let res;
  try {
    res = await getJson(url, config, http, "application/json", deadline);
  } catch (e) {
    if (e instanceof DiscoveryFailed) return null;
    throw e;
  }
  if (res.status !== 200) return null;
  return endpointsFromMetadata(res.data, origin);
}

async function discover(config: DiscoveryConfig, http: HttpGet): Promise<Endpoints> {
  const deadline = Date.now() + DISCOVERY_TOTAL_MS;
  const origin = new URL(config.siteUrl).origin;
  let found: Endpoints | null = null;

  // 1. Link: <...>; rel="indieauth-metadata" on the site home page.
  try {
    const home = await getJson(config.siteUrl + "/", config, http, "text/html,*/*", deadline);
    if (home.status === 200) {
      const target = parseLinkMetadata(home.headers?.link ?? home.headers?.Link);
      if (target) {
        let abs: string | null = null;
        try {
          abs = new URL(target, config.siteUrl + "/").toString();
        } catch {
          // A malformed Link target counts as no Link metadata; try the well-known fallbacks.
        }
        if (abs) found = await fetchMetadata(abs, origin, config, http, deadline);
      }
    }
  } catch (e) {
    if (!(e instanceof DiscoveryFailed)) throw e;
  }

  // 2. RFC 8414 path-suffixed, 3. bare RFC 8414, 4. OIDC.
  const fallbacks = [INDIEAUTH_WELLKNOWN, "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"];
  for (const path of fallbacks) {
    if (found) break;
    found = await fetchMetadata(origin + path, origin, config, http, deadline);
  }

  if (!found) {
    throw new Error(
      "Could not discover the WordPress authorization server. Install the IndieAuth plugin, or set WP_OAUTH_AUTHORIZE_URL and WP_OAUTH_TOKEN_URL."
    );
  }
  return found;
}

/**
 * Resolves the authorize/token/revocation endpoints. Explicit config overrides win;
 * discovery runs unless authorize, token and revocation are all overridden; its result is cached per process.
 */
export async function discoverEndpoints(config: DiscoveryConfig, deps: DiscoveryDeps = {}): Promise<Endpoints> {
  const { authorize, token } = { authorize: config.oauthAuthorizeUrl, token: config.oauthTokenUrl };
  if (authorize && token && config.oauthRevocationUrl) {
    return { authorize, token, revocation: config.oauthRevocationUrl };
  }

  const cache = deps.cache ?? moduleCache;
  const key = config.siteUrl;
  let pending = cache.get(key);
  if (!pending) {
    pending = discover(config, deps.http ?? defaultGet);
    cache.set(key, pending);
    // Do not cache failures: a later call may succeed.
    pending.catch(() => cache.delete(key));
  }
  let found: Endpoints;
  try {
    found = await pending;
  } catch (e) {
    // With both main endpoints overridden, only revocation is missing; that is not fatal.
    if (authorize && token) return { authorize, token, revocation: config.oauthRevocationUrl };
    throw e;
  }
  return {
    authorize: authorize ?? found.authorize,
    token: token ?? found.token,
    revocation: config.oauthRevocationUrl ?? found.revocation,
  };
}
