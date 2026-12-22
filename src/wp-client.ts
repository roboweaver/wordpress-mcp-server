import axios from "axios";
import type { WPConfig } from "./config.js";
import type { AuthProvider } from "./auth.js";
import { LoginRequiredError } from "./auth.js";
import { validateTarget } from "./security.js";

export interface WPRequestOptions {
  endpoint: string;
  method?: "GET" | "POST" | "PUT" | "DELETE";
  data?: any;
  params?: any;
}

export type HttpClient = (config: {
  method: string;
  url: string;
  headers: Record<string, string>;
  data: any;
  params: any;
  timeout?: number;
  maxContentLength?: number;
}) => Promise<{ data: any; headers?: Record<string, unknown> }>;

/**
 * A WordPress REST failure with only sanitized fields (status, short error code, first endpoint segment).
 * `hidden` marks a 200 response with an empty list although X-WP-Total says items exist: WordPress drops items
 * the current token may not read (for example users with context=edit when the scope lacks edit_users).
 */
export class WPApiError extends Error {
  constructor(
    message: string,
    readonly status: number | undefined,
    readonly code: string | undefined,
    readonly endpoint: string,
    readonly hidden = false
  ) {
    super(message);
    this.name = "WPApiError";
  }
  /** 401/403, or items hidden by permissions. */
  get isPermissionDenied(): boolean {
    return this.hidden || this.status === 401 || this.status === 403;
  }
}

export interface RequesterDeps {
  config: WPConfig;
  auth: AuthProvider;
  /** Defaults to an axios instance with maxRedirects: 0. */
  http?: HttpClient;
  validate?: (url: string, config: WPConfig) => Promise<void>;
}

const MAX_UPSTREAM_MESSAGE_LENGTH = 200;
const REQUEST_TIMEOUT_MS = 30000;
const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;

/**
 * Builds the WordPress REST requester. The Authorization header is obtained from the
 * AuthProvider per request (never an axios default), so credentials only go to targets
 * that passed validateTarget. A 401 triggers at most one retry.
 */
export function createWPRequester(deps: RequesterDeps) {
  const { config, auth } = deps;
  const http: HttpClient = deps.http ?? axios.create({ maxRedirects: 0 });
  const validate = deps.validate ?? validateTarget;

  async function send(url: string, header: string, o: WPRequestOptions) {
    return http({
      method: o.method ?? "GET",
      url,
      headers: { Authorization: header, "Content-Type": "application/json" },
      data: o.data,
      params: o.params ?? null,
      timeout: REQUEST_TIMEOUT_MS,
      maxContentLength: MAX_RESPONSE_BYTES,
    });
  }

  /** Returns the body, or throws WPApiError when a list came back empty although WordPress counts items in it. */
  function checkHidden<T>(res: { data: any; headers?: Record<string, unknown> }, o: WPRequestOptions): T {
    const method = o.method ?? "GET";
    if (method === "GET" && Array.isArray(res.data) && res.data.length === 0 && res.headers) {
      const total = Number(res.headers["x-wp-total"]);
      const pages = Number(res.headers["x-wp-totalpages"]);
      const page = Number(o.params?.page ?? 1);
      // An offset skips items, so an empty page past the end is legitimate even though the total is positive.
      const offset = Number(o.params?.offset ?? 0);
      if (!(Number.isFinite(offset) && offset > 0) && Number.isFinite(total) && total > 0 && (!Number.isFinite(pages) || page <= pages)) {
        throw new WPApiError(
          `WordPress reported ${total} item(s) but returned none: the current login may not read them in this context.`,
          200,
          undefined,
          o.endpoint.split("/")[0].split("?")[0],
          true
        );
      }
    }
    return res.data as T;
  }
  return async function makeWPRequest<T>(o: WPRequestOptions): Promise<T> {
    const fullUrl = `${config.siteUrl}/wp-json/wp/v2/${o.endpoint}`;
    // Enforce HTTPS + SSRF/allowlist policy before any network activity.
    await validate(fullUrl, config);
    try {
      const header = await auth.getAuthHeader();
      try {
        return checkHidden(await send(fullUrl, header, o), o);
      } catch (error) {
        if (error instanceof WPApiError) throw error;
        if (axios.isAxiosError(error) && error.response?.status === 401) {
          const retryHeader = await auth.onUnauthorized(header);
          if (retryHeader) {
            return checkHidden(await send(fullUrl, retryHeader, o), o);
          }
        }
        throw error;
      }
    } catch (error) {
      if (error instanceof LoginRequiredError || error instanceof WPApiError) throw error;
      // Sanitized error reporting: HTTP status + a short upstream message only.
      // Never the URL, query params, headers, tokens, or the axios error object.
      if (axios.isAxiosError(error)) {
        const status = error.response?.status;
        const rawMessage = error.response?.data?.message;
        const upstreamMessage =
          typeof rawMessage === "string" && rawMessage.trim().length > 0
            ? rawMessage.trim().slice(0, MAX_UPSTREAM_MESSAGE_LENGTH)
            : undefined;
        if (status !== undefined) {
          const rawCode = error.response?.data?.code;
          const code = typeof rawCode === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode) ? rawCode : undefined;
          throw new WPApiError(
            upstreamMessage
              ? `WordPress API error (status ${status}): ${upstreamMessage}`
              : `WordPress API error (status ${status})`,
            status,
            code,
            o.endpoint.split("/")[0].split("?")[0]
          );
        }
        throw new Error("WordPress API request failed: no response received from the WordPress site.");
      }
      if (error instanceof Error) {
        throw new Error(error.message.slice(0, MAX_UPSTREAM_MESSAGE_LENGTH));
      }
      throw new Error("WordPress API request failed.");
    }
  };
}
