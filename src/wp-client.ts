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
}) => Promise<{ data: any }>;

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

  return async function makeWPRequest<T>(o: WPRequestOptions): Promise<T> {
    const fullUrl = `${config.siteUrl}/wp-json/wp/v2/${o.endpoint}`;
    // Enforce HTTPS + SSRF/allowlist policy before any network activity.
    await validate(fullUrl, config);
    try {
      const header = await auth.getAuthHeader();
      try {
        return (await send(fullUrl, header, o)).data as T;
      } catch (error) {
        if (axios.isAxiosError(error) && error.response?.status === 401) {
          const retryHeader = await auth.onUnauthorized(header);
          if (retryHeader) {
            return (await send(fullUrl, retryHeader, o)).data as T;
          }
        }
        throw error;
      }
    } catch (error) {
      if (error instanceof LoginRequiredError) throw error;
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
          throw new Error(
            upstreamMessage
              ? `WordPress API error (status ${status}): ${upstreamMessage}`
              : `WordPress API error (status ${status})`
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
