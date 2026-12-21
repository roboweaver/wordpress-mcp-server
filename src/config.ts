import { z } from "zod";
import { readFileSync } from "node:fs";

/**
 * Configuration for the WordPress MCP server.
 * Credentials and site URL are supplied out-of-band (env vars or config file)
 * and never exposed to the LLM tool surface.
 */
export interface WPConfig {
  siteUrl: string;
  /** "oauth" (default) or "app-password" (legacy, explicit opt-in). */
  authMethod: "oauth" | "app-password";
  /** Legacy app-password credentials; only set when authMethod is "app-password". */
  username?: string;
  password?: string;
  /** OAuth client id (not secret): a URL (IndieAuth client document). Required when authMethod is "oauth". */
  oauthClientId?: string;
  /** Optional endpoint overrides; when unset the endpoints come from discovery. */
  oauthAuthorizeUrl?: string;
  oauthTokenUrl?: string;
  oauthRevocationUrl?: string;
  oauthScope: string;
  oauthRedirectPort: number;
  /** Start the browser login automatically when credentials are missing or expired (default true). */
  oauthAutoLogin: boolean;
  allowInsecureHttp: boolean;
  allowPrivateHosts: boolean;
  allowDestructive: boolean;
  allowedHosts?: string[];
}

const DEFAULT_SCOPE = "read create update delete media";

/**
 * Zod schema for validating raw configuration input.
 * Boolean toggles accept the string "true" (case-insensitive) as truthy; everything else is false.
 */
const configSchema = z
  .object({
  siteUrl: z
    .string({ error: "WP_SITE_URL is required" })
    .min(1, "WP_SITE_URL must not be empty")
    .url("WP_SITE_URL must be a valid URL"),
  authMethod: z
    .enum(["oauth", "app-password"], { error: "WP_AUTH_METHOD must be 'oauth' or 'app-password'" })
    .default("oauth"),
  username: z.string().optional(),
  password: z.string().optional(),
  oauthClientId: z.string().optional(),
  oauthAuthorizeUrl: z.string().url("WP_OAUTH_AUTHORIZE_URL must be a valid URL").optional(),
  oauthTokenUrl: z.string().url("WP_OAUTH_TOKEN_URL must be a valid URL").optional(),
  oauthRevocationUrl: z.string().url("WP_OAUTH_REVOCATION_URL must be a valid URL").optional(),
  oauthScope: z.string().min(1, "WP_OAUTH_SCOPE must not be empty").default(DEFAULT_SCOPE),
  oauthRedirectPort: z
    .number({ error: "WP_OAUTH_REDIRECT_PORT must be an integer between 1024 and 65535" })
    .int("WP_OAUTH_REDIRECT_PORT must be an integer between 1024 and 65535")
    .min(1024, "WP_OAUTH_REDIRECT_PORT must be an integer between 1024 and 65535")
    .max(65535, "WP_OAUTH_REDIRECT_PORT must be an integer between 1024 and 65535")
    .default(53682),
  oauthAutoLogin: z.boolean().default(true),
  allowInsecureHttp: z.boolean().default(false),
  allowPrivateHosts: z.boolean().default(false),
  allowDestructive: z.boolean().default(false),
  allowedHosts: z.array(z.string()).optional(),
})
  .superRefine((cfg, ctx) => {
    if (cfg.authMethod === "app-password") {
      if (!cfg.username) {
        ctx.addIssue({ code: "custom", path: ["username"], message: "WP_USERNAME is required when WP_AUTH_METHOD=app-password" });
      }
      if (!cfg.password) {
        ctx.addIssue({ code: "custom", path: ["password"], message: "WP_APP_PASSWORD is required when WP_AUTH_METHOD=app-password" });
      }
      return;
    }
    if (!cfg.oauthClientId) {
      ctx.addIssue({ code: "custom", path: ["oauthClientId"], message: "WP_OAUTH_CLIENT_ID is required when WP_AUTH_METHOD=oauth" });
    } else if (!z.url().safeParse(cfg.oauthClientId).success) {
      ctx.addIssue({ code: "custom", path: ["oauthClientId"], message: "WP_OAUTH_CLIENT_ID must be a URL (the client document URL)" });
    }
  });

/**
 * Parse a string value as a boolean toggle.
 * Only the literal string "true" (case-insensitive) is truthy.
 */
function parseBool(value: string | undefined): boolean {
  return value?.toLowerCase() === "true";
}

/** Default-true toggle: only the string "false" (case-insensitive) disables. */
function parseDefaultTrue(value: string | undefined): boolean {
  return value?.trim().toLowerCase() !== "false";
}
/** Parse a port string; non-numeric input yields NaN so validation rejects it. */
function parsePort(value: string): number {
  return /^\d+$/.test(value.trim()) ? Number(value.trim()) : NaN;
}

/**
 * Parse a comma-separated string into a trimmed string array.
 * Returns undefined if the input is empty or undefined.
 */
function parseCommaSeparated(value: string | undefined): string[] | undefined {
  if (!value || value.trim() === "") return undefined;
  return value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Load configuration from an optional JSON config file.
 * Returns a partial raw config object (env-style keys mapped to config keys).
 */
function loadConfigFile(filePath: string): Record<string, unknown> {
  try {
    const content = readFileSync(filePath, "utf-8");
    const parsed = JSON.parse(content);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("WP_MCP_CONFIG file must contain a JSON object");
    }
    return parsed as Record<string, unknown>;
  } catch (err: unknown) {
    if (err instanceof SyntaxError) {
      throw new Error(`WP_MCP_CONFIG file contains invalid JSON: ${err.message}`);
    }
    if (err instanceof Error && "code" in err && (err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`WP_MCP_CONFIG file not found: ${filePath}`);
    }
    throw err;
  }
}

/**
 * Load and validate the WordPress MCP server configuration.
 *
 * Sources (later overrides earlier):
 * 1. Environment variables
 * 2. Optional JSON config file (path from WP_MCP_CONFIG env var)
 *
 * Throws a descriptive error naming missing/invalid keys (never values).
 */
export function loadConfig(env: Record<string, string | undefined> = process.env): WPConfig {
  // Start with environment variables
  let siteUrl: string | undefined = env.WP_SITE_URL;
  let authMethod: string | undefined = env.WP_AUTH_METHOD || undefined;
  let username: string | undefined = env.WP_USERNAME;
  let password: string | undefined = env.WP_APP_PASSWORD;
  let oauthClientId: string | undefined = env.WP_OAUTH_CLIENT_ID || undefined;
  let oauthAuthorizeUrl: string | undefined = env.WP_OAUTH_AUTHORIZE_URL || undefined;
  let oauthTokenUrl: string | undefined = env.WP_OAUTH_TOKEN_URL || undefined;
  let oauthRevocationUrl: string | undefined = env.WP_OAUTH_REVOCATION_URL || undefined;
  let oauthScope: string | undefined = env.WP_OAUTH_SCOPE || undefined;
  let oauthRedirectPort: unknown = env.WP_OAUTH_REDIRECT_PORT ? parsePort(env.WP_OAUTH_REDIRECT_PORT) : undefined;
  let oauthAutoLogin = parseDefaultTrue(env.WP_OAUTH_AUTO_LOGIN);
  let allowInsecureHttp = parseBool(env.WP_ALLOW_INSECURE_HTTP);
  let allowPrivateHosts = parseBool(env.WP_ALLOW_PRIVATE_HOSTS);
  let allowDestructive = parseBool(env.WP_ALLOW_DESTRUCTIVE);
  let allowedHosts = parseCommaSeparated(env.WP_ALLOWED_HOSTS);

  // Override with config file if specified
  const configFilePath = env.WP_MCP_CONFIG;
  if (configFilePath) {
    const fileConfig = loadConfigFile(configFilePath);

    if (fileConfig.siteUrl !== undefined) siteUrl = String(fileConfig.siteUrl);
    if (fileConfig.authMethod !== undefined) authMethod = String(fileConfig.authMethod);
    if (fileConfig.oauthClientId !== undefined) oauthClientId = String(fileConfig.oauthClientId);
    if (fileConfig.oauthAuthorizeUrl !== undefined) oauthAuthorizeUrl = String(fileConfig.oauthAuthorizeUrl);
    if (fileConfig.oauthTokenUrl !== undefined) oauthTokenUrl = String(fileConfig.oauthTokenUrl);
    if (fileConfig.oauthRevocationUrl !== undefined) oauthRevocationUrl = String(fileConfig.oauthRevocationUrl);
    if (fileConfig.oauthScope !== undefined) oauthScope = String(fileConfig.oauthScope);
    if (fileConfig.oauthRedirectPort !== undefined) oauthRedirectPort = parsePort(String(fileConfig.oauthRedirectPort));
    if (fileConfig.oauthAutoLogin !== undefined) {
      oauthAutoLogin = fileConfig.oauthAutoLogin === false ? false : parseDefaultTrue(String(fileConfig.oauthAutoLogin));
    }
    if (fileConfig.username !== undefined) username = String(fileConfig.username);
    if (fileConfig.password !== undefined) password = String(fileConfig.password);
    if (fileConfig.allowInsecureHttp !== undefined) {
      allowInsecureHttp =
        fileConfig.allowInsecureHttp === true || String(fileConfig.allowInsecureHttp).toLowerCase() === "true";
    }
    if (fileConfig.allowPrivateHosts !== undefined) {
      allowPrivateHosts =
        fileConfig.allowPrivateHosts === true || String(fileConfig.allowPrivateHosts).toLowerCase() === "true";
    }
    if (fileConfig.allowDestructive !== undefined) {
      allowDestructive =
        fileConfig.allowDestructive === true || String(fileConfig.allowDestructive).toLowerCase() === "true";
    }
    if (fileConfig.allowedHosts !== undefined) {
      if (Array.isArray(fileConfig.allowedHosts)) {
        allowedHosts = fileConfig.allowedHosts.map(String).filter((s) => s.length > 0);
      } else if (typeof fileConfig.allowedHosts === "string") {
        allowedHosts = parseCommaSeparated(fileConfig.allowedHosts);
      }
    }
  }

  // Validate the assembled configuration
  const result = configSchema.safeParse({
    siteUrl,
    authMethod,
    username,
    password,
    oauthClientId,
    oauthAuthorizeUrl,
    oauthTokenUrl,
    oauthRevocationUrl,
    oauthScope,
    oauthRedirectPort,
    oauthAutoLogin,
    allowInsecureHttp,
    allowPrivateHosts,
    allowDestructive,
    allowedHosts,
  });

  if (!result.success) {
    const issues = result.error.issues.map((issue) => {
      const path = issue.path.join(".");
      return `  - ${path}: ${issue.message}`;
    });
    throw new Error(
      `Configuration validation failed:\n${issues.join("\n")}\n\nRequired environment variables: WP_SITE_URL, WP_OAUTH_CLIENT_ID (a URL; or WP_AUTH_METHOD=app-password with WP_USERNAME and WP_APP_PASSWORD)`
    );
  }

  // Normalize the site URL so endpoint concatenation never yields double slashes.
  const siteUrl0 = result.data.siteUrl.replace(/\/+$/, "");
  const siteOrigin = new URL(siteUrl0).origin;
  // Endpoint overrides must share the site origin so credentials never go to another host.
  const overrides = [
    ["oauthAuthorizeUrl", "WP_OAUTH_AUTHORIZE_URL", result.data.oauthAuthorizeUrl],
    ["oauthTokenUrl", "WP_OAUTH_TOKEN_URL", result.data.oauthTokenUrl],
    ["oauthRevocationUrl", "WP_OAUTH_REVOCATION_URL", result.data.oauthRevocationUrl],
  ] as const;
  for (const [key, envName, value] of overrides) {
    if (value !== undefined && new URL(value).origin !== siteOrigin) {
      throw new Error(`Configuration validation failed:\n  - ${key}: ${envName} must have the same origin as WP_SITE_URL`);
    }
  }
  return {
    ...result.data,
    siteUrl: siteUrl0,
  };
}
