import { describe, it, expect, afterEach } from "vitest";
import { writeFileSync, rmSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "./config.js";

const validEnv = {
  WP_AUTH_METHOD: "app-password",
  WP_SITE_URL: "https://example.com",
  WP_USERNAME: "svc",
  WP_APP_PASSWORD: "app-pass",
};

const tempPaths: string[] = [];
function writeTempJson(obj: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), "wp-mcp-test-"));
  const file = join(dir, "config.json");
  writeFileSync(file, JSON.stringify(obj), "utf-8");
  tempPaths.push(dir);
  return file;
}

afterEach(() => {
  for (const p of tempPaths.splice(0)) {
    rmSync(p, { recursive: true, force: true });
  }
});

describe("loadConfig - required keys", () => {
  it("throws when all required keys are missing, naming each key", () => {
    let message = "";
    try {
      loadConfig({ WP_AUTH_METHOD: "app-password" });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toMatch(/WP_SITE_URL/);
    expect(message).toMatch(/WP_USERNAME/);
    expect(message).toMatch(/WP_APP_PASSWORD/);
  });

  it("throws when only WP_APP_PASSWORD is missing", () => {
    expect(() =>
      loadConfig({ WP_AUTH_METHOD: "app-password", WP_SITE_URL: "https://example.com", WP_USERNAME: "svc" })
    ).toThrow(/WP_APP_PASSWORD/);
  });

  it("rejects a WP_SITE_URL that is not a valid URL", () => {
    expect(() => loadConfig({ ...validEnv, WP_SITE_URL: "not-a-url" })).toThrow(/valid URL/);
  });

  it("does not leak secret values in the error message", () => {
    let message = "";
    try {
      // missing site url, but password present – ensure the secret is not echoed
      loadConfig({ WP_AUTH_METHOD: "app-password", WP_USERNAME: "svc", WP_APP_PASSWORD: "super-secret-value" });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).not.toMatch(/super-secret-value/);
  });

  it("returns a valid config with secure defaults for the toggles", () => {
    const cfg = loadConfig({ ...validEnv });
    expect(cfg.siteUrl).toBe("https://example.com");
    expect(cfg.username).toBe("svc");
    expect(cfg.password).toBe("app-pass");
    expect(cfg.allowInsecureHttp).toBe(false);
    expect(cfg.allowPrivateHosts).toBe(false);
    expect(cfg.allowDestructive).toBe(false);
    expect(cfg.allowedHosts).toBeUndefined();
  });

  it("strips trailing slashes from WP_SITE_URL", () => {
    expect(loadConfig({ ...validEnv, WP_SITE_URL: "https://example.com/" }).siteUrl).toBe(
      "https://example.com"
    );
    expect(loadConfig({ ...validEnv, WP_SITE_URL: "https://example.com///" }).siteUrl).toBe(
      "https://example.com"
    );
  });
});

describe("loadConfig - boolean toggle parsing", () => {
  it('treats "true" (any case) as true and everything else as false', () => {
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "true" }).allowInsecureHttp).toBe(true);
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "TRUE" }).allowInsecureHttp).toBe(true);
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "True" }).allowInsecureHttp).toBe(true);
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "false" }).allowInsecureHttp).toBe(false);
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "1" }).allowInsecureHttp).toBe(false);
    expect(loadConfig({ ...validEnv, WP_ALLOW_INSECURE_HTTP: "yes" }).allowInsecureHttp).toBe(false);
  });

  it("parses WP_ALLOW_DESTRUCTIVE independently (destructive gating input)", () => {
    expect(loadConfig({ ...validEnv }).allowDestructive).toBe(false);
    expect(loadConfig({ ...validEnv, WP_ALLOW_DESTRUCTIVE: "true" }).allowDestructive).toBe(true);
  });

  it("parses WP_ALLOW_PRIVATE_HOSTS", () => {
    expect(loadConfig({ ...validEnv, WP_ALLOW_PRIVATE_HOSTS: "true" }).allowPrivateHosts).toBe(true);
  });
});

describe("loadConfig - allowedHosts list parsing", () => {
  it("splits a comma-separated list and trims whitespace", () => {
    const cfg = loadConfig({ ...validEnv, WP_ALLOWED_HOSTS: " a.com , b.com ,c.com " });
    expect(cfg.allowedHosts).toEqual(["a.com", "b.com", "c.com"]);
  });

  it("treats an empty WP_ALLOWED_HOSTS as undefined (no restriction)", () => {
    expect(loadConfig({ ...validEnv, WP_ALLOWED_HOSTS: "" }).allowedHosts).toBeUndefined();
    expect(loadConfig({ ...validEnv, WP_ALLOWED_HOSTS: "   " }).allowedHosts).toBeUndefined();
  });
});

describe("loadConfig - WP_MCP_CONFIG file override", () => {
  it("lets a JSON config file override environment values", () => {
    const file = writeTempJson({ siteUrl: "https://from-file.example.com", allowDestructive: true });
    const cfg = loadConfig({ ...validEnv, WP_MCP_CONFIG: file });
    expect(cfg.siteUrl).toBe("https://from-file.example.com");
    expect(cfg.allowDestructive).toBe(true);
    // values not in the file fall back to env
    expect(cfg.username).toBe("svc");
  });

  it("supports allowedHosts as an array in the config file", () => {
    const file = writeTempJson({ allowedHosts: ["x.com", "y.com"] });
    const cfg = loadConfig({ ...validEnv, WP_MCP_CONFIG: file });
    expect(cfg.allowedHosts).toEqual(["x.com", "y.com"]);
  });

  it("throws a descriptive error when the config file is missing", () => {
    expect(() =>
      loadConfig({ ...validEnv, WP_MCP_CONFIG: "/nonexistent/path/to/config.json" })
    ).toThrow(/not found/);
  });
});

describe("loadConfig - OAuth", () => {
  const oauthEnv = { WP_SITE_URL: "https://example.com/", WP_OAUTH_CLIENT_ID: "https://example.com/wp-json/accuweaver-mcp/v1/client" };
  it("defaults to oauth with optional endpoints, default scope and port", () => {
    const cfg = loadConfig(oauthEnv);
    expect(cfg.authMethod).toBe("oauth");
    expect(cfg.oauthClientId).toBe("https://example.com/wp-json/accuweaver-mcp/v1/client");
    expect(cfg.oauthAuthorizeUrl).toBeUndefined();
    expect(cfg.oauthTokenUrl).toBeUndefined();
    expect(cfg.oauthRevocationUrl).toBeUndefined();
    expect(cfg.oauthScope).toBe("read create update delete media");
    expect(cfg.oauthRedirectPort).toBe(53682);
    expect(cfg.username).toBeUndefined();
  });
  it("requires the client id to be a URL without echoing it", () => {
    let msg = "";
    try { loadConfig({ WP_SITE_URL: "https://example.com", WP_OAUTH_CLIENT_ID: "plain-id-value" }); } catch (e) { msg = (e as Error).message; }
    expect(msg).toMatch(/WP_OAUTH_CLIENT_ID must be a URL/);
    expect(msg).not.toContain("plain-id-value");
  });
  it("accepts a scope and revocation override", () => {
    const cfg = loadConfig({ ...oauthEnv, WP_OAUTH_SCOPE: "read", WP_OAUTH_REVOCATION_URL: "https://example.com/revoke" });
    expect(cfg.oauthScope).toBe("read");
    expect(cfg.oauthRevocationUrl).toBe("https://example.com/revoke");
    expect(() => loadConfig({ ...oauthEnv, WP_OAUTH_REVOCATION_URL: "https://evil.example.net/r" })).toThrow(/WP_OAUTH_REVOCATION_URL/);
  });
  it("requires WP_OAUTH_CLIENT_ID", () => {
    expect(() => loadConfig({ WP_SITE_URL: "https://example.com" })).toThrow(/WP_OAUTH_CLIENT_ID/);
  });
  it("rejects an unknown WP_AUTH_METHOD", () => {
    expect(() => loadConfig({ ...oauthEnv, WP_AUTH_METHOD: "basic" })).toThrow(/WP_AUTH_METHOD/);
  });
  it("accepts overrides and rejects cross-origin endpoints", () => {
    const cfg = loadConfig({ ...oauthEnv, WP_OAUTH_TOKEN_URL: "https://example.com/custom/token", WP_OAUTH_REDIRECT_PORT: "60000" });
    expect(cfg.oauthTokenUrl).toBe("https://example.com/custom/token");
    expect(cfg.oauthRedirectPort).toBe(60000);
    expect(() => loadConfig({ ...oauthEnv, WP_OAUTH_TOKEN_URL: "https://evil.example.net/token" })).toThrow(/WP_OAUTH_TOKEN_URL/);
    expect(() => loadConfig({ ...oauthEnv, WP_OAUTH_AUTHORIZE_URL: "https://evil.example.net/a" })).toThrow(/WP_OAUTH_AUTHORIZE_URL/);
  });
  it("rejects bad ports", () => {
    for (const port of ["80", "70000", "abc", "1.5"]) {
      expect(() => loadConfig({ ...oauthEnv, WP_OAUTH_REDIRECT_PORT: port })).toThrow(/WP_OAUTH_REDIRECT_PORT/);
    }
  });
  it("reads oauth keys from the config file", () => {
    const file = writeTempJson({ oauthClientId: "https://example.com/from-file", oauthRedirectPort: 60001 });
    const cfg = loadConfig({ WP_SITE_URL: "https://example.com", WP_MCP_CONFIG: file });
    expect(cfg.oauthClientId).toBe("https://example.com/from-file");
    expect(cfg.oauthRedirectPort).toBe(60001);
  });
  it("does not echo a secret value in errors", () => {
    let message = "";
    try {
      loadConfig({ WP_APP_PASSWORD: "super-secret-value", WP_OAUTH_CLIENT_ID: "https://example.com/c" });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).not.toMatch(/super-secret-value/);
  });
});
describe("loadConfig - oauthAutoLogin", () => {
  const base = { WP_SITE_URL: "https://example.com", WP_OAUTH_CLIENT_ID: "https://example.com/c" };
  it("defaults to true", () => {
    expect(loadConfig(base).oauthAutoLogin).toBe(true);
  });
  it("only 'false' (any case) disables it", () => {
    expect(loadConfig({ ...base, WP_OAUTH_AUTO_LOGIN: "false" }).oauthAutoLogin).toBe(false);
    expect(loadConfig({ ...base, WP_OAUTH_AUTO_LOGIN: "FALSE" }).oauthAutoLogin).toBe(false);
    expect(loadConfig({ ...base, WP_OAUTH_AUTO_LOGIN: "true" }).oauthAutoLogin).toBe(true);
    expect(loadConfig({ ...base, WP_OAUTH_AUTO_LOGIN: "0" }).oauthAutoLogin).toBe(true);
  });
  it("reads the file key as boolean or string", () => {
    expect(loadConfig({ ...base, WP_MCP_CONFIG: writeTempJson({ oauthAutoLogin: false }) }).oauthAutoLogin).toBe(false);
    expect(loadConfig({ ...base, WP_MCP_CONFIG: writeTempJson({ oauthAutoLogin: "false" }) }).oauthAutoLogin).toBe(false);
    expect(loadConfig({ ...base, WP_OAUTH_AUTO_LOGIN: "false", WP_MCP_CONFIG: writeTempJson({ oauthAutoLogin: true }) }).oauthAutoLogin).toBe(true);
  });
});
