import { execFile } from "node:child_process";
import type { WPConfig } from "./config.js";
import type { TokenStore } from "./token-store.js";
import {
  buildAuthorizeUrl, exchangeCode, generatePkce, generateState, runLoopbackLogin,
  type HttpPost,
} from "./oauth.js";
import { validateTarget } from "./security.js";

export interface LoginDeps {
  /** Writes a line to stderr (stdout is the MCP channel). */
  log: (line: string) => void;
  openBrowser: (url: string) => Promise<void>;
  /** Returns the client secret typed by the user, with echo off. */
  promptSecret: (question: string) => Promise<string>;
  env: Record<string, string | undefined>;
  noBrowser: boolean;
  http?: HttpPost;
  timeoutMs?: number;
}

export async function runLogin({ config, store, deps }: { config: WPConfig; store: TokenStore; deps: LoginDeps }): Promise<void> {
  if (config.authMethod !== "oauth") {
    throw new Error("Login applies to WP_AUTH_METHOD=oauth only.");
  }
  await validateTarget(config.oauthAuthorizeUrl, config);
  await validateTarget(config.oauthTokenUrl, config);

  let clientSecret = await store.loadClientSecret();
  let secretIsNew = false;
  if (!clientSecret) {
    clientSecret = deps.env.WP_OAUTH_CLIENT_SECRET || (await deps.promptSecret("WordPress OAuth client secret (input hidden): "));
    if (!clientSecret) throw new Error("A client secret is required for the first login.");
    secretIsNew = true;
  }

  const { verifier, challenge } = generatePkce();
  const state = generateState();
  const authorizeUrl = buildAuthorizeUrl(config, state, challenge);

  const code = await runLoopbackLogin({
    port: config.oauthRedirectPort,
    state,
    timeoutMs: deps.timeoutMs,
    onListening: async () => {
      deps.log("Open this URL to log in to WordPress:");
      deps.log(authorizeUrl);
      if (!deps.noBrowser) {
        try {
          await deps.openBrowser(authorizeUrl);
        } catch {
          deps.log("Could not open a browser automatically; open the URL above manually.");
        }
      }
    },
  });

  const tokens = await exchangeCode({ config, clientSecret, http: deps.http }, code, verifier);
  // Save only after a successful exchange; a failed login stores nothing.
  if (secretIsNew) await store.saveClientSecret(clientSecret);
  await store.save(tokens);
  deps.log(`Logged in to ${config.siteUrl}`);
}

export const systemOpenBrowser = (url: string): Promise<void> =>
  new Promise((resolve, reject) => {
    execFile("open", [url], (err) => (err ? reject(new Error("open failed")) : resolve()));
  });

/** Reads a line from the TTY with echo disabled. */
export function ttyPromptSecret(question: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      reject(new Error("No TTY for the client secret prompt. Set WP_OAUTH_CLIENT_SECRET for the first login."));
      return;
    }
    process.stderr.write(question);
    let buf = "";
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener("data", onData);
          process.stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u0003") {
          stdin.setRawMode(false);
          reject(new Error("Cancelled."));
          return;
        }
        if (ch === "\u007f") buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    stdin.on("data", onData);
  });
}
