import { execFile } from "node:child_process";

/** OAuth tokens persisted between runs. expiresAt is epoch milliseconds. */
export interface StoredTokens {
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
}

export interface TokenStore {
  load(): Promise<StoredTokens | null>;
  save(tokens: StoredTokens): Promise<void>;
  clear(): Promise<void>;
  loadClientSecret(): Promise<string | null>;
  saveClientSecret(secret: string): Promise<void>;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  code: number;
}

/** Runs a program without a shell, optionally feeding stdin. Never rejects on non-zero exit. */
export type ExecFn = (file: string, args: string[], stdin?: string) => Promise<ExecResult>;

export const KEYCHAIN_SERVICE = "wordpress-mcp-oauth";
const SECURITY_BIN = "/usr/bin/security";

/** A locked Keychain or a UI prompt can block `security` indefinitely, so every call is bounded. */
const EXEC_TIMEOUT_MS = 10_000;
export const KEYCHAIN_TIMEOUT_MESSAGE =
  "The macOS Keychain did not respond in time (it may be locked or waiting for a prompt). Unlock it and try again.";
export function execWithTimeout(timeoutMs: number): ExecFn {
  return (file, args, stdin) =>
  new Promise((resolve, reject) => {
    const child = execFile(file, args, { maxBuffer: 1024 * 1024, timeout: timeoutMs, killSignal: "SIGKILL" }, (err, stdout, stderr) => {
      if (err && (err as { killed?: boolean }).killed) {
        reject(new Error(KEYCHAIN_TIMEOUT_MESSAGE));
        return;
      }
      if (err && typeof (err as NodeJS.ErrnoException).code !== "number") {
        reject(new Error("Could not run the macOS security tool."));
        return;
      }
      const code = err ? ((err as NodeJS.ErrnoException).code as unknown as number) : 0;
      resolve({ stdout: String(stdout), stderr: String(stderr), code });
    });
    if (stdin !== undefined) {
      // EPIPE or a destroyed stream (e.g. the child was killed by the timeout) must not become an uncaught exception;
      // the execFile callback decides the outcome.
      child.stdin?.on("error", () => undefined);
      child.stdin?.end(stdin);
    }
  });
}
const defaultExec: ExecFn = execWithTimeout(EXEC_TIMEOUT_MS);

/**
 * macOS Keychain store using /usr/bin/security. Writes go through `security -i`
 * on stdin so secrets never appear in process argv. Values are base64 so no quoting
 * is needed in the interactive command language.
 */
export class KeychainTokenStore implements TokenStore {
  private readonly account: string;
  private readonly secretAccount: string;

  constructor(
    siteUrl: string,
    private readonly exec: ExecFn = defaultExec,
    private readonly platform: string = process.platform
  ) {
    const origin = new URL(siteUrl).origin;
    this.account = origin;
    this.secretAccount = `${origin}#client-secret`;
  }

  private assertPlatform(): void {
    if (this.platform !== "darwin") {
      throw new Error("No secure token store on this platform (macOS Keychain only).");
    }
  }

  private async read(account: string): Promise<string | null> {
    this.assertPlatform();
    const r = await this.exec(SECURITY_BIN, ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"]);
    if (r.code !== 0) return null;
    const v = r.stdout.trim();
    return v.length > 0 ? v : null;
  }

  private async write(account: string, value: string): Promise<void> {
    this.assertPlatform();
    const b64 = Buffer.from(value, "utf8").toString("base64");
    const line = `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a "${account}" -w ${b64}\n`;
    const r = await this.exec(SECURITY_BIN, ["-i"], line);
    if (r.code !== 0) throw new Error("Could not write to the macOS Keychain.");
  }

  private async remove(account: string): Promise<void> {
    this.assertPlatform();
    const r = await this.exec(SECURITY_BIN, ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account]);
    // Exit code 44 (item not found) is fine; anything else means the item may still be present.
    if (r.code !== 0 && r.code !== 44) throw new Error(`Could not remove the item from the macOS Keychain (exit code ${r.code}).`);
  }

  async load(): Promise<StoredTokens | null> {
    const raw = await this.read(this.account);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
      if (!parsed || typeof parsed.accessToken !== "string" || parsed.accessToken.length === 0) return null;
      return {
        accessToken: parsed.accessToken,
        refreshToken: typeof parsed.refreshToken === "string" ? parsed.refreshToken : undefined,
        expiresAt: typeof parsed.expiresAt === "number" ? parsed.expiresAt : undefined,
      };
    } catch {
      return null;
    }
  }

  async save(tokens: StoredTokens): Promise<void> {
    await this.write(this.account, JSON.stringify(tokens));
  }

  async clear(): Promise<void> {
    await this.remove(this.account);
  }

  async loadClientSecret(): Promise<string | null> {
    const raw = await this.read(this.secretAccount);
    if (!raw) return null;
    try {
      const s = Buffer.from(raw, "base64").toString("utf8");
      return s.length > 0 ? s : null;
    } catch {
      return null;
    }
  }

  async saveClientSecret(secret: string): Promise<void> {
    await this.write(this.secretAccount, secret);
  }
}

/** In-memory store for tests. */
export class MemoryTokenStore implements TokenStore {
  tokens: StoredTokens | null = null;
  clientSecret: string | null = null;
  async load() { return this.tokens ? { ...this.tokens } : null; }
  async save(t: StoredTokens) { this.tokens = { ...t }; }
  async clear() { this.tokens = null; }
  async loadClientSecret() { return this.clientSecret; }
  async saveClientSecret(s: string) { this.clientSecret = s; }
}
