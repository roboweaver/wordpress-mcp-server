import { appendFileSync, chmodSync, mkdirSync, renameSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/**
 * Diagnostic logging for the server process. Every line goes to stderr and, unless disabled, to a log file, so it
 * stays visible when the MCP client does not capture stderr. stdout is the MCP protocol channel and is never used.
 *
 * Lines are sanitized here, in one place: URLs, bearer tokens, token-like strings and key=value secrets are
 * replaced, control characters are removed (one line per write) and the length is capped. Callers still must not
 * pass secrets or response bodies.
 *
 * File: ~/.wordpress-mcp/server.log, one file shared by all server processes (each line carries the timestamp, pid
 * and site origin, so processes for different sites can be told apart). Override the path with WP_MCP_LOG_FILE;
 * set it to "off" (also "false", "none", "0") to disable the file. Directory 0700, file 0600. When the file passes
 * MAX_LOG_BYTES it is renamed to server.log.1 (replacing the previous one) and a new file is started. Appends use
 * O_APPEND with one write per line, so concurrent processes interleave whole lines. A failed file write is retried after a backoff (5 s, doubling to 5 min). No logging failure throws.
 */
export const LOG_FILE_ENV = "WP_MCP_LOG_FILE";
export const MAX_LOG_BYTES = 5 * 1024 * 1024;
const FILE_RETRY_MS = 5_000;
const MAX_FILE_RETRY_MS = 300_000;
const MAX_LINE_CHARS = 1000;
/** Strings of this many unbroken token characters are redacted as generic secrets. */
const GENERIC_SECRET_MIN_CHARS = 24;
/** The file is re-stat'ed at least this often (other processes share it), and on every write within 10% of the cap. */
const RESTAT_EVERY_WRITES = 50;
const NEAR_CAP_FRACTION = 0.9;
const DISABLE_VALUES = new Set(["off", "false", "none", "0"]);

export function defaultLogPath(): string {
  return join(homedir(), ".wordpress-mcp", "server.log");
}

/** The log file path from the environment, or null when file logging is disabled. */
export function resolveLogPath(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env[LOG_FILE_ENV]?.trim();
  if (!raw) return defaultLogPath();
  if (DISABLE_VALUES.has(raw.toLowerCase())) return null;
  return raw;
}

function looksSecret(v: string): boolean {
  return (/\d/.test(v) && /[A-Za-z]/.test(v)) || v.length >= 16;
}
/** Removes anything that could carry a secret or a response body, and anything that would break one-line-per-write. */
export function sanitizeLogLine(input: string): string {
  let s = input
    .replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)]*/gi, "[url]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(/\b(access_token|refresh_token|token|code|code_verifier|client_secret|password|secret|state|authorization)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)/gi, "$1$2[redacted]")
    // Whitespace-separated form. After the strongest keys the value is always redacted; after the ambiguous words
    // (token, code, secret) only a value that looks like a secret (letters and digits mixed, or long) is, so
    // "token refresh" and "code 44" stay readable.
    .replace(/\b(access_token|refresh_token|code_verifier|client_secret|password|authorization)(\s+)([A-Za-z0-9._~+/=-]{6,})/gi, "$1$2[redacted]")
    .replace(/\b(token|code|secret)(\s+)([A-Za-z0-9._~+/=-]{6,})/gi, (m, k: string, sp: string, v: string) =>
      looksSecret(v) ? `${k}${sp}[redacted]` : m
    )
    .replace(new RegExp(`\\b[A-Za-z0-9_-]{${GENERIC_SECRET_MIN_CHARS},}\\b`, "g"), "[redacted]")
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim();
  if (s.length > MAX_LINE_CHARS) s = `${s.slice(0, MAX_LINE_CHARS)}...`;
  return s;
}

function formatArgs(args: unknown[]): string {
  return args.map((a) => (a instanceof Error ? a.message : typeof a === "string" ? a : safeString(a))).join(" ");
}

function safeString(v: unknown): string {
  try {
    return typeof v === "object" ? "[object]" : String(v);
  } catch {
    return "[unprintable]";
  }
}

export interface LoggerOptions {
  /** Absolute file path, or null to disable the file. */
  filePath: string | null;
  /** Site origin (scheme://host[:port]) written on every file line. */
  origin: string;
  pid?: number;
  now?: () => Date;
  maxBytes?: number;
  /** Receives each sanitized line; defaults to console.error (stderr). */
  stderr?: (line: string) => void;
}

export interface Logger {
  (...args: unknown[]): void;
  /** The file lines are written to, or null when disabled. */
  readonly filePath: string | null;
}

function ensureDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
}

/** First few frames of an error's stack, for the log (the sanitizer removes URLs and token-like strings). */
export function fatalStackLine(error: unknown, maxFrames = 6): string {
  const stack = error instanceof Error && typeof error.stack === "string" ? error.stack : "";
  if (!stack) return "Fatal error stack: (none)";
  return `Fatal error stack: ${stack.split("\n").slice(0, maxFrames + 1).map((l) => l.trim()).join(" | ")}`;
}

/** Rotates when the file is at the cap. Returns the file size afterwards (0 after a rotation or when there is no file). */
function rotateIfNeeded(path: string, maxBytes: number): { size: number; rotated: boolean } {
  let size: number;
  try {
    size = statSync(path).size;
  } catch {
    return { size: 0, rotated: false }; // no file yet
  }
  if (size < maxBytes) return { size, rotated: false };
  try {
    // Another process may have rotated since the check above; re-check right before the rename so a fresh file is kept.
    size = statSync(path).size;
    if (size < maxBytes) return { size, rotated: false };
  } catch {
    return { size: 0, rotated: false };
  }
  try {
    renameSync(path, `${path}.1`);
    return { size: 0, rotated: true };
  } catch {
    // Another process rotated first, or the rename is not allowed: keep appending.
    return { size, rotated: false };
  }
}
export function createLogger(opts: LoggerOptions): Logger {
  const pid = opts.pid ?? process.pid;
  const now = opts.now ?? (() => new Date());
  const maxBytes = opts.maxBytes ?? MAX_LOG_BYTES;
  const toStderr = opts.stderr ?? ((l: string) => console.error(l));
  let dirReady = false;
  /** After a write error the file is skipped until this time (ms); stderr is unaffected. */
  let retryAt = 0;
  let backoffMs = FILE_RETRY_MS;
  /** Bytes in the file as last seen by stat plus our own appends; null until the first stat. */
  let knownSize: number | null = null;
  let writesSinceStat = 0;
  let chmodDone = false;
  const log = (...args: unknown[]): void => {
    let line: string;
    try {
      line = sanitizeLogLine(formatArgs(args));
    } catch {
      return;
    }
    try {
      toStderr(line);
    } catch {
      // stderr closed: ignore
    }
    const path = opts.filePath;
    if (!path || Date.now() < retryAt) return;
    try {
      if (!dirReady) {
        ensureDir(dirname(path));
        dirReady = true;
      }
      const text = `${now().toISOString()} pid=${pid} site=${opts.origin.replace(/[^\x21-\x7e]/g, "")} ${line}\n`;
      const bytes = Buffer.byteLength(text);
      // Stat only when the size is unknown, every RESTAT_EVERY_WRITES writes, or near the cap.
      if (knownSize === null || writesSinceStat >= RESTAT_EVERY_WRITES || knownSize + bytes >= maxBytes * NEAR_CAP_FRACTION) {
        const r = rotateIfNeeded(path, maxBytes);
        knownSize = r.size;
        writesSinceStat = 0;
        if (r.rotated) chmodDone = false;
      }
      appendFileSync(path, text, { mode: 0o600, flag: "a" });
      knownSize += bytes;
      writesSinceStat++;
      // Tighten a pre-existing file once (and again after a rotation); a failure here must not disable logging.
      if (!chmodDone) {
        chmodDone = true;
        try {
          chmodSync(path, 0o600);
        } catch {
          // ignore
        }
      }
      backoffMs = FILE_RETRY_MS;
    } catch (e) {
      // Transient error (full disk, directory removed): skip the file for a while, then try again. stderr has the line.
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") dirReady = false;
      knownSize = null;
      chmodDone = false;
      retryAt = Date.now() + backoffMs;
      backoffMs = Math.min(backoffMs * 2, MAX_FILE_RETRY_MS);
    }
  };
  return Object.assign(log, { filePath: opts.filePath }) as Logger;
}

let active: Logger | null = null;

/** Called once by the server at startup (not by the login/logout subcommands). */
export function initLogger(siteUrl: string, env: NodeJS.ProcessEnv = process.env): Logger {
  let origin = siteUrl;
  try {
    origin = new URL(siteUrl).origin;
  } catch {
    // keep the raw string
  }
  active = createLogger({ filePath: resolveLogPath(env), origin });
  return active;
}

/** Logs through the server logger, or to stderr only (sanitized) before initLogger runs. */
export function logLine(...args: unknown[]): void {
  if (active) {
    active(...args);
    return;
  }
  try {
    console.error(sanitizeLogLine(formatArgs(args)));
  } catch {
    // never throw from logging
  }
}

/** For user-facing replies: where the server log can be read. */
export function logLocation(): string {
  return active?.filePath ? `the server log at ${active.filePath}` : "the server log on stderr";
}
