import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, existsSync, chmodSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLogger, fatalStackLine, defaultLogPath, initLogger, logLine, logLocation, resolveLogPath, sanitizeLogLine } from "./logger.js";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "wpmcp-log-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
  vi.restoreAllMocks();
});

const mode = (p: string) => statSync(p).mode & 0o777;

describe("resolveLogPath", () => {
  it("defaults to ~/.wordpress-mcp/server.log", () => {
    expect(resolveLogPath({})).toBe(defaultLogPath());
    expect(defaultLogPath().endsWith(join(".wordpress-mcp", "server.log"))).toBe(true);
  });
  it("uses WP_MCP_LOG_FILE and disables on off/false/none/0", () => {
    expect(resolveLogPath({ WP_MCP_LOG_FILE: "/tmp/x.log" })).toBe("/tmp/x.log");
    for (const v of ["off", "OFF", "false", "none", "0"]) expect(resolveLogPath({ WP_MCP_LOG_FILE: v })).toBeNull();
  });
});

describe("createLogger", () => {
  it("creates dir 0700 and file 0600, one line with timestamp, pid and origin, and also writes to stderr", () => {
    const path = join(dir, "sub", "server.log");
    const err: string[] = [];
    const log = createLogger({ filePath: path, origin: "https://a.example", pid: 42, now: () => new Date("2026-01-02T03:04:05.000Z"), stderr: (l) => err.push(l) });
    log("hello", "world");
    expect(mode(join(dir, "sub"))).toBe(0o700);
    expect(mode(path)).toBe(0o600);
    expect(readFileSync(path, "utf8")).toBe("2026-01-02T03:04:05.000Z pid=42 site=https://a.example hello world\n");
    expect(err).toEqual(["hello world"]);
  });

  it("tightens a pre-existing file to 0600", () => {
    const path = join(dir, "server.log");
    writeFileSync(path, "", { mode: 0o644 });
    chmodSync(path, 0o644);
    createLogger({ filePath: path, origin: "o", stderr: () => undefined })("x");
    expect(mode(path)).toBe(0o600);
  });

  it("sanitizes URLs, tokens, codes and newlines, and never logs objects", () => {
    const path = join(dir, "server.log");
    const log = createLogger({ filePath: path, origin: "o", stderr: () => undefined });
    log("go to https://wp.example/oauth/authorize?code=abc&state=xyz now\nBearer abc.def.ghi code=SECRET123 access_token: tok1 " + "a".repeat(40), { body: "secret" });
    const text = readFileSync(path, "utf8");
    expect(text.trim().split("\n")).toHaveLength(1);
    for (const bad of ["wp.example", "abc.def.ghi", "SECRET123", "tok1", "a".repeat(40), "secret"]) expect(text).not.toContain(bad);
    expect(text).toContain("[url]");
  });

  it("redacts whitespace-separated secrets and 24+ character strings but keeps ordinary text readable", () => {
    const out = sanitizeLogLine("token abc123def secret Zk9x2Lm4 password hunter2x code Ab12Cd34 id " + "b".repeat(24));
    for (const bad of ["abc123def", "Zk9x2Lm4", "hunter2x", "Ab12Cd34", "b".repeat(24)]) expect(out).not.toContain(bad);
    const ok = "Token refresh failed with exit code 44 for item 12345 (secret store unavailable)";
    expect(sanitizeLogLine(ok)).toBe(ok);
  });

  it("always redacts the value after the strongest keys, even short all-letter or all-digit values", () => {
    const out = sanitizeLogLine("access_token abcdefgh refresh_token 12345678 client_secret hunter password swordfish code_verifier abcdefgh authorization Basic123");
    for (const bad of ["abcdefgh", "12345678", "hunter", "swordfish", "Basic123"]) expect(out).not.toContain(bad);
    expect(out).toContain("access_token [redacted]");
  });
  it("keeps the heuristic for the ambiguous words token, code and secret", () => {
    const ok = "token refresh needed; code 123456 returned; secret rotation planned";
    expect(sanitizeLogLine(ok)).toBe(ok);
  });
  it("stats and chmods rarely: not on every write", () => {
    const path = join(dir, "server.log");
    const log = createLogger({ filePath: path, origin: "o", stderr: () => undefined });
    log("first");
    chmodSync(path, 0o644);
    for (let i = 0; i < 20; i++) log(`line ${i}`);
    expect(mode(path)).toBe(0o644); // chmod only after the first write
  });

  it("truncates very long lines", () => {
    expect(sanitizeLogLine("word ".repeat(1000)).length).toBeLessThan(1010);
  });

  it("rotates to .1 (replacing the previous one) when over the size cap", () => {
    const path = join(dir, "server.log");
    const log = createLogger({ filePath: path, origin: "o", maxBytes: 200, stderr: () => undefined });
    for (let i = 0; i < 30; i++) log(`line number ${i}`);
    expect(existsSync(`${path}.1`)).toBe(true);
    expect(existsSync(`${path}.2`)).toBe(false);
    expect(statSync(path).size).toBeLessThan(400);
    expect(readFileSync(path, "utf8")).toContain("line number 29");
  });

  it("does not throw when the file cannot be written, and keeps writing to stderr", () => {
    const blocker = join(dir, "file");
    writeFileSync(blocker, "x");
    const err: string[] = [];
    const log = createLogger({ filePath: join(blocker, "nested", "server.log"), origin: "o", stderr: (l) => err.push(l) });
    expect(() => log("a")).not.toThrow();
    expect(() => log("b")).not.toThrow();
    expect(err).toEqual(["a", "b"]);
  });

  it("does not throw when stderr throws", () => {
    const path = join(dir, "server.log");
    const log = createLogger({ filePath: path, origin: "o", stderr: () => { throw new Error("EPIPE"); } });
    expect(() => log("still written")).not.toThrow();
    expect(readFileSync(path, "utf8")).toContain("still written");
  });

  it("writes no file when disabled", () => {
    const err: string[] = [];
    const log = createLogger({ filePath: null, origin: "o", stderr: (l) => err.push(l) });
    log("only stderr");
    expect(err).toEqual(["only stderr"]);
    expect(readdirSync(dir)).toEqual([]);
  });

  it("writes nothing to stdout", () => {
    const out = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const log = createLogger({ filePath: join(dir, "server.log"), origin: "o" });
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    log("diagnostic");
    logLine("diagnostic 2");
    expect(out).not.toHaveBeenCalled();
  });

  it("interleaves whole lines from concurrent writers", () => {
    const path = join(dir, "server.log");
    const a = createLogger({ filePath: path, origin: "a", pid: 1, stderr: () => undefined });
    const b = createLogger({ filePath: path, origin: "b", pid: 2, stderr: () => undefined });
    for (let i = 0; i < 20; i++) { a(`from a ${i}`); b(`from b ${i}`); }
    const lines = readFileSync(path, "utf8").trim().split("\n");
    expect(lines).toHaveLength(40);
    for (const l of lines) expect(l).toMatch(/^\S+ pid=[12] site=[ab] from [ab] \d+$/);
  });
});

describe("initLogger / logLocation", () => {
  it("names the file in replies, or stderr when disabled", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const path = join(dir, "server.log");
    initLogger("https://a.example/path", { WP_MCP_LOG_FILE: path });
    expect(logLocation()).toBe(`the server log at ${path}`);
    logLine("hi");
    expect(readFileSync(path, "utf8")).toContain("site=https://a.example hi");
    initLogger("https://a.example", { WP_MCP_LOG_FILE: "off" });
    expect(logLocation()).toBe("the server log on stderr");
  });
});
describe("file logging recovery", () => {
  it("does not latch off after one write error: retries after the backoff and retries after the backoff", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
      const sub = join(dir, "sub");
      const path = join(sub, "server.log");
      const log = createLogger({ filePath: path, origin: "o", stderr: () => undefined });
      log("one");
      rmSync(path);
      mkdirSync(path); // a directory where the file should be: the write fails with EISDIR
      log("lost");
      rmSync(path, { recursive: true });
      log("still in backoff");
      expect(existsSync(path)).toBe(false);
      vi.setSystemTime(new Date("2026-01-01T00:00:06Z"));
      log("recovered");
      expect(readFileSync(path, "utf8")).toContain("recovered");
      expect(readFileSync(path, "utf8")).not.toContain("still in backoff");
    } finally {
      vi.useRealTimers();
    }
  });
  it("resets dirReady on ENOENT so a deleted directory is recreated", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
      const sub = join(dir, "gone");
      const path = join(sub, "server.log");
      const log = createLogger({ filePath: path, origin: "o", stderr: () => undefined });
      log("one");
      rmSync(sub, { recursive: true, force: true });
      log("lost"); // ENOENT, skipped
      vi.setSystemTime(new Date("2026-01-01T00:00:06Z"));
      log("back");
      expect(mkdirSyncExists(sub)).toBe(true);
      expect(readFileSync(path, "utf8")).toContain("back");
    } finally {
      vi.useRealTimers();
    }
  });
});
const mkdirSyncExists = (p: string) => existsSync(p);
describe("fatalStackLine", () => {
  it("keeps the first frames, sanitized, on one line", () => {
    const e = new Error("boom");
    e.stack = "Error: boom\n" + Array.from({ length: 20 }, (_, i) => `    at fn${i} (file:///Users/x/build/index.js:${i}:1)`).join("\n");
    const line = sanitizeLogLine(fatalStackLine(e));
    expect(line).toMatch(/^Fatal error stack: Error: boom \| at fn0/);
    expect(line).toContain("fn5");
    expect(line).not.toContain("fn6");
    expect(line).not.toContain("file://");
    expect(line).not.toContain("\n");
  });
  it("handles non-errors", () => {
    expect(fatalStackLine("x")).toBe("Fatal error stack: (none)");
  });
});
