import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { logLine } from "./logger.js";
/** Small per-site markers shared by every server process, kept next to oauth.lock. They never hold secrets. */
export function defaultStateDir(): string {
  return join(homedir(), ".wordpress-mcp");
}
/** Stable, filename-safe key for a site: first 16 hex chars of sha256(origin). */
export function stateKey(siteUrl: string): string {
  let origin = siteUrl;
  try {
    origin = new URL(siteUrl).origin;
  } catch {
    // keep the raw string
  }
  return createHash("sha256").update(origin).digest("hex").slice(0, 16);
}
const loggedOutPath = (siteUrl: string, dir: string) => join(dir, `logged-out-${stateKey(siteUrl)}`);
const logoutAtPath = (siteUrl: string, dir: string) => join(dir, `logout-at-${stateKey(siteUrl)}.json`);
const launchPath = (siteUrl: string, dir: string) => join(dir, `auto-login-${stateKey(siteUrl)}.json`);
async function write(path: string, dir: string, content: string): Promise<void> {
  try {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    await fs.writeFile(path, content, { mode: 0o600 });
    await fs.chmod(path, 0o600);
  } catch {
    logLine("Warning: could not write the WordPress MCP login state file.");
  }
}
export async function markLoggedOut(siteUrl: string, dir: string = defaultStateDir()): Promise<void> {
  await write(loggedOutPath(siteUrl, dir), dir, "");
  // Unlike the marker, this timestamp is never consumed at startup, so a login started before the logout stays refused.
  await write(logoutAtPath(siteUrl, dir), dir, JSON.stringify({ loggedOutAt: Date.now() }));
}
/** True when a logout (any process) happened after `sinceMs`. Used to refuse tokens from a login started earlier. */
export async function loggedOutSince(siteUrl: string, sinceMs: number, dir: string = defaultStateDir()): Promise<boolean> {
  try {
    const parsed = JSON.parse(await fs.readFile(logoutAtPath(siteUrl, dir), "utf8")) as { loggedOutAt?: unknown };
    return typeof parsed.loggedOutAt === "number" && parsed.loggedOutAt > sinceMs;
  } catch {
    return false;
  }
}
export async function clearLoggedOut(siteUrl: string, dir: string = defaultStateDir()): Promise<void> {
  await fs.unlink(loggedOutPath(siteUrl, dir)).catch(() => undefined);
}
export async function isLoggedOut(siteUrl: string, dir: string = defaultStateDir()): Promise<boolean> {
  return fs.stat(loggedOutPath(siteUrl, dir)).then(() => true, () => false);
}
/** Epoch ms of the last automatic login launch for the site, or null when unknown or unreadable. */
export async function readLastLaunch(siteUrl: string, dir: string = defaultStateDir()): Promise<number | null> {
  try {
    const parsed = JSON.parse(await fs.readFile(launchPath(siteUrl, dir), "utf8")) as { launchedAt?: unknown };
    return typeof parsed.launchedAt === "number" && Number.isFinite(parsed.launchedAt) ? parsed.launchedAt : null;
  } catch {
    return null;
  }
}
export async function writeLastLaunch(siteUrl: string, at: number, dir: string = defaultStateDir()): Promise<void> {
  await write(launchPath(siteUrl, dir), dir, JSON.stringify({ launchedAt: at }));
}
/** Removes the launch record so the next launch is not held back by the cooldown. Missing record is fine. */
export async function clearLastLaunch(siteUrl: string, dir: string = defaultStateDir()): Promise<void> {
  await fs.unlink(launchPath(siteUrl, dir)).catch(() => undefined);
}
