import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, statSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stateKey, markLoggedOut, clearLoggedOut, isLoggedOut, readLastLaunch, writeLastLaunch, clearLastLaunch } from "./login-state.js";
let dir: string;
const A = "https://a.example.com";
const B = "https://b.example.com";
beforeEach(() => { dir = join(mkdtempSync(join(tmpdir(), "wp-state-")), "state"); });
afterEach(() => rmSync(join(dir, ".."), { recursive: true, force: true }));
describe("login-state", () => {
  it("stateKey is 16 hex chars, per origin, ignoring path and trailing slash", () => {
    expect(stateKey(A)).toMatch(/^[0-9a-f]{16}$/);
    expect(stateKey(`${A}/`)).toBe(stateKey(A));
    expect(stateKey(`${A}/blog`)).toBe(stateKey(A));
    expect(stateKey(A)).not.toBe(stateKey(B));
  });
  it("logged-out marker round trips and is per site", async () => {
    expect(await isLoggedOut(A, dir)).toBe(false);
    await markLoggedOut(A, dir);
    expect(await isLoggedOut(A, dir)).toBe(true);
    expect(await isLoggedOut(B, dir)).toBe(false);
    await clearLoggedOut(A, dir);
    expect(await isLoggedOut(A, dir)).toBe(false);
    await clearLoggedOut(A, dir); // no marker: no throw
  });
  it("last launch round trips and is per site", async () => {
    expect(await readLastLaunch(A, dir)).toBeNull();
    await writeLastLaunch(A, 12345, dir);
    expect(await readLastLaunch(A, dir)).toBe(12345);
    expect(await readLastLaunch(B, dir)).toBeNull();
  });
  it("clearLastLaunch removes the record, only for that site, and tolerates a missing one", async () => {
    await clearLastLaunch(A, dir); // nothing yet: no throw
    await writeLastLaunch(A, 5, dir);
    await writeLastLaunch(B, 6, dir);
    await clearLastLaunch(A, dir);
    expect(await readLastLaunch(A, dir)).toBeNull();
    expect(await readLastLaunch(B, dir)).toBe(6);
  });
  it("creates the dir 0700 and files 0600 and stores only launchedAt", async () => {
    await writeLastLaunch(A, 1, dir);
    await markLoggedOut(A, dir);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(join(dir, `auto-login-${stateKey(A)}.json`)).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, `logged-out-${stateKey(A)}`)).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(join(dir, `auto-login-${stateKey(A)}.json`), "utf8"))).toEqual({ launchedAt: 1 });
  });
  it("ignores corrupted or wrong-typed launch files", async () => {
    await writeLastLaunch(A, 1, dir);
    const f = join(dir, `auto-login-${stateKey(A)}.json`);
    writeFileSync(f, "{not json");
    expect(await readLastLaunch(A, dir)).toBeNull();
    writeFileSync(f, JSON.stringify({ launchedAt: "soon" }));
    expect(await readLastLaunch(A, dir)).toBeNull();
  });
  it("swallows write errors with a stderr warning", async () => {
    const blocker = join(dir, "..", "file");
    writeFileSync(blocker, "x");
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    await expect(writeLastLaunch(A, 1, join(blocker, "sub"))).resolves.toBeUndefined();
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });
});
