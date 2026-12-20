import { describe, it, expect } from "vitest";
import { KeychainTokenStore, MemoryTokenStore, execWithTimeout, KEYCHAIN_TIMEOUT_MESSAGE, type ExecFn } from "./token-store.js";

function fakeKeychain() {
  const items = new Map<string, string>();
  const calls: { args: string[]; stdin?: string }[] = [];
  const exec: ExecFn = async (_file, args, stdin) => {
    calls.push({ args, stdin });
    if (args[0] === "-i") {
      const m = /-a "([^"]+)" -w (\S+)/.exec(stdin ?? "");
      if (!m) return { stdout: "", stderr: "", code: 1 };
      items.set(m[1], Buffer.from(m[2], "base64").toString("utf8"));
      return { stdout: "", stderr: "", code: 0 };
    }
    const acct = args[args.indexOf("-a") + 1];
    if (args[0] === "find-generic-password") {
      return items.has(acct)
        ? { stdout: Buffer.from(items.get(acct)!).toString("base64") + "\n", stderr: "", code: 0 }
        : { stdout: "", stderr: "", code: 44 };
    }
    if (args[0] === "delete-generic-password") {
      items.delete(acct);
      return { stdout: "", stderr: "", code: 0 };
    }
    return { stdout: "", stderr: "", code: 1 };
  };
  return { exec, calls, items };
}

describe("KeychainTokenStore", () => {
  it("round-trips tokens and the client secret", async () => {
    const k = fakeKeychain();
    const store = new KeychainTokenStore("https://example.com/x", k.exec, "darwin");
    await store.save({ accessToken: "AT-1", refreshToken: "RT-1", expiresAt: 123 });
    await store.saveClientSecret("CS-1");
    expect(await store.load()).toEqual({ accessToken: "AT-1", refreshToken: "RT-1", expiresAt: 123 });
    expect(await store.loadClientSecret()).toBe("CS-1");
  });

  it("returns null when nothing is stored", async () => {
    const store = new KeychainTokenStore("https://example.com", fakeKeychain().exec, "darwin");
    expect(await store.load()).toBeNull();
    expect(await store.loadClientSecret()).toBeNull();
  });

  it("writes via stdin and never puts the secret in argv", async () => {
    const k = fakeKeychain();
    const store = new KeychainTokenStore("https://example.com", k.exec, "darwin");
    await store.save({ accessToken: "AT-SECRET" });
    await store.saveClientSecret("CS-SECRET");
    for (const c of k.calls) {
      const argv = c.args.join(" ");
      expect(argv).not.toContain("AT-SECRET");
      expect(argv).not.toContain("CS-SECRET");
      expect(argv).not.toContain(Buffer.from("CS-SECRET").toString("base64"));
    }
    expect(k.calls.some((c) => c.args[0] === "-i" && c.stdin)).toBe(true);
  });

  it("clear removes the token but not the client secret", async () => {
    const k = fakeKeychain();
    const store = new KeychainTokenStore("https://example.com", k.exec, "darwin");
    await store.save({ accessToken: "a" });
    await store.saveClientSecret("s");
    await store.clear();
    expect(await store.load()).toBeNull();
    expect(await store.loadClientSecret()).toBe("s");
  });

  it("clear accepts 'not found' (44) and throws a sanitized error on other failures", async () => {
    const k = fakeKeychain();
    const store = new KeychainTokenStore("https://example.com", k.exec, "darwin");
    await expect(store.clear()).resolves.toBeUndefined();
    const bad = new KeychainTokenStore("https://example.com", async () => ({ stdout: "", stderr: "SECRET-DETAIL", code: 36 }), "darwin");
    await expect(bad.clear()).rejects.toThrow(/Could not remove the item from the macOS Keychain \(exit code 36\)\./);
    await expect(bad.clear()).rejects.not.toThrow(/SECRET-DETAIL/);
  });
  it("throws on non-darwin platforms", async () => {
    const store = new KeychainTokenStore("https://example.com", fakeKeychain().exec, "linux");
    await expect(store.load()).rejects.toThrow(/No secure token store/);
    await expect(store.save({ accessToken: "a" })).rejects.toThrow(/No secure token store/);
  });
});

describe("MemoryTokenStore", () => {
  it("stores and clears", async () => {
    const s = new MemoryTokenStore();
    await s.save({ accessToken: "a" });
    expect((await s.load())?.accessToken).toBe("a");
    await s.clear();
    expect(await s.load()).toBeNull();
  });
});

describe("execWithTimeout", () => {
  it("rejects with a sanitized timeout error when the process hangs", async () => {
    const err = await execWithTimeout(50)("/bin/sleep", ["5"]).catch((e) => e as Error);
    expect(err.message).toBe(KEYCHAIN_TIMEOUT_MESSAGE);
  });
  it("does not crash on a stdin write error when the child exits or is killed early", async () => {
    const big = "x".repeat(4 * 1024 * 1024);
    const r = await execWithTimeout(5000)("/bin/sh", ["-c", "exit 0"], big).catch((e) => e);
    expect(r).toBeDefined();
    const killed = await execWithTimeout(50)("/bin/sleep", ["5"], big).catch((e) => e as Error);
    expect((killed as Error).message).toBe(KEYCHAIN_TIMEOUT_MESSAGE);
  });
  it("returns output and exit code for a quick process", async () => {
    const r = await execWithTimeout(5000)("/bin/sh", ["-c", "echo hi; exit 3"]);
    expect(r).toEqual({ stdout: "hi\n", stderr: "", code: 3 });
  });
});
