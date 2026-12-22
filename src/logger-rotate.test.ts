import { describe, expect, it, vi } from "vitest";

const calls = { rename: 0, stat: 0 };
vi.mock("node:fs", async (orig) => {
  const real = await orig<typeof import("node:fs")>();
  return {
    ...real,
    // First stat sees a full file, the re-stat sees that another process already rotated it.
    statSync: ((p: string) => { calls.stat++; return { size: calls.stat === 1 ? 1000 : 10 }; }) as unknown as typeof real.statSync,
    renameSync: (() => { calls.rename++; }) as unknown as typeof real.renameSync,
    appendFileSync: (() => undefined) as unknown as typeof real.appendFileSync,
    chmodSync: (() => undefined) as unknown as typeof real.chmodSync,
    mkdirSync: (() => undefined) as unknown as typeof real.mkdirSync,
  };
});

import { createLogger } from "./logger.js";

describe("rotation race", () => {
  it("re-stats just before the rename and skips it when another process already rotated", () => {
    createLogger({ filePath: "/tmp/never-written/server.log", origin: "o", maxBytes: 100, stderr: () => undefined })("x");
    expect(calls.stat).toBe(2);
    expect(calls.rename).toBe(0);
  });
});
