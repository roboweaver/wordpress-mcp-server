import { describe, expect, it } from "vitest";
import { loginCommandFor, packageVersion, releaseUrl, startedViaNpx } from "./launch.js";

describe("launch", () => {
  it("builds the versioned release URL from the single pattern", () => {
    expect(releaseUrl("2.0.1")).toBe("https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz");
  });
  it("detects the npx cache", () => {
    expect(startedViaNpx("/Users/x/.npm/_npx/abc123/node_modules/wordpress-mcp-server/build/index.js")).toBe(true);
    expect(startedViaNpx("/Users/x/src/wordpress-mcp-server/build/index.js")).toBe(false);
    expect(startedViaNpx(undefined)).toBe(false);
  });
  it("prints the npx command when started via npx", () => {
    const cmd = loginCommandFor("login", "/Users/x/.npm/_npx/abc/node_modules/wordpress-mcp-server/build/index.js", "2.0.1");
    expect(cmd).toBe("npx -y https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz login");
    expect(loginCommandFor("logout", "/h/.npm/_npx/abc/node_modules/.bin/wordpress-mcp", "2.0.1")).toMatch(/ logout$/);
  });
  it("keeps the node path form otherwise and never uses the bare package name", () => {
    expect(loginCommandFor("login", "/opt/wp/build/index.js", "2.0.1")).toBe("node /opt/wp/build/index.js login");
    expect(loginCommandFor("login", "", "2.0.1")).toBe("node <path>/build/index.js login");
    expect(loginCommandFor("login", "/opt/wp/build/index.js")).not.toMatch(/npx wordpress-mcp-server/);
  });
  it("reads the version from package.json", () => {
    expect(packageVersion()).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
