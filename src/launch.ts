import { readFileSync } from "node:fs";
import { resolve, sep } from "node:path";

/**
 * The one place that knows where releases live. Users must always run the full release URL:
 * the bare npm name "wordpress-mcp-server" belongs to an unrelated third party.
 */
export const RELEASE_URL_PATTERN = "https://github.com/roboweaver/wordpress-mcp-server/releases/download/v{version}/wordpress-mcp-server-{version}.tgz";

export function releaseUrl(version: string): string {
  return RELEASE_URL_PATTERN.split("{version}").join(version);
}

export function packageVersion(): string {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  return pkg.version;
}

/** True when the entry script lives in npm's npx cache (a `_npx` directory). */
export function startedViaNpx(script: string | undefined): boolean {
  return !!script && resolve(script).split(sep).includes("_npx");
}

/** The command that runs the given subcommand the same way this server was started. Contains no secrets. */
export function loginCommandFor(subcommand: "login" | "logout", script: string | undefined = process.argv[1], version: string = packageVersion()): string {
  if (startedViaNpx(script)) return `npx -y ${releaseUrl(version)} ${subcommand}`;
  return `node ${script ? resolve(script) : "<path>/build/index.js"} ${subcommand}`;
}
