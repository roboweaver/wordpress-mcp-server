// Shared helpers for the accuweaver-mcp-auth plugin version scripts.
// Single version source: the `Version:` header in accuweaver-mcp-auth.php.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const PLUGIN_SLUG = 'accuweaver-mcp-auth';
export const PLUGIN_REL = `wordpress-plugin/${PLUGIN_SLUG}`;
export const SEMVER = /^\d+\.\d+\.\d+$/;

const HEADER_RE = /^(\s*\*\s*Version:\s*)(\S+)\s*$/m;
const STABLE_RE = /^(Stable tag:\s*)(\S+)\s*$/m;

export function pluginPaths(root = REPO_ROOT) {
  const dir = path.join(root, PLUGIN_REL);
  return { dir, php: path.join(dir, `${PLUGIN_SLUG}.php`), readme: path.join(dir, 'readme.txt') };
}

export function parseHeaderVersion(php) {
  const m = HEADER_RE.exec(php);
  return m ? m[2] : null;
}

export function parseStableTag(readme) {
  const m = STABLE_RE.exec(readme);
  return m ? m[2] : null;
}

export function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

export function nextVersion(current, spec) {
  if (!SEMVER.test(current)) throw new Error(`Current version "${current}" is not MAJOR.MINOR.PATCH`);
  const [maj, min, pat] = current.split('.').map(Number);
  if (spec === 'patch') return `${maj}.${min}.${pat + 1}`;
  if (spec === 'minor') return `${maj}.${min + 1}.0`;
  if (spec === 'major') return `${maj + 1}.0.0`;
  if (SEMVER.test(spec)) {
    if (compareVersions(spec, current) <= 0) throw new Error(`Version ${spec} must be greater than ${current}`);
    return spec;
  }
  throw new Error(`Unknown bump "${spec}": use patch, minor, major or MAJOR.MINOR.PATCH`);
}

export function setHeaderVersion(php, version) {
  if (!HEADER_RE.test(php)) throw new Error('No "Version:" header found in plugin file');
  return php.replace(HEADER_RE, `$1${version}`);
}

export function setStableTag(readme, version) {
  if (!STABLE_RE.test(readme)) throw new Error('No "Stable tag:" line found in readme.txt');
  return readme.replace(STABLE_RE, `$1${version}`);
}

/** Insert a changelog stub for `version`. Creates the section if missing. Returns text unchanged if the entry exists. */
export function addChangelogStub(readme, version, note = 'TODO: describe changes.') {
  const entry = `= ${version} =\n${note}\n`;
  if (new RegExp(`^= ${version.replace(/\./g, '\\.')} =\\s*$`, 'm').test(readme)) return readme;
  const m = /^== Changelog ==\s*\n/m.exec(readme);
  if (!m) return `${readme.replace(/\s*$/, '\n')}== Changelog ==\n${entry}`;
  const at = m.index + m[0].length;
  return `${readme.slice(0, at)}${entry}${readme.slice(at)}`;
}

export function readPluginVersions(root = REPO_ROOT) {
  const p = pluginPaths(root);
  return {
    header: parseHeaderVersion(readFileSync(p.php, 'utf8')),
    stable: parseStableTag(readFileSync(p.readme, 'utf8')),
  };
}

export function bumpPlugin(spec, { root = REPO_ROOT, note } = {}) {
  const p = pluginPaths(root);
  const php = readFileSync(p.php, 'utf8');
  const readme = readFileSync(p.readme, 'utf8');
  const current = parseHeaderVersion(php);
  if (!current) throw new Error('No "Version:" header found in plugin file');
  const version = nextVersion(current, spec);
  writeFileSync(p.php, setHeaderVersion(php, version));
  writeFileSync(p.readme, addChangelogStub(setStableTag(readme, version), version, note));
  return { from: current, to: version };
}

/** Pure check logic. `changed` = files changed vs base (repo-relative), `baseVersion` = header version at base (or null). */
export function evaluateCheck({ changed, header, stable, baseVersion }) {
  const errors = [];
  if (!header) errors.push('Version: header missing in accuweaver-mcp-auth.php');
  if (!stable) errors.push('Stable tag: missing in readme.txt');
  if (header && stable && header !== stable) {
    errors.push(`Version header (${header}) and readme Stable tag (${stable}) disagree`);
  }
  if (header && !SEMVER.test(header)) errors.push(`Version "${header}" is not MAJOR.MINOR.PATCH`);
  const shipped = changed.filter((f) => f.startsWith(`${PLUGIN_REL}/`) && !f.startsWith(`${PLUGIN_REL}/tests/`));
  if (shipped.length > 0 && baseVersion && header && SEMVER.test(header) && SEMVER.test(baseVersion)) {
    if (compareVersions(header, baseVersion) <= 0) {
      errors.push(
        `Plugin files changed (${shipped.join(', ')}) but version is ${header} (base ${baseVersion}). Run: npm run plugin:bump -- patch`,
      );
    }
  }
  return { ok: errors.length === 0, errors, shipped };
}

export function git(args, root = REPO_ROOT) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}
