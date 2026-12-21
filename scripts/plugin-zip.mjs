#!/usr/bin/env node
// Builds dist/accuweaver-mcp-auth-<version>.zip (reproducible, tests/ excluded).
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readdirSync, rmSync, statSync, utimesSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PLUGIN_SLUG, REPO_ROOT, pluginPaths, readPluginVersions } from './plugin-version.mjs';

const FIXED_TIME = new Date('2020-01-01T00:00:00Z');

function walk(dir, base = dir) {
  return readdirSync(dir)
    .sort()
    .flatMap((n) => {
      const full = path.join(dir, n);
      return statSync(full).isDirectory() ? walk(full, base) : [path.relative(base, full)];
    });
}

export function buildZip(root = REPO_ROOT) {
  const { header, stable } = readPluginVersions(root);
  if (!header || header !== stable) throw new Error(`Version mismatch (header ${header}, Stable tag ${stable})`);
  const dist = path.join(root, 'dist');
  const stage = path.join(dist, '.stage');
  const out = path.join(dist, `${PLUGIN_SLUG}-${header}.zip`);
  rmSync(stage, { recursive: true, force: true });
  rmSync(out, { force: true });
  mkdirSync(path.join(stage, PLUGIN_SLUG), { recursive: true });
  cpSync(pluginPaths(root).dir, path.join(stage, PLUGIN_SLUG), {
    recursive: true,
    filter: (src) => path.basename(src) !== 'tests' && path.basename(src) !== '.DS_Store',
  });
  const files = walk(stage).map((f) => f.split(path.sep).join('/'));
  for (const f of files) utimesSync(path.join(stage, f), FIXED_TIME, FIXED_TIME);
  // -X drops extra attributes, -D omits directory entries; sorted file list gives a stable order.
  execFileSync('zip', ['-X', '-D', '-q', out, ...files], { cwd: stage, env: { ...process.env, TZ: 'UTC' } });
  rmSync(stage, { recursive: true, force: true });
  return path.relative(root, out);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    console.log(`Built ${buildZip()}`);
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
