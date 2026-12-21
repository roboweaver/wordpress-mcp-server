#!/usr/bin/env node
// Usage: node scripts/plugin-check.mjs [--base <ref>]   (default base: origin/main, falls back to main)
// Fails if header Version and readme Stable tag disagree, or if shipped plugin files
// (everything under wordpress-plugin/accuweaver-mcp-auth/ except tests/) changed vs base without a higher version.
import { PLUGIN_REL, evaluateCheck, git, readPluginVersions, parseHeaderVersion } from './plugin-version.mjs';

const i = process.argv.indexOf('--base');
let base = i > -1 ? process.argv[i + 1] : null;
try {
  if (!base) {
    base = 'origin/main';
    try { git(['rev-parse', '--verify', '-q', base]); } catch { base = 'main'; }
  }
  const mergeBase = git(['merge-base', base, 'HEAD']).trim();
  const changed = git(['diff', '--name-only', `${mergeBase}`, 'HEAD', '--', 'wordpress-plugin/']).split('\n').filter(Boolean);
  let baseVersion = null;
  try {
    baseVersion = parseHeaderVersion(git(['show', `${mergeBase}:${PLUGIN_REL}/accuweaver-mcp-auth.php`]));
  } catch { /* plugin did not exist at base */ }
  const { header, stable } = readPluginVersions();
  const result = evaluateCheck({ changed, header, stable, baseVersion });
  if (!result.ok) {
    result.errors.forEach((e) => console.error(`ERROR: ${e}`));
    process.exit(1);
  }
  console.log(`OK: version ${header} (base ${baseVersion ?? 'none'}), ${result.shipped.length} shipped plugin file(s) changed.`);
} catch (e) {
  console.error(`plugin-check failed: ${e.message}`);
  process.exit(2);
}
