#!/usr/bin/env node
// Usage: npm run plugin:bump -- <patch|minor|major|X.Y.Z> [--no-zip]
// Bumps the plugin version (header + Stable tag), adds a changelog stub, builds dist/accuweaver-mcp-auth-<version>.zip.
import { bumpPlugin } from './plugin-version.mjs';
import { buildZip } from './plugin-zip.mjs';

const args = process.argv.slice(2);
const spec = args.find((a) => !a.startsWith('--'));
if (!spec) {
  console.error('Usage: plugin-bump.mjs <patch|minor|major|X.Y.Z> [--no-zip]');
  process.exit(2);
}
try {
  const { from, to } = bumpPlugin(spec);
  console.log(`Version ${from} -> ${to} (plugin header, readme Stable tag, changelog stub)`);
  console.log('Edit the "TODO" changelog line in readme.txt, then run: npm run plugin:zip');
  if (!args.includes('--no-zip')) console.log(`Built ${buildZip()}`);
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
