import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
// @ts-expect-error plain ESM script without types
import * as v from './plugin-version.mjs';
// @ts-expect-error plain ESM script without types
import { buildZip } from './plugin-zip.mjs';

const PHP = ` * Version:           0.1.0\n * Requires at least: 6.4\n`;
const README = `=== X ===\nStable tag: 0.1.0\n== Description ==\nd\n== Changelog ==\n= 0.1.0 =\nInitial release.\n`;
const R = 'wordpress-plugin/accuweaver-mcp-auth';

describe('version helpers', () => {
  it('bumps patch/minor/major and explicit versions', () => {
    expect(v.nextVersion('0.1.0', 'patch')).toBe('0.1.1');
    expect(v.nextVersion('0.1.9', 'minor')).toBe('0.2.0');
    expect(v.nextVersion('0.1.9', 'major')).toBe('1.0.0');
    expect(v.nextVersion('0.1.0', '0.3.0')).toBe('0.3.0');
    expect(() => v.nextVersion('0.2.0', '0.1.0')).toThrow();
    expect(() => v.nextVersion('0.2.0', 'bogus')).toThrow();
  });

  it('updates header and stable tag and adds changelog entry', () => {
    expect(v.parseHeaderVersion(v.setHeaderVersion(PHP, '0.2.0'))).toBe('0.2.0');
    expect(v.parseStableTag(v.setStableTag(README, '0.2.0'))).toBe('0.2.0');
    const cl = v.addChangelogStub(README, '0.2.0');
    expect(cl).toMatch(/== Changelog ==\n= 0.2.0 =\nTODO[^\n]*\n= 0.1.0 =/);
    expect(v.addChangelogStub(cl, '0.2.0')).toBe(cl);
  });

  it('creates the changelog section when missing', () => {
    const out = v.addChangelogStub('Stable tag: 0.1.0\n', '0.2.0');
    expect(out).toContain('== Changelog ==\n= 0.2.0 =');
  });
});

describe('evaluateCheck', () => {
  const ok = { header: '0.2.0', stable: '0.2.0', baseVersion: '0.1.0' };
  it('passes with bump', () => {
    expect(v.evaluateCheck({ ...ok, changed: [`${R}/readme.txt`] }).ok).toBe(true);
  });
  it('fails shipped change without bump (php and readme)', () => {
    for (const f of ['accuweaver-mcp-auth.php', 'readme.txt']) {
      const r = v.evaluateCheck({ header: '0.1.0', stable: '0.1.0', baseVersion: '0.1.0', changed: [`${R}/${f}`] });
      expect(r.ok).toBe(false);
    }
  });
  it('ignores tests-only and unrelated changes', () => {
    const base = { header: '0.1.0', stable: '0.1.0', baseVersion: '0.1.0' };
    expect(v.evaluateCheck({ ...base, changed: [`${R}/tests/run.php`, 'src/a.ts'] }).ok).toBe(true);
  });
  it('fails when fields disagree', () => {
    expect(v.evaluateCheck({ ...ok, stable: '0.1.0', changed: [] }).ok).toBe(false);
  });
});

describe('bump, zip and check end to end', () => {
  const dirs: string[] = [];
  afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));

  function fixture() {
    const root = mkdtempSync(path.join(os.tmpdir(), 'plugin-'));
    dirs.push(root);
    const dir = path.join(root, R);
    mkdirSync(path.join(dir, 'tests'), { recursive: true });
    writeFileSync(path.join(dir, 'accuweaver-mcp-auth.php'), `<?php\n/**\n${PHP} */\n`);
    writeFileSync(path.join(dir, 'readme.txt'), README);
    writeFileSync(path.join(dir, 'tests/run.php'), '<?php\n');
    return root;
  }

  it('bumps files in place', () => {
    const root = fixture();
    expect(v.bumpPlugin('minor', { root })).toEqual({ from: '0.1.0', to: '0.2.0' });
    expect(v.readPluginVersions(root)).toEqual({ header: '0.2.0', stable: '0.2.0' });
  });

  it('builds a reproducible zip without tests/', () => {
    const root = fixture();
    const out = buildZip(root);
    expect(out).toBe('dist/accuweaver-mcp-auth-0.1.0.zip');
    const list = execFileSync('unzip', ['-Z1', path.join(root, out)], { encoding: 'utf8' }).trim().split('\n');
    expect(list).toEqual(['accuweaver-mcp-auth/accuweaver-mcp-auth.php', 'accuweaver-mcp-auth/readme.txt']);
    const a = readFileSync(path.join(root, out));
    buildZip(root);
    expect(readFileSync(path.join(root, out)).equals(a)).toBe(true);
  });

  it('check script fails on unbumped change and passes after bump', () => {
    const root = fixture();
    cpSync(path.join(__dirname, 'plugin-version.mjs'), path.join(root, 'scripts/plugin-version.mjs'), { recursive: true });
    cpSync(path.join(__dirname, 'plugin-check.mjs'), path.join(root, 'scripts/plugin-check.mjs'));
    const git = (...a: string[]) => execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], { encoding: 'utf8' });
    git('init', '-q', '-b', 'main');
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    git('checkout', '-q', '-b', 'f');
    writeFileSync(path.join(root, R, 'accuweaver-mcp-auth.php'), `<?php\n/**\n${PHP} */\n// change\n`);
    git('commit', '-qam', 'change');
    const run = () => {
      try {
        execFileSync('node', [path.join(root, 'scripts/plugin-check.mjs'), '--base', 'main'], { cwd: root, stdio: 'pipe' });
        return 0;
      } catch (e: any) {
        return e.status;
      }
    };
    expect(run()).toBe(1);
    v.bumpPlugin('patch', { root });
    git('commit', '-qam', 'bump');
    expect(run()).toBe(0);
  });
});
