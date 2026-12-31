// git-guard.test.js — proves the hooks refuse vaults, exports and tokens, by
// committing and pushing in a throwaway repo.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-guard-'));
after(() => fs.rmSync(root, { recursive: true, force: true }));
const repo = path.join(root, 'repo');
const git = (...a) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: repo, encoding: 'utf8' });
const write = (n, s) => fs.writeFileSync(path.join(repo, n), s);

fs.mkdirSync(repo);
spawnSync('git', ['init', '-q', '--bare', path.join(root, 'hub.git')]);
git('init', '-q', '-b', 'main');
git('remote', 'add', 'origin', path.join(root, 'hub.git'));
fs.cpSync(new URL('../.githooks', import.meta.url), path.join(repo, '.githooks'), { recursive: true });
fs.copyFileSync(new URL('../.gitignore', import.meta.url), path.join(repo, '.gitignore'));
write('ok.js', 'const a = 1;\n');
git('add', '-A');
git('commit', '-qm', 'start');
git('config', 'core.hooksPath', '.githooks');

const VAULT = JSON.stringify({ version: 2, kdf: {}, wrappedKey: { iv: 'aa', ct: 'bb', tag: 'cc' }, items: [] }, null, 2);
const CASES = {
  'vault.json': VAULT,
  'harmless-name.dat': VAULT,
  'notes.txt': 'name,url,username,password,note\na,b,c,d,\n',
  'plain.dat': '{\n  "exportedAt": "2026",\n  "items": []\n}',
  'bw.dat': '{\n  "encrypted": false,\n  "items": []\n}',
  'cfg.dat': '{\n  "token": "abc",\n  "browser": true\n}',
};

test('ordinary code commits and pushes', () => {
  write('ok.js', 'const a = 2;\n');
  git('add', '-A');
  assert.equal(git('commit', '-qm', 'ok').status, 0);
  const p = git('push', '-q', 'origin', 'main');
  assert.equal(p.status, 0, p.stderr);
});

test('exports and vault copies are ignored by name', () => {
  for (const n of ['vault.json', 'vault (1).json', 'vault.json.bak', 'Chrome Passwords.csv', 'bitwarden_export.json', 'my passwords.txt', '.env'])
    assert.equal(git('check-ignore', '-q', n).status, 0, n);
  assert.equal(git('check-ignore', '-q', 'package.json').status, 1);
});

test('a forced add is refused at commit, and at push if the commit check is skipped', () => {
  for (const [name, body] of Object.entries(CASES)) {
    write(name, body);
    git('add', '-f', name);
    const c = git('commit', '-qm', 'leak');
    assert.notEqual(c.status, 0, name);
    assert.match(c.stderr, /BLOCKED/);

    git('commit', '-qm', 'leak', '--no-verify');
    // Deleting it afterwards does not help: it is still in the history.
    git('rm', '-qf', name);
    git('commit', '-qm', 'remove');
    const p = git('push', 'origin', 'main');
    assert.notEqual(p.status, 0, name);
    assert.match(p.stderr, /BLOCKED/);
    git('reset', '-q', '--hard', 'origin/main');
  }
});
