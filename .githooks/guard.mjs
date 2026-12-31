// guard.mjs — refuses to commit or push anything that looks like a vault, a
// password export or a sync token. It reads file contents as well as names, so
// a renamed vault or a forced "git add -f" is still caught.
//
//   node .githooks/guard.mjs commit            checks staged files
//   node .githooks/guard.mjs push <refs        checks every commit about to leave

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

const git = (...args) => execFileSync('git', args, { maxBuffer: 256 * 1024 * 1024 });

const BAD_NAME = /(\.csv|\.vault|\.env(\.[^/]*)?)$|(^|\/)(vault[^/]*\.json[^/]*|sync\.json|session\.json|export-[^/]*\.json)$/i;
const BAD_CONTENT = [
  [/"wrappedKey"\s*:\s*\{\s*"iv"\s*:\s*"/, 'an encrypted vault'],
  [/^\s*\{\s*"exportedAt"\s*:/, 'a plaintext vault export'],
  [/^\s*\{\s*"encrypted"\s*:\s*(true|false)\b/, 'a Bitwarden export'],
  [/^\uFEFF?"?(name|title|folder|url)"?,[^\r\n]*password/i, 'a password CSV'],
  [/^\s*\{\s*"(token|url)"\s*:\s*"[^"]+"[^{}]*\}\s*$/, 'a sync token'],
];

function reason(path, blob) {
  if (BAD_NAME.test(path)) return 'its name is reserved for vaults, exports and secrets';
  const text = git('cat-file', 'blob', blob).toString('utf8');
  return BAD_CONTENT.find(([re]) => re.test(text))?.[1];
}

// Raw diff records: ":mode mode sha sha status\0path\0"
function changed(...args) {
  const parts = git(...args, '-r', '-z', '--raw', '--no-abbrev', '--no-renames', '--diff-filter=AMT').toString('utf8').split('\0');
  const out = [];
  for (let i = 0; i + 1 < parts.length; i++) {
    const m = /^:\d+ (\d+) [0-9a-f]+ ([0-9a-f]+) /.exec(parts[i]);
    if (m && m[1] !== '160000') out.push([parts[i + 1], m[2]]);
  }
  return out;
}

let files = [];
if (process.argv[2] === 'push') {
  for (const line of fs.readFileSync(0, 'utf8').split('\n').filter(Boolean)) {
    const sha = line.split(' ')[1];
    if (/^0+$/.test(sha)) continue; // deleting a branch sends nothing
    for (const c of git('rev-list', sha, '--not', '--remotes').toString().split('\n').filter(Boolean))
      files.push(...changed('diff-tree', '--root', '-m', '--no-commit-id', c));
  }
} else {
  files = changed('diff-index', '--cached', 'HEAD');
}

const bad = files.map(([p, b]) => [p, reason(p, b)]).filter(([, why]) => why);
if (bad.length) {
  console.error('\nBLOCKED: this would put password data into git.\n');
  for (const [p, why] of new Map(bad)) console.error(`  ${p}  (${why})`);
  console.error('\nNothing was sent. Move the file out of this folder and try again.\n');
  process.exit(1);
}
