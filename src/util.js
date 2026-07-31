// util.js — filesystem paths, encoding, terminal input, and OS hardening.
// No crypto here; this is the glue around the pure core.

import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import readline from 'node:readline';
import { execFileSync } from 'node:child_process';

// ---------------------------------------------------------------------------
// Paths & config
// ---------------------------------------------------------------------------
//
// Everything lives under a single home directory (default: ~/.pm), overridable
// so you can keep a work vault and a personal vault side by side:
//   PM_HOME          base directory (default ~/.pm)
//   PM_VAULT         explicit path to the vault file (overrides PM_HOME)
//   PM_SESSION_TTL   unlock lifetime in seconds (default 900 = 15 min)

export function baseDir() {
  return process.env.PM_HOME || path.join(os.homedir(), '.pm');
}

export function vaultPath() {
  return process.env.PM_VAULT || path.join(baseDir(), 'vault.json');
}

export function sessionPath() {
  return path.join(baseDir(), 'session.json');
}

export function sessionTtl() {
  const n = parseInt(process.env.PM_SESSION_TTL || '', 10);
  return Number.isFinite(n) && n > 0 ? n : 900;
}

// Create the base dir if needed and lock it down ONCE, at creation. On Windows
// the directory's inheritable ACL then applies to every file created inside it,
// so we never need to run icacls per file (which is both slow and — with the
// wrong flags — able to lock us out of our own vault).
export function ensureBaseDir() {
  const dir = baseDir();
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
    hardenDir(dir);
  }
  return dir;
}

// Best-effort: restrict a directory to the current user only. Never throws.
export function hardenDir(dir) {
  try {
    if (process.platform === 'win32') {
      const user = process.env.USERNAME || process.env.USER;
      if (user) {
        // (OI)(CI) makes the grant inheritable by files & subdirs created later.
        execFileSync('icacls', [dir, '/inheritance:r', '/grant:r', `${user}:(OI)(CI)F`], {
          stdio: 'ignore',
        });
      }
    } else {
      fs.chmodSync(dir, 0o700);
    }
  } catch {
    /* non-fatal */
  }
}

// Write a file atomically (temp file + rename) so a crash mid-write can't
// corrupt the vault. Files inside the hardened base dir inherit its ACL on
// Windows; on POSIX we set 0600 explicitly.
export function writeFileAtomic(file, data) {
  ensureBaseDir();
  const dir = path.dirname(file);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file);
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(file, 0o600);
    } catch {
      /* non-fatal */
    }
  }
}

// ---------------------------------------------------------------------------
// Encoding — buffers <-> base64 for JSON storage
// ---------------------------------------------------------------------------

export const b64 = (buf) => Buffer.from(buf).toString('base64');
export const unb64 = (str) => Buffer.from(str, 'base64');

// Serialize / restore an {iv, ct, tag} AES-GCM payload to base64 strings.
export const encPayloadToJson = ({ iv, ct, tag }) => ({ iv: b64(iv), ct: b64(ct), tag: b64(tag) });
export const encPayloadFromJson = ({ iv, ct, tag }) => ({
  iv: unb64(iv),
  ct: unb64(ct),
  tag: unb64(tag),
});

// ---------------------------------------------------------------------------
// Terminal input
// ---------------------------------------------------------------------------

// Control codes we care about in raw mode.
const CODE = { CTRL_C: 3, CTRL_D: 4, BACKSPACE: 8, LF: 10, CR: 13, DEL: 127 };

// --- shared reader for NON-interactive (piped) stdin -----------------------
// A single readline interface owns piped stdin so that several sequential
// prompts (e.g. password + confirm) can each pull the next line without losing
// buffered input — the failure mode of creating one interface per prompt.
let _rl = null;
const _queue = [];
const _waiters = [];
let _ended = false;

function sharedReader() {
  if (_rl) return;
  _rl = readline.createInterface({ input: process.stdin });
  _rl.on('line', (line) => {
    const w = _waiters.shift();
    if (w) w(line);
    else _queue.push(line);
  });
  _rl.on('close', () => {
    _ended = true;
    while (_waiters.length) _waiters.shift()('');
  });
}

function nextLine() {
  sharedReader();
  return new Promise((resolve) => {
    if (_queue.length) return resolve(_queue.shift());
    if (_ended) return resolve('');
    _waiters.push(resolve);
  });
}

/** Release piped stdin so the process can exit once work is done. */
export function closeInput() {
  if (_rl) {
    _rl.close();
    _rl = null;
  }
}

/** Prompt for a normal (echoed) line of input. */
export function ask(question) {
  if (!process.stdin.isTTY) {
    process.stdout.write(question);
    return nextLine();
  }
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

/**
 * Prompt for a secret without echoing it. Masks each character with '*' when
 * stdin is an interactive TTY; falls back to a plain (unmasked) line read when
 * piped, so scripts can supply secrets on stdin.
 */
export function askSecret(question) {
  const { stdin, stdout } = process;

  if (!stdin.isTTY) {
    // Piped input: read a line silently (no prompt echo, so stdout stays clean
    // for scriptable output like `unlock --quiet`).
    return nextLine();
  }

  return new Promise((resolve, reject) => {
    stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let value = '';
    const finish = (fn, arg) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      stdout.write('\n');
      fn(arg);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        const code = ch.codePointAt(0);
        if (code === CODE.CR || code === CODE.LF || code === CODE.CTRL_D) {
          return finish(resolve, value);
        }
        if (code === CODE.CTRL_C) {
          return finish(reject, new Error('cancelled'));
        }
        if (code === CODE.BACKSPACE || code === CODE.DEL) {
          if (value.length > 0) {
            value = value.slice(0, -1);
            stdout.write('\b \b');
          }
          continue;
        }
        if (code >= 32) {
          value += ch;
          stdout.write('*');
        }
      }
    };
    stdin.on('data', onData);
  });
}

/** Prompt for a secret twice and confirm the two entries match. */
export async function askNewSecret(label = 'master password') {
  const a = await askSecret(`Enter ${label}: `);
  const b = await askSecret(`Confirm ${label}: `);
  if (a !== b) throw new Error(`${label} entries did not match`);
  if (a.length === 0) throw new Error(`${label} cannot be empty`);
  return a;
}

// ---------------------------------------------------------------------------
// Small output helpers
// ---------------------------------------------------------------------------

export function fail(message, code = 1) {
  process.stderr.write(`error: ${message}\n`);
  process.exit(code);
}

export function copyToClipboard(text) {
  try {
    if (process.platform === 'win32') {
      execFileSync('clip', { input: Buffer.from(text, 'utf8') });
    } else if (process.platform === 'darwin') {
      execFileSync('pbcopy', { input: Buffer.from(text, 'utf8') });
    } else {
      execFileSync('xclip', ['-selection', 'clipboard'], { input: Buffer.from(text, 'utf8') });
    }
    return true;
  } catch {
    return false;
  }
}
