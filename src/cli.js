#!/usr/bin/env node
// cli.js — command-line interface for the password manager.
//
//   pm init                       create a new vault
//   pm unlock [--ttl SECONDS]     start a session, print a session token
//   pm lock                       end the session
//   pm status                     vault path, lock state, item count
//   pm add [--name ... --generate]     add a credential (interactive if no flags)
//   pm get <query> [--field F] [--reveal] [--copy] [--json]   fetch a credential
//   pm list [--json]              list stored item names
//   pm edit <query> [--field ...] [--clear a,b]   change a credential
//   pm rm  <query> [--yes]        delete a credential
//   pm generate [--length N | --passphrase --words N] [--copy]   make a password
//   pm passwd                     change the master password
//   pm export [--out FILE] [--yes]     decrypt the whole vault to JSON (dangerous)
//   pm import <FILE>              import items from a pm export
//   pm serve [--port N]           local web UI on 127.0.0.1
//
// Session token: pass --session <token> or set $PM_SESSION.

import {
  ask,
  askSecret,
  askNewSecret,
  fail,
  copyToClipboard,
  vaultPath,
  sessionTtl,
  closeInput,
} from './util.js';
import {
  vaultExists,
  loadVault,
  saveVault,
  createVault,
  unlockWithPassword,
  changeMasterPassword,
  decryptItems,
  addItem,
  updateItem,
  removeItem,
  findItems,
  FIELDS,
} from './vault.js';
import { unlock, resolveDek, lock, sessionStatus } from './session.js';
import { generatePassword, generatePassphrase, strengthLabel, estimateBits } from './generator.js';
import { startSyncServer, runSync, loadSyncConfig, saveSyncConfig } from './sync-server.js';
import { importItems } from './import.js';

const BOOL_FLAGS = new Set([
  'generate', 'copy', 'json', 'reveal', 'yes', 'quiet', 'passphrase',
  'capitalize', 'number', 'help', 'version', 'force', 'no-symbols',
  'no-digits', 'no-upper', 'no-lower', 'no-ambiguous',
]);

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h') { flags.help = true; continue; }
    if (a === '-v') { flags.version = true; continue; }
    if (a.startsWith('--')) {
      let key = a.slice(2);
      if (key.includes('=')) {
        const idx = key.indexOf('=');
        flags[key.slice(0, idx)] = key.slice(idx + 1);
      } else if (BOOL_FLAGS.has(key)) {
        flags[key] = true;
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--')) flags[key] = true;
        else { flags[key] = next; i++; }
      }
    } else {
      positionals.push(a);
    }
  }
  return { positionals, flags };
}

// --- helpers ---------------------------------------------------------------

function getToken(flags) {
  return flags.session || process.env.PM_SESSION || '';
}

function requireUnlocked(flags) {
  const vault = loadVault();
  const dek = resolveDek(getToken(flags));
  return { vault, dek };
}

function resolveOne(vault, dek, query, { allowMany = false } = {}) {
  const matches = findItems(vault, dek, query);
  if (matches.length === 0) throw new Error(`no item matching "${query}"`);
  if (matches.length > 1 && !allowMany) {
    const names = matches.map((m) => `  - ${m.name}`).join('\n');
    throw new Error(`"${query}" matches ${matches.length} items — be more specific:\n${names}`);
  }
  return allowMany ? matches : matches[0];
}

function mask(s) {
  return s ? '•'.repeat(Math.min(s.length, 12)) : '';
}

function printItem(item, { reveal = false } = {}) {
  const lines = [`name:     ${item.name}`];
  if (item.username) lines.push(`username: ${item.username}`);
  if (item.password) lines.push(`password: ${reveal ? item.password : mask(item.password)}`);
  if (item.url) lines.push(`url:      ${item.url}`);
  if (item.totp) lines.push(`totp:     ${reveal ? item.totp : '(hidden)'}`);
  if (item.notes) lines.push(`notes:    ${item.notes}`);
  lines.push(`updated:  ${item.updatedAt}`);
  process.stdout.write(lines.join('\n') + '\n');
}

function collectFields(flags) {
  const payload = {};
  for (const f of FIELDS) if (flags[f] !== undefined && flags[f] !== true) payload[f] = flags[f];
  return payload;
}

function genFromFlags(flags) {
  if (flags.passphrase) {
    return generatePassphrase({
      words: flags.words ? parseInt(flags.words, 10) : 6,
      separator: flags.separator || '-',
      capitalize: !!flags.capitalize,
      number: !!flags.number,
    });
  }
  return generatePassword({
    length: flags.length ? parseInt(flags.length, 10) : 20,
    lower: !flags['no-lower'],
    upper: !flags['no-upper'],
    digits: !flags['no-digits'],
    symbols: !flags['no-symbols'],
    excludeAmbiguous: !!flags['no-ambiguous'],
  });
}

// --- commands --------------------------------------------------------------

const commands = {
  async init(_pos, flags) {
    if (vaultExists() && !flags.force) {
      fail(`a vault already exists at ${vaultPath()} (use --force to overwrite — DESTROYS it)`);
    }
    process.stdout.write(
      'Choose a strong master password. It is the ONLY thing that can decrypt your\n' +
      'vault — it is never stored and CANNOT be recovered. Write it down somewhere safe.\n\n'
    );
    const pw = await askNewSecret('master password');
    createVault(pw);
    process.stdout.write(`\nvault created at ${vaultPath()}\n`);
    process.stdout.write('next: run "pm unlock" to start a session.\n');
  },

  async unlock(_pos, flags) {
    const vault = loadVault();
    const pw = await askSecret('Master password: ');
    let dek;
    try {
      dek = unlockWithPassword(pw, vault);
    } catch (e) {
      fail(e.message);
    }
    const ttl = flags.ttl ? parseInt(flags.ttl, 10) : sessionTtl();
    const token = unlock(dek, ttl);
    dek.fill(0);
    if (flags.quiet) {
      process.stdout.write(token + '\n');
      return;
    }
    const mins = Math.round(ttl / 60);
    process.stdout.write(`\nunlocked for ${mins} min. Set this token in your shell:\n\n`);
    if (process.platform === 'win32') {
      process.stdout.write(`  PowerShell:  $env:PM_SESSION = "${token}"\n`);
      process.stdout.write(`  cmd.exe:     set PM_SESSION=${token}\n`);
    } else {
      process.stdout.write(`  export PM_SESSION="${token}"\n`);
    }
    process.stdout.write('\nthen use "pm get <name>", "pm list", etc. Run "pm lock" when done.\n');
  },

  lock() {
    lock();
    process.stdout.write('locked.\n');
  },

  status() {
    const p = vaultPath();
    if (!vaultExists()) {
      process.stdout.write(`no vault (expected at ${p}). Run "pm init".\n`);
      return;
    }
    const vault = loadVault();
    const s = sessionStatus();
    process.stdout.write(`vault:   ${p}\n`);
    process.stdout.write(`items:   ${vault.items.length}\n`);
    if (s.unlocked) {
      const left = Math.max(0, Math.round((s.expiresAt - Date.now()) / 1000));
      process.stdout.write(`state:   unlocked (${Math.floor(left / 60)}m ${left % 60}s left)\n`);
    } else {
      process.stdout.write(`state:   locked${s.expired ? ' (session expired)' : ''}\n`);
    }
  },

  async add(_pos, flags) {
    const { vault, dek } = requireUnlocked(flags);
    const payload = collectFields(flags);
    const interactive = process.stdin.isTTY; // only prompt at a real terminal

    if (!payload.name && interactive) payload.name = (await ask('Name (e.g. github): ')).trim();
    if (!payload.name) fail('name is required (pass --name)');
    if (interactive && flags.username === undefined && !payload.username)
      payload.username = (await ask('Username/email (optional): ')).trim() || undefined;

    if (flags.generate) {
      const { password, entropyBits } = genFromFlags(flags);
      payload.password = password;
      process.stdout.write(`generated password (${entropyBits} bits, ${strengthLabel(entropyBits)}): ${password}\n`);
    } else if (interactive && flags.password === undefined && !payload.password) {
      const pw = await askSecret('Password (blank to skip): ');
      if (pw) payload.password = pw;
    }
    if (interactive && flags.url === undefined && !payload.url)
      payload.url = (await ask('URL (optional): ')).trim() || undefined;
    if (interactive && flags.notes === undefined && !payload.notes)
      payload.notes = (await ask('Notes (optional): ')).trim() || undefined;

    const item = addItem(vault, dek, payload);
    saveVault(vault);
    dek.fill(0);
    process.stdout.write(`saved "${item.name}".\n`);
  },

  async get(pos, flags) {
    const query = pos[0];
    if (!query) fail('usage: pm get <name> [--field password] [--reveal] [--copy] [--json]');
    const { vault, dek } = requireUnlocked(flags);
    const item = resolveOne(vault, dek, query);
    dek.fill(0);

    if (flags.field) {
      const val = item[flags.field];
      if (val === undefined) fail(`item "${item.name}" has no field "${flags.field}"`);
      if (flags.copy) {
        copyToClipboard(val) ? process.stdout.write('(copied to clipboard)\n')
                             : process.stdout.write(val + '\n');
      } else {
        process.stdout.write(val + '\n'); // raw — scriptable
      }
      return;
    }
    if (flags.json) {
      process.stdout.write(JSON.stringify(item, null, 2) + '\n');
      return;
    }
    printItem(item, { reveal: flags.reveal });
    if (flags.copy && item.password) {
      if (copyToClipboard(item.password)) process.stdout.write('(password copied to clipboard)\n');
    }
  },

  list(_pos, flags) {
    const { vault, dek } = requireUnlocked(flags);
    const items = decryptItems(vault, dek).sort((a, b) =>
      (a.name || '').localeCompare(b.name || '')
    );
    dek.fill(0);
    if (flags.json) {
      const safe = items.map(({ password, totp, notes, ...rest }) => rest);
      process.stdout.write(JSON.stringify(safe, null, 2) + '\n');
      return;
    }
    if (items.length === 0) {
      process.stdout.write('(vault is empty — add one with "pm add")\n');
      return;
    }
    for (const i of items) {
      const extra = i.username ? `  (${i.username})` : '';
      process.stdout.write(`${i.name}${extra}\n`);
    }
    process.stdout.write(`\n${items.length} item(s).\n`);
  },

  async edit(pos, flags) {
    const query = pos[0];
    if (!query) fail('usage: pm edit <name> [--username ... --password ... --clear notes,url]');
    const { vault, dek } = requireUnlocked(flags);
    const item = resolveOne(vault, dek, query);

    const patch = collectFields(flags);
    if (flags.generate) {
      const { password, entropyBits } = genFromFlags(flags);
      patch.password = password;
      process.stdout.write(`new generated password (${entropyBits} bits): ${password}\n`);
    }
    if (flags.clear) for (const f of String(flags.clear).split(',')) patch[f.trim()] = null;
    if (Object.keys(patch).length === 0) fail('nothing to change — pass --field value or --clear');

    const updated = updateItem(vault, dek, item.id, patch);
    saveVault(vault);
    dek.fill(0);
    process.stdout.write(`updated "${updated.name}".\n`);
  },

  async rm(pos, flags) {
    const query = pos[0];
    if (!query) fail('usage: pm rm <name> [--yes]');
    const { vault, dek } = requireUnlocked(flags);
    const item = resolveOne(vault, dek, query);
    dek.fill(0);
    if (!flags.yes) {
      const a = await ask(`Delete "${item.name}"? This cannot be undone. [y/N] `);
      if (a.trim().toLowerCase() !== 'y') return process.stdout.write('cancelled.\n');
    }
    removeItem(vault, item.id);
    saveVault(vault);
    process.stdout.write(`deleted "${item.name}".\n`);
  },

  audit(_pos, flags) {
    const { vault, dek } = requireUnlocked(flags);
    const items = decryptItems(vault, dek).filter((i) => i.password);
    dek.fill(0);

    // Group by password value to find reuse.
    const byPassword = new Map();
    for (const i of items) {
      if (!byPassword.has(i.password)) byPassword.set(i.password, []);
      byPassword.get(i.password).push(i.name);
    }
    const reused = [...byPassword.values()].filter((names) => names.length > 1);
    const weak = items
      .map((i) => ({ name: i.name, bits: estimateBits(i.password), len: i.password.length }))
      .filter((i) => i.bits < 60)
      .sort((a, b) => a.bits - b.bits);

    if (flags.json) {
      process.stdout.write(JSON.stringify({ total: items.length, reused, weak }, null, 2) + '\n');
      return;
    }

    process.stdout.write(`audited ${items.length} item(s) with passwords.\n\n`);
    if (reused.length === 0) process.stdout.write('✓ no reused passwords.\n');
    else {
      process.stdout.write(`⚠ ${reused.length} password(s) REUSED across multiple sites:\n`);
      for (const names of reused) process.stdout.write(`   • ${names.join(', ')}\n`);
    }
    process.stdout.write('\n');
    if (weak.length === 0) process.stdout.write('✓ no weak passwords (all >= 60 bits est.).\n');
    else {
      process.stdout.write(`⚠ ${weak.length} weak password(s) (rotate these first):\n`);
      for (const w of weak)
        process.stdout.write(`   • ${w.name}  (~${w.bits} bits, ${w.len} chars — ${strengthLabel(w.bits)})\n`);
    }
    process.stdout.write(
      '\nnext: for each flagged item, generate a new one and update it, e.g.\n' +
      '  pm edit <name> --generate --length 20\n' +
      'then change it on the site (the Chrome extension can autofill the new value).\n'
    );
  },

  generate(_pos, flags) {
    const { password, entropyBits } = genFromFlags(flags);
    if (flags.copy && copyToClipboard(password)) {
      process.stdout.write(`(copied) ${entropyBits} bits — ${strengthLabel(entropyBits)}\n`);
    } else {
      process.stdout.write(password + '\n');
      if (!flags.quiet)
        process.stderr.write(`${entropyBits} bits — ${strengthLabel(entropyBits)}\n`);
    }
  },

  async passwd() {
    const vault = loadVault();
    const cur = await askSecret('Current master password: ');
    try {
      unlockWithPassword(cur, vault); // verify before asking for the new one
    } catch (e) {
      fail(e.message);
    }
    const next = await askNewSecret('new master password');
    changeMasterPassword(vault, cur, next);
    saveVault(vault);
    lock(); // old session tokens no longer valid conceptually; force re-unlock
    process.stdout.write('master password changed. Run "pm unlock" again.\n');
  },

  async export(_pos, flags) {
    const { vault, dek } = requireUnlocked(flags);
    if (!flags.yes) {
      process.stderr.write(
        'WARNING: this writes ALL your passwords in PLAINTEXT to a file.\n' +
        'Delete it securely afterwards. Pass --yes to proceed.\n'
      );
      return;
    }
    const items = decryptItems(vault, dek);
    dek.fill(0);
    const out = flags.out || `export-${Date.now()}.json`;
    const { writeFileAtomic } = await import('./util.js');
    writeFileAtomic(out, JSON.stringify({ exportedAt: new Date().toISOString(), items }, null, 2));
    process.stdout.write(`exported ${items.length} item(s) to ${out} (PLAINTEXT — handle carefully)\n`);
  },

  async import(pos, flags) {
    const file = pos[0];
    if (!file) fail('usage: pm import <file.csv|file.json>   (Chrome/Edge/Bitwarden CSV or pm JSON)');
    const { vault, dek } = requireUnlocked(flags);
    const fs = await import('node:fs');
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch {
      fail(`could not read ${file}`);
    }
    let items;
    try {
      items = importItems(text, flags.format);
    } catch (e) {
      fail(`could not parse ${file}: ${e.message}`);
    }
    let n = 0;
    for (const it of items) {
      if (!it.name) continue;
      addItem(vault, dek, it);
      n++;
    }
    saveVault(vault);
    dek.fill(0);
    process.stdout.write(`imported ${n} item(s) from ${file}.\n`);
  },

  async serve(_pos, flags) {
    const { startServer } = await import('./server.js');
    await startServer(flags);
  },

  async 'sync-server'(_pos, flags) {
    await startSyncServer(flags);
  },

  async sync(_pos, flags) {
    const s = await runSync(flags);
    process.stdout.write(`synced. ${s.itemsAfter} item(s) now in the vault (was ${s.itemsBefore}).\n`);
  },

  'sync-config'(_pos, flags) {
    const cfg = loadSyncConfig();
    if (flags.url) cfg.url = String(flags.url).replace(/\/$/, '');
    if (flags.token) cfg.token = String(flags.token);
    saveSyncConfig(cfg);
    process.stdout.write(
      `sync config saved: url=${cfg.url || '(unset)'} token=${cfg.token ? '(set)' : '(unset)'}\n`
    );
  },

  help() {
    process.stdout.write(HELP);
  },

  version() {
    process.stdout.write('vault-pm 1.0.0\n');
  },
};

const HELP = `vault-pm — local-first, zero-knowledge password manager

USAGE
  pm <command> [options]

COMMANDS
  init                     create a new vault (asks for a master password)
  unlock [--ttl SECONDS]   start a session; prints a token for $PM_SESSION
  lock                     end the session
  status                   show vault path, lock state, item count

  add [--generate]         add a credential (interactive; flags: --name --username
                           --password --url --notes --totp)
  get <name> [--field F]   show a credential; --field password prints it raw,
                           --reveal shows masked fields, --copy copies the password
  list [--json]            list item names
  edit <name> ...          change fields (--password ... --clear notes,url --generate)
  rm  <name> [--yes]       delete a credential
  audit [--json]           flag reused & weak passwords (rotation checklist)

  generate [--length N]    random password; --passphrase --words N for a passphrase,
                           --no-symbols/--no-ambiguous etc., --copy to clipboard
  passwd                   change the master password
  export --out F --yes     dump the vault to PLAINTEXT json (backup/migration)
  import <F>               import a CSV (Chrome/Edge/Bitwarden) or a pm JSON export
  serve [--port N]         local web UI (starts locked; unlock in the browser)

  sync-server [--port N]   run the sync hub over Tailscale; prints a token
  sync-config --url U --token T   point this device at the hub
  sync                     push + pull + merge this device's vault with the hub

SESSION
  Most commands need an unlocked session. Run "pm unlock", set the printed token
  in $PM_SESSION (or pass --session <token>), then run commands until it expires.

ENV
  PM_HOME          vault directory (default ~/.pm)
  PM_VAULT         explicit vault file path
  PM_SESSION       active session token
  PM_SESSION_TTL   default unlock lifetime in seconds (default 900)
`;

// --- entry point -----------------------------------------------------------

async function main() {
  const argv = process.argv.slice(2);
  const { positionals, flags } = parseArgs(argv);
  const cmd = positionals.shift();

  if (flags.version && !cmd) return commands.version();
  if (!cmd || flags.help && !commands[cmd]) return commands.help();
  const handler = commands[cmd];
  if (!handler) fail(`unknown command "${cmd}" — run "pm help"`);
  if (flags.help) return commands.help();

  try {
    await handler(positionals, flags);
  } catch (e) {
    fail(e.message || String(e));
  } finally {
    // Long-running servers keep stdin; every other command is done, so release it.
    if (cmd !== 'serve' && cmd !== 'sync-server') closeInput();
  }
}

main();
