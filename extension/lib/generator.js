// extension/lib/generator.js — CSPRNG password generation (char-based) for the
// browser. Mirrors the desktop generator's approach.

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/';
const AMBIGUOUS = new Set("O0oIl1|`'\"".split(''));

// Unbiased index in [0, max) via rejection sampling on the CSPRNG.
function randIndex(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let x;
  do {
    crypto.getRandomValues(buf);
    x = buf[0];
  } while (x >= limit);
  return x % max;
}

export function generatePassword(opts = {}) {
  const {
    length = 20,
    lower = true,
    upper = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = false,
  } = opts;

  let pools = [];
  if (lower) pools.push(LOWER);
  if (upper) pools.push(UPPER);
  if (digits) pools.push(DIGITS);
  if (symbols) pools.push(SYMBOLS);
  if (excludeAmbiguous)
    pools = pools.map((p) => p.split('').filter((c) => !AMBIGUOUS.has(c)).join(''));
  pools = pools.filter((p) => p.length);
  if (!pools.length) throw new Error('enable at least one character type');

  const full = pools.join('');
  const chars = [];
  if (length >= pools.length) for (const p of pools) chars.push(p[randIndex(p.length)]);
  while (chars.length < length) chars.push(full[randIndex(full.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  const entropyBits = Math.round(length * Math.log2(full.length) * 10) / 10;
  return { password: chars.join(''), entropyBits };
}

export function estimateBits(password) {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  return Math.round(password.length * Math.log2(pool || 1) * 10) / 10;
}
