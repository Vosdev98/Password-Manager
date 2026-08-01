// generator.js — cryptographically secure password & passphrase generation.
//
// All randomness comes from crypto.randomInt (the platform CSPRNG) which is
// unbiased over its range — no modulo skew. Entropy is reported honestly so you
// can see how strong a given setting actually is.

import { randomInt } from './crypto.js';

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/';
// Characters that are easy to confuse in some fonts.
const AMBIGUOUS = new Set('O0oIl1|`\'"'.split(''));

/**
 * Generate a random-character password.
 * @param {object} opts
 * @param {number} [opts.length=20]
 * @param {boolean} [opts.lower=true]
 * @param {boolean} [opts.upper=true]
 * @param {boolean} [opts.digits=true]
 * @param {boolean} [opts.symbols=true]
 * @param {boolean} [opts.excludeAmbiguous=false]
 * @returns {{password: string, entropyBits: number}}
 */
export function generatePassword(opts = {}) {
  const {
    length = 20,
    lower = true,
    upper = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = false,
  } = opts;

  const classes = [];
  if (lower) classes.push(LOWER);
  if (upper) classes.push(UPPER);
  if (digits) classes.push(DIGITS);
  if (symbols) classes.push(SYMBOLS);
  if (classes.length === 0) throw new Error('at least one character class must be enabled');
  if (length < 1) throw new Error('length must be >= 1');

  const filter = (s) =>
    excludeAmbiguous
      ? s
          .split('')
          .filter((c) => !AMBIGUOUS.has(c))
          .join('')
      : s;

  const pools = classes.map(filter).filter((p) => p.length > 0);
  const fullPool = pools.join('');

  // Guarantee at least one character from each selected class (when length
  // allows), then fill the rest from the full pool, then shuffle so the
  // guaranteed characters aren't in predictable positions.
  const chars = [];
  if (length >= pools.length) {
    for (const pool of pools) chars.push(pool[randomInt(pool.length)]);
  }
  while (chars.length < length) chars.push(fullPool[randomInt(fullPool.length)]);
  shuffle(chars);

  const entropyBits = length * Math.log2(fullPool.length);
  return { password: chars.join(''), entropyBits: round(entropyBits) };
}

/**
 * Generate a diceware-style passphrase from the bundled wordlist.
 * @param {object} opts
 * @param {number} [opts.words=6]
 * @param {string} [opts.separator='-']
 * @param {boolean} [opts.capitalize=false]
 * @param {boolean} [opts.number=false] append a random digit for sites that require one
 * @returns {{password: string, entropyBits: number}}
 */
export function generatePassphrase(opts = {}) {
  const { words = 6, separator = '-', capitalize = false, number = false } = opts;
  if (words < 1) throw new Error('words must be >= 1');

  const list = WORDS; // already deduped at module load
  const chosen = [];
  for (let i = 0; i < words; i++) {
    let w = list[randomInt(list.length)];
    if (capitalize) w = w[0].toUpperCase() + w.slice(1);
    chosen.push(w);
  }
  let phrase = chosen.join(separator);
  let extraBits = 0;
  if (number) {
    phrase += separator + randomInt(10);
    extraBits = Math.log2(10);
  }
  const entropyBits = words * Math.log2(list.length) + extraBits;
  return { password: phrase, entropyBits: round(entropyBits) };
}

/** Human label for an entropy value, matching common strength expectations. */
export function strengthLabel(bits) {
  if (bits < 40) return 'weak';
  if (bits < 60) return 'fair';
  if (bits < 80) return 'strong';
  return 'very strong';
}

/**
 * Rough entropy estimate for an EXISTING password, from its character variety
 * and length (bits ~= length * log2(poolSize)). This over-estimates dictionary
 * words and patterns, so treat it as an upper bound — a low score is a reliable
 * "this is weak" signal, a high score is not a guarantee of strength.
 */
export function estimateBits(password) {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  return round(password.length * Math.log2(pool || 1));
}

// Fisher–Yates shuffle using the CSPRNG.
function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

const round = (n) => Math.round(n * 10) / 10;

// ---------------------------------------------------------------------------
// Bundled wordlist (deduped at load). This is a compact, curated list of common
// distinct words. Entropy is computed from the ACTUAL unique count below, so
// passphrase strength is never overstated. For maximum strength either raise
// the word count or drop in the EFF large wordlist (7776 words -> 12.9 bits
// each) by replacing RAW_WORDS.
// ---------------------------------------------------------------------------
const RAW_WORDS =
  'able acid acre aged airy alarm album alien alloy amber angle ankle apple april arena armor arrow aside asset atlas audio aunt autumn awake award awful bacon badge baker balloon banjo barn basil basin batch beach beacon beam beans bench berry birch birth bison black blade blaze blend bliss bloom blush board bonus boost booth brace brain brave bread brick brisk broom brush buddy bugle bunch cabin cable cactus cameo canal candy canoe canvas canyon carbon cargo carol carpet carry cedar chalk charm chase cheese cherry chess chill chorus cider cinema clamp clash clay clean clerk cliff climb cloak clock cloud clover coach coast cobra cocoa comet copper coral cotton couch cousin cove cover coyote cozy crane crate crazy cream creek crest crisp crop cross crowd crown cube curve cycle daisy dance dawn debate decay deck deer delta demand denim depth desert diary dime diner dizzy dock dolphin donor dough dove dozen draft drama dream dress drift drill drink drive drum dusk eagle earth easel easy echo eddy edge eight elbow elder elite ember empty enact enjoy entry equal error essay ether event every exact exile exist extra fable fabric fair falcon fancy fault feast fence ferry fever fiber field fifty filet final finch fixed flame flash fleet flint float flock flood floor flour focus foggy forest forge fossil frost fudge gadget galaxy gamma garden garlic gauge gecko ginger glade glance glass glide globe gloss glove goblet golden gopher grace grain grand grape grasp grass gravel green greet grid grill grove guava guide guitar gulf habit hollow honey humble ideal igloo image index inlet ivory jacket jaguar jelly jewel jolly juice jumbo kayak kernel kettle koala label lace ladder lagoon lamp lance lapis larch laser lava layer leaf ledge lemon lever light lilac lily linen lion llama lobby locket lodge lotus lunar lunch lush lyric magnet mango maple marble mason meadow medal melon mercy metal meteor mimic mint mirror mocha modem molten money month motor mound mount mural muse nacho nature neat nectar needle nickel noble north notch novel nurse oasis ocean olive onion opal orbit orchid otter oxide oyster paddle palace panda panel pansy paper parade parcel pastel patch pearl pebble pecan pedal petal photo piano picnic pilot pixel plank plaza pluto polar pond poppy porch prism prize proof puma pupil purse quartz quest quiet quilt radar radish raft rally ranch raven realm relay resin ridge rifle river robin robot rocket royal ruby rugby ruler runway saddle salsa sand satin sauce scarf scene scout sepia seven shade shard sharp sheep shelf shell shine shore shrub silk silver siren skate sketch sleek slice slope small smoke snail snowy solar solid sonic space spark spice spine spiral spoon sprout spruce squad stag stark steam steel stem stone stork storm stove straw strike study sugar sunny surf swan sweet swift table taco talon tango tapir teal tempo tenor thorn tidal tiger toast token tonic topaz torch total tower trace track trail trend trial tribe trout truce trust tulip tundra tunnel turbo tusk tutor twine ulcer ultra umbra uncle under unify unit upper urban usher vague valet valley vapor vault velvet venom vigor villa vinyl violet vivid vocal voyage wagon walnut wander wharf wheat whale wharf whisk widen willow window winter wired wolf woven yacht yeast yield zebra zephyr zesty zigzag zinc zone';

const WORDS = Array.from(new Set(RAW_WORDS.split(/\s+/).filter(Boolean)));

export const wordlistSize = WORDS.length;
