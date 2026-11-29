// passyard core: an offline password strength estimator.
//
// Privacy model: estimation is pure computation — the password never leaves the
// caller. No network, no telemetry, no storage of evaluated secrets.
//
// Method: charset-entropy baseline, then heuristic penalties for patterns that
// real attackers exploit first (dictionaries, sequences, keyboard rows, repeats,
// year/date tails, leetspeak). Output: score 0-4, entropy bits, and a crack-time
// estimate at a fixed 10^10 guesses/sec offline-attack budget (documented, not a
// promise about any specific adversary).

const COMMON = new Set([
  "password", "password1", "123456", "12345678", "123456789", "1234567890",
  "qwerty", "qwerty123", "abc123", "111111", "000000", "letmein", "welcome",
  "monkey", "dragon", "football", "baseball", "iloveyou", "princess",
  "admin", "administrator", "root", "login", "passw0rd", "p@ssw0rd",
  "sunshine", "master", "shadow", "superman", "trustno1", "hunter2",
]);

const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i" };

function deleet(s) {
  return s.toLowerCase().replace(/[01345 78@$!]/g, (c) => (LEET[c] !== undefined ? LEET[c] : c));
}

/** Length of the longest run of adjacent characters in one string ("abcdef", "987", "qwerty" row). */
function longestSequenceRun(s) {
  const src = s.toLowerCase();
  let best = src.length ? 1 : 0;
  let run = 1;
  for (let i = 1; i < src.length; i++) {
    const a = src.charCodeAt(i - 1);
    const b = src.charCodeAt(i);
    if (b - a === 1 || a - b === 1) { run++; best = Math.max(best, run); }
    else run = 1;
  }
  return best;
}

const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

/** Longest substring of the password that appears in order on a keyboard row. */
function keyboardRun(s) {
  const src = s.toLowerCase();
  let best = 0;
  for (const row of KEYBOARD_ROWS) {
    // sliding window over the row matched against the password
    for (let len = Math.min(src.length, row.length); len >= 3; len--) {
      for (let start = 0; start + len <= row.length; start++) {
        const slice = row.slice(start, start + len);
        if (src.includes(slice) || src.includes([...slice].reverse().join(""))) {
          best = Math.max(best, len);
        }
      }
    }
  }
  return best;
}

function charsetPool(s) {
  let pool = 0;
  if (/[a-z]/.test(s)) pool += 26;
  if (/[A-Z]/.test(s)) pool += 26;
  if (/[0-9]/.test(s)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(s)) pool += 33;
  return pool;
}

function crackTime(seconds) {
  if (seconds < 1) return "instantly";
  const units = [
    ["second", 60], ["minute", 60], ["hour", 24], ["day", 30.44], ["month", 12], ["year", 1000],
  ];
  let value = seconds;
  for (const [name, scale] of units) {
    if (value < scale) {
      const v = Math.round(value);
      return v + " " + name + (v === 1 ? "" : "s");
    }
    value /= scale;
  }
  const centuries = Math.round(value);
  if (centuries > 1e9) return "billions of years";
  return centuries + " centuries";
}

/**
 * Estimate password strength.
 * Returns { score: 0..4, entropyBits, crackTimeDisplay, guessesPerSecond,
 *           feedback: string[], verdict: string }
 */
export function estimate(password) {
  const pw = String(password);
  const feedback = [];

  if (pw.length === 0) {
    return { score: 0, entropyBits: 0, crackTimeDisplay: "instantly", guessesPerSecond: 1e10, feedback: ["Enter a password to evaluate."], verdict: "empty" };
  }

  // baseline: raw entropy from the character pool actually used
  const pool = charsetPool(pw);
  let bits = pw.length * Math.log2(Math.max(pool, 1));
  let guesses = Math.pow(2, bits) / 1e10; // seconds at 1e10 guesses/sec

  // exact common-password match: game over regardless of entropy math
  const bare = pw.toLowerCase();
  const stripped = bare.replace(/[^a-z]/g, "");
  if (COMMON.has(bare) || COMMON.has(stripped) || COMMON.has(deleet(bare))) {
    bits = Math.min(bits, 8);
    feedback.push("This is a well-known common password — dictionary attacks try it first.");
  }

  // dictionary-ish word with substitutions ("p@ssw0rd")
  const words = ["password", "welcome", "admin", "qwerty", "letmein", "dragon", "monkey", "sunshine"];
  if (words.some((w) => deleet(bare).includes(w))) {
    bits -= 18;
    feedback.push("Contains a common word (leetspeak doesn't help — crackers normalize it).");
  }

  // sequences
  const seq = longestSequenceRun(pw);
  if (seq >= 3) {
    bits -= Math.min(seq * 3, 15);
    feedback.push('Contains a character sequence like "abcd" or "4321" (' + seq + " in a row).");
  }

  // keyboard walks
  const kb = keyboardRun(pw);
  if (kb >= 3) {
    bits -= Math.min(kb * 3, 12);
    feedback.push('Contains a keyboard pattern like "qwerty" or "asdf".');
  }

  // repeats: "aaa" or "abcabc"
  if (/(.)\1{2,}/.test(pw)) {
    bits -= 6;
    feedback.push('Contains 3+ repeated characters in a row (e.g. "aaa").');
  }
  const half = Math.floor(pw.length / 2);
  if (half >= 2 && pw.slice(0, half) === pw.slice(half, half * 2)) {
    bits -= 6;
    feedback.push('First half repeats as second half (e.g. "abcabc").');
  }

  // year / date tail
  if (/(19|20)\d{2}$/.test(pw)) {
    bits -= 6;
    feedback.push("Ends with a year — attackers append date ranges after words.");
  }
  if (/(0?[1-9]|[12]\d|3[01])[./-](0?[1-9]|1[0-2])[./-]((19|20)?\d{2})$/.test(pw)) {
    bits -= 8;
    feedback.push("Ends with a date pattern.");
  }

  // too short is bad no matter what
  if (pw.length < 8) {
    bits -= (8 - pw.length) * 3;
    feedback.push("Short passwords are brute-forced directly — use at least 12 characters.");
  } else if (pw.length >= 16) {
    feedback.push("Good length: every extra character multiplies the search space.");
  }

  // all one class
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((re) => re.test(pw)).length;
  if (classes === 1 && pw.length < 20) {
    bits -= 6;
    feedback.push("Single character class — mixing lower, upper, digits and symbols adds real entropy.");
  }

  bits = Math.max(0, Math.round(bits));
  guesses = Math.pow(2, bits) / 1e10;

  const score = bits < 20 ? 0 : bits < 35 ? 1 : bits < 55 ? 2 : bits < 75 ? 3 : 4;
  const verdicts = ["very weak", "weak", "fair", "strong", "excellent"];
  if (feedback.length === 0) feedback.push("No common weaknesses detected — length is the main lever from here.");

  return {
    score,
    entropyBits: bits,
    crackTimeDisplay: crackTime(guesses),
    guessesPerSecond: 1e10,
    feedback,
    verdict: verdicts[score],
  };
}
