// Fastest Log Secret Redactor: Mask PII & Keys (make.fun bounty entry).
//
// Reads the single /input/<id>.in raw log and writes the sanitised log to
// /output/<id>.out, byte for byte: every non-sensitive character is kept
// exactly as it was (spacing, punctuation, newlines, unicode), and only
// three kinds of secret are masked, replaced in this exact order:
//
//   1. API keys   (sk|pk|mfk)_[A-Za-z0-9_-]{12,}        -> [KEY]
//   2. Emails     [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,} -> [EMAIL]
//   3. Cards      \b(?:\d{4}[- ]?){3}\d{4}\b            -> [CARD]
//
// The order is part of the spec: a key sitting inside an email's local
// part is masked first, and the email pass then sees the "[KEY]" text,
// exactly as three sequential whole-text replacements would behave.
//
// Speed notes (least total CPU wins):
// - The email regex is the expensive pass on real logs: its domain part
//   backtracks over every dotted, digit-heavy token (timestamps, paths,
//   versions) even when no '@' is present. So emails are masked by a
//   hand scanner that jumps from '@' to '@' with indexOf and expands
//   the local part left and the domain run right through 128-entry
//   character tables. It reproduces the regex exactly: a match holds
//   exactly one '@' (neither side's charset admits one), the local part
//   is the maximal run of local characters ending at the '@' (bounded
//   by the previous match, as a global replace continues there), and
//   the domain ends at the rightmost dot that still has a domain
//   character before it and at least two letters after it, which is
//   where the greedy domain's backtracking lands. An earlier '@' that
//   yields a match always starts before any match a later '@' could
//   yield, so scanning '@'s in order gives the regex's leftmost match.
// - Keys and cards keep their regexes (the engine beats a JS char loop
//   there), each behind a cheap necessary-condition guard: a key needs
//   one of the literal prefixes, a card needs four consecutive digits.
//   The card pattern spells its digits as [0-9] classes instead of \d
//   groups, which the regex engine runs about twice as fast; the two
//   forms match exactly the same text.
// - One synchronous read, one synchronous write, no other allocation
//   beyond the masked text itself.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD_RE =
  /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g;
const DIGIT4_RE = /[0-9][0-9][0-9][0-9]/;

// Character classes of the email pattern, as lookup tables.
const LOCAL = new Uint8Array(128);
const DOMAIN = new Uint8Array(128);
const ALPHA = new Uint8Array(128);
for (let c = 0; c < 128; c++) {
  const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const alnum = alpha || (c >= 48 && c <= 57);
  LOCAL[c] = alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN[c] = alnum || c === 46 || c === 45 ? 1 : 0;
  ALPHA[c] = alpha ? 1 : 0;
}

// Mask emails exactly as /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
// replaced with '[EMAIL]' would, without the regex's backtracking cost.
function maskEmails(s) {
  const n = s.length;
  let out = '';
  let last = 0; // end of the previous match; text before it is settled
  let pos = 0; // where the search for the next '@' resumes
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of local characters ending at the '@',
    // never reaching back into the previous match.
    let start = at;
    while (start > last) {
      const c = s.charCodeAt(start - 1);
      if (c >= 128 || !LOCAL[c]) break;
      start--;
    }
    // Domain run: maximal run of domain characters after the '@'.
    let runEnd = at + 1;
    while (runEnd < n) {
      const c = s.charCodeAt(runEnd);
      if (c >= 128 || !DOMAIN[c]) break;
      runEnd++;
    }
    // The match ends after the letters following the rightmost usable
    // dot: at least one domain character before the dot, at least two
    // letters after it.
    let end = -1;
    for (let d = runEnd - 1; d > at + 1; d--) {
      if (s.charCodeAt(d) !== 46) continue; // '.'
      let t = d + 1;
      while (t < n) {
        const c = s.charCodeAt(t);
        if (c >= 128 || !ALPHA[c]) break;
        t++;
      }
      if (t - d - 1 >= 2) {
        end = t;
        break;
      }
    }
    if (start < at && end > 0) {
      out += s.slice(last, start) + '[EMAIL]';
      last = end;
      pos = end;
    } else {
      pos = at + 1;
    }
  }
  return last === 0 ? s : out + s.slice(last);
}

const inputName = readdirSync('/input').find((name) => name.endsWith('.in'));
const raw = readFileSync('/input/' + inputName, 'utf8');

let out = raw;
if (out.includes('sk_') || out.includes('pk_') || out.includes('mfk_')) {
  out = out.replace(KEY_RE, '[KEY]');
}
out = maskEmails(out);
if (DIGIT4_RE.test(out)) {
  out = out.replace(CARD_RE, '[CARD]');
}

writeFileSync('/output/' + inputName.slice(0, -3) + '.out', out);
