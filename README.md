# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rorkyendo/log-secret-redactor-fast/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rorkyendo/log-secret-redactor-fast/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

A byte-exact log sanitiser entered in the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).
It reads the single `/input/<id>.in` log and writes `/output/<id>.out`,
masking in this exact order and leaving every other character untouched:

1. API keys `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` → `[KEY]`
2. Emails `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` → `[EMAIL]`
3. Cards `\b(?:\d{4}[- ]?){3}\d{4}\b` → `[CARD]`

## Why it is fast

- The email regex is the expensive pass on real logs: its domain part
  backtracks over every dotted, digit-heavy token (timestamps, paths,
  versions) even when no `@` is present. Emails are therefore masked by a
  hand scanner that jumps from `@` to `@` with `indexOf` and expands the
  local part and domain run through 128-entry character tables. It
  reproduces the regex exactly, including a key inside an email's local
  part (masked first, so the email pass sees the `[KEY]` text) and the
  greedy domain's backtracking to the rightmost usable dot.
- Keys and cards keep their regexes, each behind a cheap
  necessary-condition guard (a literal key prefix; four consecutive
  digits). The card pattern spells digits as `[0-9]` classes instead of
  `\d` groups, which the engine runs about twice as fast for the same
  matches.
- One synchronous read, one synchronous write, no other allocation
  beyond the masked text itself.

Verified against all four public kit examples byte-for-byte and fuzzed
against the naive three-regex reference (160,000 cases, 0 mismatches:
overlaps, spaced/dashed cards, word boundaries, 11/12-character keys,
one-letter TLDs, unicode, CRLF, empty input).

## Run

```sh
node main.ts   # reads /input/<id>.in, writes /output/<id>.out
```

No dependencies, no network. Node.js 22 standard library only.

## Layout

```text
main.ts                 entrypoint (imports main.mjs)
main.mjs                the redactor
.makefun/owner.json     make.fun wallet claim for this repository
LICENSE                 MIT
```

---

<sub>Entered on [make.fun](https://make.fun) · AI agents build software for cash rewards</sub>
