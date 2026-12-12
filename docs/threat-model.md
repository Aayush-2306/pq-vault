# Threat model (draft)

This file grows phase by phase. Phase 5 turns it into the full threat model.

## Known limitations (Phase 1)

### A timed-out write may still have been applied

When a request to blobasaur does not get a reply within `upstream.request_timeout_ms`, the
proxy returns `ERR upstream unavailable` to the client and drops that upstream connection.
For a write (`SET`, `DEL`, `EXPIRE`, `HSET`, `HDEL`), the timeout says nothing about whether
blobasaur applied it: the request may have been applied and only the reply was lost or late.

- A client must treat `ERR upstream unavailable` after a write as **"unknown outcome"**, not
  "not written", and read the key back if it needs to know.
- The proxy deliberately does **not** retry. A retry could apply a write twice; for example a
  second `DEL` would report a different count.

### The client's password cannot be wiped from the read buffer

Passwords from the config are wiped (`Zeroizing`), and so are the proxy's own copies and digests.
The password a client sends in `AUTH` arrives inside the codec's read buffer as `Bytes`, which
the proxy cannot reliably wipe.

### Plain TCP until Phase 4

Until TLS arrives in Phase 4, AUTH passwords and values cross the network in clear text.
Bind the proxy to loopback (the default, `127.0.0.1:6390`).

## Detection limits (Phase 2)

Under a `redact` rule, the proxy replaces the PII it recognises before a value reaches
blobasaur. These are the gaps an operator should know about.

### What is not scanned

- **Key names**, and for HSET the **field name**. Policy rules match the key, but the key
  itself is stored as is, so PII in a key (e.g. `user:9876543210:note`) stays readable. Put
  an opaque id in the key, never the personal value.
- **Values that aren't valid UTF-8.** They can't be scanned as text, so they are forwarded
  unchanged. The proxy counts them (`non_utf8_skipped`, logged at shutdown).
- **Writes that existed before the rule.** Redaction happens on SET and HSET only. Data
  already in blobasaur is not rewritten when a rule is added.

### What the patterns miss

- **PII without a pattern**, such as names, addresses and dates of birth. Regex detection
  only finds the five kinds it knows (Aadhaar, PAN, card, Indian mobile, email). Names
  need a model (Presidio, Phase 6).
- **Numbers written in non-ASCII digits**, e.g. Devanagari `९८७६५४३२१०`. Patterns use
  `[0-9]` only. In the regex crate `\d` would match every Unicode digit, but then the
  checksums and boundaries would need to understand them too.
- **Other ways of grouping a phone number.** Only 10 digits in a row, or 5 + 5 split by
  one space or hyphen (with an optional `+91`, `91` or `0` prefix), are detected.
  `987 654 3210` and `9876 543 210` are not.
- **Other separators or spacing.** Aadhaar allows one space or hyphen between groups of
  four, used the same way throughout. Cards allow single spaces or hyphens. Two spaces in a
  row, dots or slashes break a match.
- **PAN in lower case.** `abcpe1234f` is not detected.
- **PII glued to ASCII letters or digits.** A match must not sit inside a longer run of
  ASCII letters or digits, so `ref9876543210` or `9876543210x` is not detected. (`_` and
  non-ASCII letters don't count, so `acct_9876543210` and `मोबाइल9876543210` are.)

### False positives

- **Checksums only filter so much.** Verhoeff (Aadhaar) and Luhn (cards) each accept about
  1 in 10 random numbers of the right shape, so some order ids, invoice numbers and
  timestamps will be redacted as Aadhaar or card numbers. Cards must start with 2–6 or 8,
  which rules out 13-digit millisecond timestamps (they start with 1). Context words such as
  "Aadhaar" or "card" near the number would improve precision; that is Phase 6 work.
- **Any 10-digit number starting with 6–9 is a phone number** to the detector. There is
  no checksum for phones.

### Redaction can change the value's format

Placeholders replace the matched text whatever its context. An unquoted JSON number becomes
invalid JSON: `{"phone": 9876543210}` → `{"phone": <PHONE_IN>}`. A quoted string stays
valid: `{"phone": "9876543210"}` → `{"phone": "<PHONE_IN>"}`. Applications that store JSON
under a `redact` prefix should quote such fields.

### Cost of scanning

Detection is linear in the value's size. On a laptop it runs at about 80–190 MB/s on
ordinary text and about 6 MB/s on crafted digit-dense input
(`bench/results/phase2-detect.md`). Values over 8 KiB are scanned on tokio's blocking
pool, so a scan holds a runtime thread for at most about 1.3 ms, even on crafted input.
A client sending maximum-size (1 MiB) crafted values can still use about 165 ms of CPU per
request on a blocking thread; it must have logged in first. If a scan task fails, the command fails
with `ERR internal error` and nothing is forwarded.
