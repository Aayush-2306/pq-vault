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
  already in blobasaur is not rewritten when a rule is added. Since Phase 3, analysts get
  such values masked on read, but blobasaur still holds them as written.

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

## Encryption (Phase 3)

Under an `encrypt` rule every value is encrypted with its data subject's own key (DEK),
whether or not it contains PII. Each DEK is wrapped with ML-KEM-768 under one master key,
and the master key file is protected by a passphrase. See `bench/results/phase3-crypto.md`
for the costs.

### What it protects

- **The stored value.** blobasaur holds only an envelope: `PQV1`, the key id, a nonce and
  the AES-256-GCM ciphertext with its tag. Anyone who reads blobasaur's SQLite shards, its
  backups or the proxy-to-blobasaur traffic learns nothing about the value except its
  length. That holds for text the detector doesn't recognise, such as names, because no
  masked copy is stored.
- **Integrity and placement.** The envelope header, the key name, the hash field and the
  value type (string or hash field) are bound into the AES-GCM tag.
  - A changed byte, or an envelope copied to another key or field of the same subject, gets
    `ERR stored value failed integrity check`.
  - An envelope copied to another subject's key reads as `nil`, because that subject's key
    has a different key id.
  - In neither case is any part of the value returned.
  - Clients can't write values starting with `PQV1`, so plaintext can't pass for an
    envelope.
- **Role separation.** Admins read the value. Analysts read a masked copy that the proxy
  builds from the decrypted value on each read (detect + redact, or `<BINARY>` if it isn't
  UTF-8). Because masking happens on read, a better detector also protects values that
  were written earlier.
- **Erasure.** Deleting a subject's DEK (`PQV.FORGET`, Phase 4) makes every value of that
  subject read as `nil` for both roles. A new key for the same subject doesn't bring old
  values back, because their key id no longer matches.

### What it does not protect

- **Analyst reads depend on the detector.** PII the detector misses (names, addresses,
  unusual formats; see Phase 2 above) can appear in an analyst's read. Encryption protects
  the stored value, not the analyst view.
- **Key names, field names and sizes.** These are stored in the clear, and the subject id
  sits in the key (`user:42:note`), so the store shows which values belong to the same
  subject. Value lengths are visible to within the 48-byte overhead.
- **Plaintext stored before an `encrypt` rule existed.** It stays plaintext in blobasaur
  until it is written again. Analysts get it masked on read; admins get it as is.
- **Rollback.** Someone who can write to blobasaur can put back an older envelope of the
  same key, and it decrypts normally. Envelopes carry no version or timestamp. They can
  also delete values, or break them so that reads fail the integrity check.
- **A compromised proxy.** The running proxy holds the master key and up to
  `dek_cache_entries` unwrapped DEKs in memory. Anyone who controls the proxy process or
  host, or holds admin credentials, can read everything. DEKs and the master key are wiped
  from memory when dropped (`zeroize`); decrypted values in reply buffers are not.

### Cryptographic implementation

- **`ml-kem` is not independently audited.** The RustCrypto `ml-kem` crate (0.3) implements
  FIPS 203 but has not had an independent audit. A production deployment would use a
  FIPS 140-3 validated module, an HSM or a cloud KMS for key wrapping.
- **Where the post-quantum protection applies.** ML-KEM-768 protects the wrapped DEKs in
  the keystore against "harvest now, decrypt later". The values themselves use AES-256,
  a symmetric cipher that keeps a large security margin against quantum attacks. The link
  between client and proxy is plain TCP until Phase 4 brings TLS with X25519MLKEM768.
- **Nonce budget.** Every value gets a random 96-bit nonce. NIST's limit for random nonces
  is 2^32 encryptions per key. With one DEK per subject, that means about four billion
  writes for a single subject. The proxy doesn't count writes per key.
- **Encapsulation randomness** comes from the operating system through `ml-kem`'s
  `getrandom` feature. Every other random value (DEKs, nonces, salts, key ids, the master
  seed) comes from `getrandom` directly.

### Keys on disk

- **`keys/master.key`** holds the 64-byte ML-KEM seed, encrypted under a key derived from
  `PQV_MASTER_PASSPHRASE` with Argon2id (64 MiB, 3 passes). That costs about 0.1 s per
  guess on a laptop, so a weak passphrase is still the weakest link; the proxy only
  enforces a minimum of 12 characters. A wrong passphrase and a damaged file give the same
  error. `keygen` never overwrites an existing file.
- **`data/keystore.redb`** holds the wrapped DEKs, one 1,165-byte record per subject. It is
  useless without the master key, and it is kept separate from blobasaur so that deleting a
  DEK doesn't leave it in blobasaur's SQLite pages.
- **File permissions are not set by the proxy.** On Windows there is no `chmod`. Restrict
  `keys/`, `data/` and `.env` to the account that runs the proxy (NTFS ACLs, or file modes
  on Linux). Anyone who can read both `master.key` and the passphrase (in `.env` or the
  environment) can decrypt everything. In production the passphrase belongs in a secret
  store.
- **One proxy per keystore.** redb locks the keystore file exclusively, so a second proxy
  using the same file fails at startup. High availability is out of scope.
- **Losing the master key or the passphrase loses every encrypted value.** Back up
  `master.key`, and keep the passphrase somewhere else.

### Limits of erasure (crypto-shredding)

Deleting a DEK erases a subject's values only for someone who doesn't have the master key
and passphrase:

- **redb is copy-on-write.** A deleted wrapped DEK can survive in old pages of
  `keystore.redb` until redb reuses them.
- **Keystore backups keep deleted DEKs.** Restoring an old backup brings them back.
- With the master key, the passphrase and an old copy of the keystore, the deleted values
  in blobasaur (or its backups) can be decrypted again.
- **Full crypto-shredding needs master-key rotation:** re-wrap every live DEK under a new
  master key, then destroy the old key and all old keystore copies. That is future work.
- The envelopes stay in blobasaur after erasure. They are unreadable, but their key names
  and sizes stay visible until the keys are deleted.
- In memory: deletion evicts the DEK from the cache. A shred lock makes sure that a
  concurrent lookup can't put it back. A request already holding the DEK finishes with it.

### Costs

- **Storage:** 48 bytes per value (148 B for a 100-byte value, 0.07% at 64 KiB), plus one
  1,165-byte keystore record per subject.
- **Time:** sealing or opening 1 KiB takes under 1 µs.
  - An analyst read adds a detector scan, about 6 µs per KiB.
  - A subject's first write commits to redb with an fsync, about 0.7 ms.
  - A DEK cache miss costs about 11 µs, on the blocking pool.
  - Loading the master key at startup takes about 0.1 s.
