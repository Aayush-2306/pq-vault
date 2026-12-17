# Threat model

What PQ-Vault protects, against whom, and where the protection stops. The summary comes
first; the sections after it give the details and the reasons.

## Summary

### What is protected

1. **Values** written under an `encrypt` rule: unreadable in the store, and a changed or
   moved envelope is detected.
2. **PII in values** written under a `redact` rule: replaced before it reaches the store.
3. **PII in what analysts read**: masked, as far as the detector recognises it.
4. **Erasure**: after `PQV.FORGET`, a person's encrypted values can't be read through the
   proxy, by anyone.
5. **Traffic between client and proxy**, when `[tls]` is on.

### Who is trusted

- **The proxy host and process.** They hold the master key while running.
- **Admins.** They can read and erase everything.
- **Whoever holds both `master.key` and its passphrase.** Together they unlock every key.
- **Nobody else.** blobasaur, its disks, its backups and the network are not trusted with
  values under an `encrypt` rule.

### What each attacker can do

| Attacker | Can | Can't |
|---|---|---|
| Reads blobasaur's files or backups, or the link to it | See key names, field names, sizes, and values under `allow` rules | Read values under `encrypt` rules, or PII the detector replaced under `redact` rules |
| Writes to blobasaur directly | Delete values, break them, put back an older envelope of the same key, or replace one with plaintext of their own | Read an envelope, or forge or move one without the read failing |
| Logged in as analyst | Read masked values, including PII the detector misses; write and delete values | Read the PII the detector finds, or erase a person |
| Not logged in, can reach the proxy | Hold connections open (there is no connection limit) and guess passwords (there is no rate limit) | Run any data command, or learn which commands exist |
| Watches client traffic, with `[tls]` | See who connects, when, and how much | Read or change it, now or later with a quantum computer (if the session used X25519MLKEM768) |
| Watches client traffic, without `[tls]` | Read everything, including passwords | – |
| Steals `keystore.redb` alone | Count the subjects and see their ids | Recover any data key: they are wrapped with ML-KEM-768 |
| Steals `keystore.redb` and `master.key` | Guess the passphrase offline, at about 0.1 s and 64 MiB per guess | Skip the passphrase |
| Controls the proxy host, or an admin account | Read everything | – |

### How it is checked

- `tools/leak-scan.ps1` writes synthetic PII through the proxy and searches the raw bytes of
  blobasaur's files for it. CI runs it too, together with a run that must find the values
  when encryption is off.
- `bench/results/phase5-eval.md` measures the detector on labelled synthetic records.
- The integration tests in `tests/` cover tampering, moved envelopes, roles, erasure and the
  TLS key exchange.

## General limits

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

### Password guessing

Failed logins are logged as warnings but not limited: there is no lockout and no delay. Use
long random passwords.

### Plain TCP without `[tls]`

Without a `[tls]` section, AUTH passwords and values cross the network in clear text. The
proxy refuses to start on a non-loopback `listen` address without TLS, unless
`allow_plaintext_non_loopback = true` is set. See "Client connections: TLS" below.

## Detection limits

Under a `redact` rule, the proxy replaces the PII it recognises before a value reaches
blobasaur. These are the gaps an operator should know about.

### What is not scanned

- **Key names**, and for HSET the **field name**. Policy rules match the key, but the key
  itself is stored as is, so PII in a key (e.g. `user:9876543210:note`) stays readable. Put
  an opaque id in the key, never the personal value.
- **Values that aren't valid UTF-8.** They can't be scanned as text, so they are forwarded
  unchanged. The proxy counts them (`non_utf8_skipped`, logged at shutdown).
- **Writes that existed before the rule.** Redaction happens on SET and HSET only. Data
  already in blobasaur is not rewritten when a rule is added. Analysts get such values
  masked on read, but blobasaur still holds them as written.

### What the patterns miss

- **PII without a pattern**, such as names, addresses and dates of birth. Regex detection
  only finds the five kinds it knows (Aadhaar, PAN, card, Indian mobile, email). Names
  need a language model such as Presidio (future work).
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
  "Aadhaar" or "card" near the number would improve precision; that is future work.
  `bench/results/phase5-eval.md` has measured rates.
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

## Encryption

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
- **Erasure.** Deleting a subject's DEK (`PQV.FORGET`, see below) makes every value of that
  subject read as `nil` for both roles. A new key for the same subject doesn't bring old
  values back, because their key id no longer matches.

### What it does not protect

- **Analyst reads depend on the detector.** PII the detector misses (names, addresses,
  unusual formats; see "Detection limits") can appear in an analyst's read. Encryption protects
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
  a symmetric cipher that keeps a large security margin against quantum attacks. With
  `[tls]`, the key exchange between client and proxy is post-quantum too.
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

## Transport and erasure

### Client connections: TLS

With a `[tls]` section in pqv.toml, the listener accepts only TLS 1.3 connections. There
is no plaintext fallback: a plain client is disconnected without a reply. rustls with the
aws-lc-rs provider does the TLS. `docs/tls.md` explains how to connect.

- **What it protects:** AUTH passwords, keys, values and `PQV.FORGET` subject ids on the
  network between client and proxy, against reading and tampering. Clients that verify
  the certificate (`--cacert`) also know they're talking to the proxy.
- **Post-quantum key exchange.** X25519MLKEM768 combines classical X25519 with ML-KEM-768.
  A recorded session stays secret unless *both* are broken, so traffic captured today
  can't be decrypted later by a quantum computer ("harvest now, decrypt later").
  - **Preferred by default.** rustls ranks post-quantum groups first, so every client that
    supports X25519MLKEM768 gets it.
  - **Classical fallback.** A client without it falls back to a classical group: P-384 if
    the client lists it (after one HelloRetryRequest), otherwise X25519 or P-256. Such a
    session is **not** protected against a future quantum computer.
  - **Requiring it.** `require_post_quantum = true` offers X25519MLKEM768 only, so classical
    clients fail the handshake (`NoKxGroupsInCommon` in the log).
  - **Proof.** Every connection logs its group: `TLS established kx=X25519MLKEM768`.
  - **Which clients get it.** Clients need OpenSSL 3.5 or later (or rustls). `redis:8`'s
    redis-cli (OpenSSL 3.5.10) negotiates X25519MLKEM768. `redis:7`'s (OpenSSL 3.0.22)
    gets P-384, or is refused when post-quantum is required.
- **Authentication is classical.** The certificate signature is ECDSA P-256. A future
  quantum computer could forge it and impersonate the proxy to a client *at that time*.
  It can't decrypt recorded sessions that used X25519MLKEM768. Post-quantum signatures
  (ML-DSA certificates) are not widely supported by clients yet.
- **No client certificates.** Clients authenticate with AUTH passwords, inside TLS.
- **Development certificate.** `pq-vault gen-cert` writes a self-signed certificate and an
  **unencrypted** private key to `keys/` (git-ignored).
  - Protect the key file like `master.key`; anyone who has it can impersonate the proxy.
  - Clients must be given the certificate (`--cacert`). If they skip verification
    (`--insecure`), anyone on the network path can impersonate the proxy and read their
    traffic.
  - In production, use a certificate from your own CA.
  - The certificate and key are read at startup; replacing them needs a restart.
- **The plaintext guard.** Without `[tls]`, a non-loopback `listen` address is a startup
  error. It is allowed only with `allow_plaintext_non_loopback = true`, which is for a
  trusted network.

### Connection limits

- A client gets 10 seconds to finish the TLS handshake, then it is disconnected. Each
  connection's handshake runs in its own task, so a slow client can't block others from
  being accepted.
- **There is no limit on concurrent connections**, before or after authentication.
  - A client that opens many connections and never finishes the handshake holds a task
    and a socket for up to 10 seconds each.
  - A client that completes the handshake can then hold the connection open
    indefinitely without authenticating; there is no idle timeout.
  - The operating system's socket and file-handle limits are the only bound.
  - A `max_clients` limit and an idle timeout are future work.

### The proxy-to-blobasaur link

The proxy talks to blobasaur over **plain RESP on TCP, without authentication**. The design
assumes the link is on loopback, or on a private network that only the proxy can reach.

- **The port.** `docker-compose.yml` publishes blobasaur's port on `127.0.0.1` only, so
  other machines can't reach it. Containers on the same host still can, through
  `host.docker.internal`.
- **Seeing the link.** Anyone who can read traffic on the link sees:
  - every key name;
  - values under `allow` rules as written, and under `redact` rules after redaction;
  - envelopes (`encrypt` rules), which reveal only their length.
- **Reaching blobasaur directly** bypasses the proxy completely. Such a client can:
  - read and write without AUTH, roles or policy;
  - store plaintext under keys that should be encrypted, or overwrite an envelope with it.
    The proxy returns it like any value that predates the rule (masked for analysts, as is
    for admins), so a reader can't tell that it was planted;
  - delete values, or put back old envelopes (rollback, see "Encryption");
  - make reads fail the integrity check.

  It can't decrypt envelopes, and it can't fake one for a key it doesn't hold the DEK for.
- **TLS to blobasaur is future work.** blobasaur has no TLS listener.

### `PQV.FORGET`

`PQV.FORGET <subject_id>` deletes the subject's DEK from the keystore, under the shred lock
described above. Every envelope of that subject then reads as `nil` for every role.

- **Admin-only.** Analysts get `NOPERM`.
- **Logging.** The log records that an erasure happened, whether a key existed, and (in
  the session span) which user ran it, never the subject id. There is no tamper-evident
  audit log yet (future work).
- **Idempotent:** `:1` if a key existed, `:0` otherwise. `:0` doesn't prove that the
  subject never had data: values written under `redact` or `allow` rules were never
  encrypted and aren't affected by FORGET at all.
- **Handled by the proxy**, never forwarded to blobasaur.
- **It erases readability, not data.** The envelopes, their key names and their sizes stay
  in blobasaur. FORGET doesn't know which keys belong to the subject, because blobasaur
  can't list them by subject. Delete them with `DEL`/`HDEL` if they should go as well.
- **A write racing a FORGET.** If a write fetched the subject's DEK just before a FORGET,
  it can still store an envelope under the deleted key just after it. That value then
  reads as `nil`: it is lost, never revealed. A write that starts after the FORGET gets a
  new key.
- **The limits of crypto-shredding above still apply.** redb is copy-on-write, and backups keep deleted
  DEKs, so erasure holds only against someone without the master key and passphrase. Full
  shredding needs master-key rotation.
- **The subject id travels with the command.** Over plain TCP it is visible on the
  network; use TLS.
