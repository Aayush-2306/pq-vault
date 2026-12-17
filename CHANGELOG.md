# Changelog

All notable changes, one entry per tag. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.0] - unreleased

Proof and presentation. No change to how the proxy behaves.

### Added

- Detector evaluation on 10,000 labelled synthetic records: precision, recall and F1 per PII
  kind, false positives on hard negatives, and the documented limits (`examples/eval.rs`).
- Leak scan: writes synthetic PII through the proxy, then searches the raw bytes of
  blobasaur's files for it (`tools/leak-scan.ps1`). It also runs as an end-to-end test.
- Overhead benchmark script, direct vs proxied, for every policy action, over plain TCP and
  TLS (`bench/overhead.ps1`). The script is included, but its results aren't published yet.
- README, MIT licence and this changelog.

### Changed

- The threat model is complete, with a summary of who can do what.
- CI also checks that the evaluation report is current and runs the README's quickstart.

## [0.4.0] - 2026-12-15

Erasure and transport.

### Added

- `PQV.FORGET <subject_id>`: an admin erases a person by deleting their data key. Every value
  of theirs then reads as `nil`.
- TLS 1.3 for clients, preferring the post-quantum key exchange X25519MLKEM768.
  `require_post_quantum = true` refuses anything else. The negotiated group is logged.
- `pq-vault gen-cert` creates a self-signed development certificate.

### Changed

- Without `[tls]`, the proxy refuses to listen on a non-loopback address unless
  `allow_plaintext_non_loopback = true` is set.

### Fixed

- `docker-compose.yml` published blobasaur on every network interface, so clients could
  bypass the proxy. It is now loopback only.

## [0.3.0] - 2026-12-14

Post-quantum encryption.

### Added

- `encrypt` policy rules: every value is sealed with AES-256-GCM under its data subject's own
  key and bound to its key name and field.
- Per-subject keys wrapped with ML-KEM-768, in a local redb keystore with a bounded cache.
- A master key file protected by a passphrase (Argon2id), created with `pq-vault keygen`.
- Role-based reads: admins get the value, analysts a masked copy built on each read.

## [0.2.0] - 2026-12-12

PII detection and redaction.

### Added

- Detectors for Aadhaar (Verhoeff), payment cards (Luhn), PAN, Indian mobile numbers and
  email addresses.
- `policy.toml`: the longest matching key prefix decides between `allow` and `redact`.
- `redact` replaces PII with typed placeholders such as `<IN_PAN>` before a value is stored.

## [0.1.0] - 2026-12-11

Proxy foundation.

### Added

- RESP2 proxy in front of blobasaur, with an allowlist: SET (with EX), GET, DEL, EXISTS, TTL,
  EXPIRE, HSET, HGET and HDEL. Anything else is rejected and never forwarded.
- AUTH with admin and analyst roles. Passwords come from the environment.
- Request size limit, upstream connection pool, timeouts and clean shutdown.

[1.0.0]: https://github.com/Aayush-2306/pq-vault/compare/v0.4.0...v1.0.0
[0.4.0]: https://github.com/Aayush-2306/pq-vault/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Aayush-2306/pq-vault/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Aayush-2306/pq-vault/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Aayush-2306/pq-vault/releases/tag/v0.1.0
