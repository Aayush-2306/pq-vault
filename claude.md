# PQ-Vault

A post-quantum privacy gateway for Redis-protocol data stores. It is a drop-in Rust proxy in front
of blobasaur (a Redis-protocol blob store backed by sharded SQLite). It detects personal data (PII)
when data is written, encrypts it with post-quantum key protection, returns real or masked values
depending on the user's role, and erases everything about one person with a single command.
Applications need no code changes: any Redis client connects to the proxy as if it were Redis.

Personal portfolio project. Code must be clean, tested and easy to explain in an interview.
Prefer simple, readable designs over clever ones.

## Environment (important)

- **Development is on native Windows** (PowerShell, VS Code). No WSL shell, no bash scripts.
  Write scripts in PowerShell (`.ps1`) or Python. Use `PathBuf`, never hard-coded `/` paths.
- Rust MSVC toolchain. rustls uses aws-lc-rs; `AWS_LC_SYS_PREBUILT_NASM=1` is set so NASM is not
  needed.
- **Never use Unix-only APIs** (`tokio::signal::unix`, `std::os::unix`, `libc`). Use
  `tokio::signal::ctrl_c()` for shutdown.
- blobasaur does not build on Windows, so it runs in Docker Desktop
  (`ghcr.io/iamd3vil/blobasaur:latest`). Its config is `config/blobasaur.toml`, mounted at
  `/app/config.toml`. It listens on `localhost:6379`.
- The proxy runs natively on Windows and listens on `127.0.0.1:6390`.
- Redis tools run from Docker and reach the host via `host.docker.internal`:
  `docker run --rm -it redis:7 redis-cli -h host.docker.internal -p 6390`
- CI runs on both `windows-latest` and `ubuntu-latest`.

## Architecture

```
Redis client ──RESP (TLS X25519MLKEM768 from Phase 4)──► PQ-Vault proxy :6390 ──RESP──► blobasaur :6379 (Docker)
                                                          │
                                                          └── keystore (local redb file, data/keystore.redb)
```

## Project structure

```
pq-vault/
├── Cargo.toml
├── docker-compose.yml        # blobasaur (Presidio later)
├── config/
│   ├── pqv.toml              # listen/upstream address, users + roles, TLS + keystore paths
│   ├── policy.toml           # key prefix → allow | redact | encrypt
│   └── blobasaur.toml        # mounted into the blobasaur container
├── .env.example              # placeholder passwords; copy to .env (git-ignored)
├── src/
│   ├── main.rs               # load .env + config, start server, ctrl_c shutdown
│   ├── lib.rs                # module tree; lets tests/ start the proxy in-process
│   ├── config.rs  error.rs
│   ├── codec.rs              # RESP2 codec with a per-frame size limit
│   ├── server.rs             # accept loop, one tokio task per client
│   ├── session.rs            # per-connection state (role); read frame → handle → reply
│   ├── upstream.rs           # connection pool to blobasaur
│   ├── auth.rs               # AUTH, roles: admin | analyst
│   ├── policy.rs             # match key → rule, extract subject id
│   ├── commands/
│   │   ├── mod.rs            # command allowlist + dispatch
│   │   ├── strings.rs        # SET GET DEL EXISTS TTL EXPIRE
│   │   ├── hashes.rs         # HSET HGET HDEL
│   │   └── pqv.rs            # PQV.FORGET
│   ├── detect/
│   │   ├── mod.rs            # Detector trait, Finding { kind, start, end }
│   │   ├── aadhaar.rs        # Verhoeff checksum
│   │   ├── pan.rs  email.rs  phone.rs
│   │   └── card.rs           # Luhn checksum
│   ├── mask.rs               # masked copy from findings
│   └── crypto/
│       ├── kem.rs            # ML-KEM-768 encapsulate/decapsulate + HKDF-SHA256
│       ├── dek.rs            # AES-256-GCM
│       ├── envelope.rs       # stored value format
│       └── keystore.rs       # wrapped per-subject DEKs (redb)
├── tests/                    # integration tests (proxy + blobasaur)
├── bench/                    # PowerShell benchmark scripts + results
├── tools/                    # Python synthetic-data generator, leak-scan script
├── docs/                     # architecture.md, threat-model.md, benchmarks.md
└── .github/workflows/ci.yml  # fmt, clippy, tests on Windows + Ubuntu
```

Single crate. Create modules only when the phase that needs them starts.

## Key design decisions

- **Subject id** comes from the key name, using the pattern in policy.toml (e.g. `user:{id}:`).
- **Key hierarchy:** one ML-KEM-768 master key pair in `keys/` (git-ignored), loaded with a
  passphrase from the `PQV_MASTER_PASSPHRASE` env var. Per subject: random 32-byte DEK;
  ML-KEM encapsulation → shared secret → HKDF-SHA256 → KEK → AES-256-GCM wraps the DEK.
  Keystore stores `{kem_ciphertext, wrapped_dek}` per subject.
- **Envelope (stored value):** `"PQV1" | key_id | nonce(12B) | masked_len | masked | ciphertext+tag`.
  AES-GCM AAD = the Redis key name, so a ciphertext cannot be moved to another key.
- **Reads:** envelope values → admin gets plaintext, analyst gets the masked copy. Non-envelope
  values are returned unchanged.
- **Crypto-shredding:** `PQV.FORGET <id>` deletes the subject's DEK from the keystore. The keystore
  is separate from blobasaur so a deleted key does not linger in blobasaur's SQLite pages.
- If a value has no detected PII, it is stored as is, even under an `encrypt` rule.
- **Proxy passwords** come from environment variables, never from pqv.toml. Each `[[users]]`
  entry has `name`, `role` and `password_env` (the env var's name). A git-ignored `.env` is
  loaded at startup with dotenvy (`.env.example` holds placeholders only); startup fails with a
  clear error if a referenced variable is missing or empty. `AUTH <user> <password>` checks the
  named user; `AUTH <password>` (redis-cli/redis-benchmark `-a`) checks `default_user`.
  Passwords are compared as SHA-256 digests in constant time with `subtle`, so timing leaks
  neither the password nor its length. Every failure returns Redis's
  `WRONGPASS invalid username-password pair or user is disabled.`, so a wrong username and a
  wrong password look the same. Passwords are held in `Zeroizing<String>` and never logged.
  Tests build the config in code (lookup closure), not from real env vars.
- **Auth gate:** before AUTH, every command gets `NOAUTH Authentication required.`, including
  unknown ones, so nothing about the allowlist is revealed. Exceptions: `AUTH`, `QUIT`, and
  `HELLO`, which always gets `NOPROTO unsupported protocol version` so RESP3 clients fall back
  to RESP2.

## Phases

- [x] **Phase 1, proxy foundation.** RESP2 TCP proxy. Pass through SET (with EX), GET, DEL, EXISTS,
      TTL, EXPIRE, HSET, HGET, HDEL. AUTH with roles from config. Unsupported commands get a clear
      error. Baseline benchmark with redis-benchmark (direct vs proxied).
- [ ] **Phase 2, detection and policy.** Detectors for Aadhaar, PAN, email, Indian mobile, card
      number. policy.toml rules. `redact` replaces spans with typed placeholders like `<IN_PAN>`.
- [ ] **Phase 3, post-quantum encryption.** Keystore, KEM wrapping, envelope, role-based reads.
- [ ] **Phase 4, erasure and transport.** `PQV.FORGET`, rustls TLS preferring X25519MLKEM768.
- [ ] **Phase 5, proof.** Benchmarks, precision/recall on synthetic data, leak scan of the SQLite
      shards, docs/threat-model.md, README with a demo.
- [ ] **Phase 6, optional.** Presidio sidecar for names (async, off the write path), ML-DSA-signed
      audit log, cluster mode, dashboard.

Tick a phase when it is done.

## Out of scope (do not build unless asked)

Binary/image values, Redis lists/sets/sorted sets/streams, MULTI/Lua/pub-sub, HSM or cloud KMS,
format-preserving encryption, high availability, cluster mode before Phase 6.

## Rules

- Never implement cryptographic primitives by hand. Use RustCrypto crates (`ml-kem`, `aes-gcm`,
  `hkdf`, `sha2`) and `rustls`. Note in docs that `ml-kem` is not independently audited.
- Wipe key material with `zeroize`. Never log keys, plaintext values or detected PII.
- Never use real personal data in tests, fixtures, examples or commit messages. Synthetic only.
- `keys/`, `data/` and `.env` are git-ignored. Never commit them.
- No `unwrap()`/`expect()` outside tests and startup in `main`. `thiserror` in modules,
  `anyhow` in `main`.
- Every module has unit tests. Detectors need positive and negative cases, including checksum
  failures.
- Don't block the tokio runtime; use `spawn_blocking` for CPU-heavy work.
- Small commits with conventional messages (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Plan before coding each phase and show the plan first. Explain non-obvious choices; the owner
  must be able to explain every part in an interview.

## Commands (PowerShell)

```powershell
docker compose up -d                                   # start blobasaur
cargo run -- --config config/pqv.toml                  # start the proxy
cargo test
cargo fmt --all; cargo clippy --all-targets -- -D warnings
docker run --rm -it redis:7 redis-cli -h host.docker.internal -p 6390 -a <password>
docker run --rm redis:7 redis-benchmark -h host.docker.internal -p 6379 -t set,get -n 100000 -q   # direct
docker run --rm redis:7 redis-benchmark -h host.docker.internal -p 6390 -a <password> -t set,get -n 100000 -q   # proxied
```