# PQ-Vault

**A drop-in Redis proxy that encrypts personal data with post-quantum keys, masks it by role,
and erases a person with one command.**

[![ci](https://github.com/Aayush-2306/pq-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/Aayush-2306/pq-vault/actions/workflows/ci.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

## The problem

Applications put personal data (phone numbers, card numbers, tax IDs) into Redis-style stores
in plain text, where every service, backup and analyst can read it. Deleting one person's data
on request is hard, because copies live on in files and backups. And encrypted data stolen
today can be kept until a quantum computer can break the keys that protect it.

PQ-Vault sits between the application and the store and handles all three, with no change to
the application's code.

## Architecture

```mermaid
flowchart LR
    app["Redis client"] -- "RESP over TLS 1.3<br/>X25519MLKEM768" --> auth
    subgraph proxy["PQ-Vault (Rust, tokio)"]
        auth["AUTH + roles"] --> policy["Policy by key prefix"]
        policy -- allow --> up["Upstream pool"]
        policy -- redact --> detect["Detect PII, replace it"] --> up
        policy -- encrypt --> seal["Encrypt with the person's key<br/>(AES-256-GCM)"] --> up
        reads["Reads: decrypt, then admin gets plaintext,<br/>analyst gets masked.<br/>PQV.FORGET deletes the person's key."] -.- policy
    end
    seal <-- "per-person keys,<br/>wrapped with ML-KEM-768" --> keys[("Keystore (redb)")]
    up -- "RESP (envelopes only<br/>for encrypt rules)" --> store[("blobasaur<br/>sharded SQLite")]
    classDef note fill:#fff8c5,stroke:#d4a72c,color:#1f2328
    class reads note
```

[blobasaur](https://github.com/iamd3vil/blobasaur) is a Redis-protocol blob store. The proxy
detects Aadhaar, PAN, payment card and Indian mobile numbers, and email addresses.

## Demo

The admin writes and reads a value. All data here is made up.

```
admin> SET user:42:note "Asha called from 98765 43210 about PAN ABCPE1234F, card 4111 1111 1111 1111, mail asha@example.com"
OK
admin> GET user:42:note
"Asha called from 98765 43210 about PAN ABCPE1234F, card 4111 1111 1111 1111, mail asha@example.com"
```

The analyst reads the same key and gets a masked copy. The name stays, because regular
expressions can't find names (see [limitations](#limitations-and-future-work)).

```
analyst> GET user:42:note
"Asha called from <PHONE_IN> about PAN <IN_PAN>, card <CARD>, mail <EMAIL>"
```

The store itself, read directly, holds only ciphertext (shortened):

```
blobasaur> GET user:42:note
"PQV1\xf2\xe24\x18\x1d\x8e\xfb\xa5\x8e\xdd\xb6\xce\xeb]\xb09..."
```

Erasing the person deletes their key. Every value of theirs becomes unreadable, for everyone:

```
analyst> PQV.FORGET 42
(error) NOPERM this user has no permissions to run the 'pqv.forget' command
admin> PQV.FORGET 42
(integer) 1
admin> GET user:42:note
(nil)
```

## Key hierarchy

```mermaid
flowchart TB
    pass["Passphrase<br/>(environment)"] -- "Argon2id, 64 MiB" --> file["File key"]
    file -- "AES-256-GCM" --> master["Master key: ML-KEM-768 seed<br/>keys/master.key"]
    master -- "encapsulate, HKDF-SHA256" --> kek["Wrapping key<br/>one per person"]
    kek -- "AES-256-GCM" --> dek["Data key (DEK)<br/>one per person, in the keystore"]
    dek -- "AES-256-GCM" --> v1["user:42:note"] & v2["user:42:email"]
    forget(["PQV.FORGET 42"]) -. deletes .-> dek
```

## Quickstart

You need:

- **Rust 1.90 or later** ([rustup](https://rustup.rs))
- **Windows only:** Visual Studio Build Tools with the "Desktop development with C++" workload
- **Linux only:** a C compiler (`build-essential` on Debian and Ubuntu)
- **Docker** (Docker Desktop on Windows), for blobasaur and redis-cli

About five minutes. On a Ryzen 7 7840HS laptop with Windows, the commands themselves took
about 90 seconds, of which the **first build took 71 seconds** including downloading the crates
(blobasaur's 32 MB image was already there).

**1. Start blobasaur, create the master key, run the proxy.** `.env` holds the passwords and
the passphrase. Change the placeholders for anything but a trial.

Windows (PowerShell):

```powershell
git clone https://github.com/Aayush-2306/pq-vault
cd pq-vault
Copy-Item .env.example .env
docker compose up -d
cargo run -- keygen --out keys/master.key
cargo run
```

Linux:

```bash
git clone https://github.com/Aayush-2306/pq-vault
cd pq-vault
cp .env.example .env
docker compose up -d
cargo run -- keygen --out keys/master.key
cargo run
```

**2. Connect from a second terminal,** then try the commands from the demo. Use
`--user analyst --pass change-me-analyst` for the masked view, and port 6379 without a
user to look at blobasaur directly.

```powershell
# Windows
docker run --rm -it redis:8 redis-cli -h host.docker.internal -p 6390 --user admin --pass change-me-admin
```

```bash
# Linux
docker run --rm -it --network host redis:8 redis-cli -h 127.0.0.1 -p 6390 --user admin --pass change-me-admin
```

**3. Turn on post-quantum TLS.** Create a development certificate, uncomment the `[tls]`
section in `config/pqv.toml`, and start the proxy again:

```
cargo run -- gen-cert --out-dir keys
cargo run
```

Connect with the commands in [docs/tls.md](docs/tls.md). The proxy logs
`kx=X25519MLKEM768` for each post-quantum connection.

## Results

Measured on a laptop (Ryzen 7 7840HS) with synthetic data only.

| What | Result | Source |
|---|---|---|
| Plaintext found in blobasaur's files, encryption on | **0** of 550 strings searched | [leak-scan.ps1](tools/leak-scan.ps1) |
| The same scan with encryption off, as a check | 401 matches | [leak-scan.ps1](tools/leak-scan.ps1) |
| Detection on 10,000 synthetic records | precision 99.40%, recall 99.84%, F1 99.62% | [phase5-eval.md](bench/results/phase5-eval.md) |
| False positives on 4,000 look-alikes | 1.35% (nearly all order IDs that pass the card checksum) | [phase5-eval.md](bench/results/phase5-eval.md) |
| Detector speed on ordinary text | 76–180 MiB/s per thread | [phase2-detect.md](bench/results/phase2-detect.md) |
| Encrypt / decrypt 1 KiB | 0.89 µs / 0.77 µs | [phase3-crypto.md](bench/results/phase3-crypto.md) |
| Unwrap a person's key (ML-KEM-768), then cached | 11 µs, then 35 ns | [phase3-crypto.md](bench/results/phase3-crypto.md) |
| Storage overhead per value | 48 bytes | [phase3-crypto.md](bench/results/phase3-crypto.md) |
| Full TLS 1.3 handshake, post-quantum vs classical | 0.62 ms vs 0.49 ms, +2.2 KB | [phase4-tls.md](bench/results/phase4-tls.md) |

The detection numbers show that the patterns work as designed. They say little about messy
real-world text.

## Security highlights

- **Encryption doesn't depend on detection.** Under an `encrypt` rule every value is sealed,
  so PII the detector misses is still unreadable in the store.
- **Values are bound to their place.** The key name and field are part of the authenticated
  data, so an envelope that is changed or moved to another key is rejected.
- **Erasure by key deletion.** Each person has their own key, kept outside the store.
- **Fails closed.** If a scan, a key or an integrity check fails, nothing is stored or returned.
- **Hybrid post-quantum TLS.** A recorded session stays secret unless both X25519 and
  ML-KEM-768 are broken. `require_post_quantum = true` refuses classical clients.
- **No home-made cryptography:** RustCrypto and rustls with aws-lc-rs. The `ml-kem` crate has
  **not been independently audited**.

Read the [threat model](docs/threat-model.md) for what each attacker can and can't do, and
[docs/tls.md](docs/tls.md) for which clients negotiate post-quantum TLS.

## Limitations and future work

- **Names and addresses aren't detected**, so an analyst can see them. Planned: Microsoft
  Presidio as a sidecar.
- **No tamper-evident audit log.** Planned: a log signed with ML-DSA.
- **No master-key rotation.** Until then, old keystore backups together with the master key can
  bring erased data back.
- **No connection limit or idle timeout.** Planned: `max_clients`.
- **No rollback protection.** Someone with write access to the store can put back an older
  value of the same key.
- One proxy per keystore, a subset of Redis commands (strings and hashes), and no TLS to
  blobasaur.

## Development

```
cargo test
cargo test --test blobasaur -- --ignored   # end to end, needs: docker compose up -d
```

Licensed under [MIT](LICENSE). Changes are in the [changelog](CHANGELOG.md).
