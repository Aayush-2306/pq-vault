# Phase 3: encryption costs

- Date: 2026-12-13
- Machine: AMD Ryzen 7 7840HS w/ Radeon 780M Graphics, 8 cores / 16 threads, 15.3 GB RAM, Microsoft Windows 11 Home Single Language
- Toolchain: rustc 1.100.1 (MSVC), release profile, aes-gcm 0.11.1, ml-kem 0.3.8, redb 5.0.1, argon2 0.6.0
- Command: `cargo bench --bench crypto` (criterion, one thread)
- Input: synthetic prose with a made-up phone number about every 200 bytes

## Envelope (AES-256-GCM)

Seal includes drawing a random nonce from the OS; open includes parsing the header and
checking the tag.

| Value size | Seal | Seal throughput | Open | Open throughput |
|---|---:|---:|---:|---:|
| 100 B | 0.72 µs | 132 MiB/s | 0.48 µs | 198 MiB/s |
| 1 KiB | 0.89 µs | 1.07 GiB/s | 0.77 µs | 1.24 GiB/s |
| 64 KiB | 28.2 µs | 2.16 GiB/s | 26.8 µs | 2.27 GiB/s |
| 1 MiB | 0.93 ms | 1.05 GiB/s | 0.69 ms | 1.41 GiB/s |

Below a few KiB the fixed costs (the nonce, the AAD, setting up the cipher) dominate.
Sealing 8 KiB (`BLOCKING_SCAN_BYTES`) takes a few microseconds, so values up to that size
are sealed and opened on the session's task; larger ones go to the blocking pool with the
scan. A maximum-size request (1 MiB) costs about 1 ms of AES-GCM.

## Analyst read: open, then detect + redact

An analyst's masked view is built from the decrypted value on every read, so it costs a
detector scan on top of the open.

| Value size | Time | Throughput |
|---|---:|---:|
| 100 B | 1.0 µs | 93 MiB/s |
| 1 KiB | 6.4 µs | 153 MiB/s |
| 64 KiB | 373 µs | 167 MiB/s |

The scan dominates: about 6x the cost of an admin read at 1 KiB, and 14x at 64 KiB. This is
the price of not storing a readable masked copy. Admin reads, and every write, run no
detector under an `encrypt` rule.

## Keystore (per-subject DEKs)

| Operation | Time | What it does |
|---|---:|---|
| Cache hit | 35 ns | one `HashMap` lookup under a mutex |
| Cache miss | 11 µs | redb read, ML-KEM-768 decapsulation, HKDF, AES-GCM unwrap, cache insert |
| `get_or_create`, new subject | 0.70 ms | new DEK, ML-KEM-768 encapsulation, wrap, redb write commit (fsync) |

A miss runs on tokio's blocking pool. The first write for a new subject is dominated by the
fsync of the redb commit; every later write for that subject is a cache hit while it stays
in the cache (`dek_cache_entries`, 10,000 by default).

## Master key load (once per startup)

| Operation | Time |
|---|---:|
| Argon2id (m = 64 MiB, t = 3, p = 1) + AES-GCM unwrap of the ML-KEM seed | 111 ms |

This is deliberately slow and memory-hard, so guessing the passphrase from a stolen
`keys/master.key` is expensive. Startup runs it on the blocking pool.

## Storage overhead

Every envelope adds 48 bytes: `PQV1` (4), key id (16), nonce (12) and the GCM tag (16).
Nothing else is stored; there is no readable masked copy.

| Value size | Stored size | Overhead |
|---|---:|---:|
| 100 B | 148 B | 48% |
| 1 KiB | 1,072 B | 4.7% |
| 64 KiB | 65,584 B | 0.07% |

Each subject also has one 1,165-byte record in the keystore (mostly the 1,088-byte ML-KEM
ciphertext), stored once, however many values the subject has.
