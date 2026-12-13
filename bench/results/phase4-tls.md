# Phase 4: TLS 1.3 handshake cost

- Date: 2026-12-14
- Machine: AMD Ryzen 7 7840HS w/ Radeon 780M Graphics, 8 cores / 16 threads, 15.3 GB RAM, Microsoft Windows 11 Home Single Language
- Toolchain: rustc 1.100.1 (MSVC), release profile, rustls 0.23.49, aws-lc-rs 1.20.0
- Command: `cargo bench --bench tls` (criterion, 100 samples, one thread)
- Setup: a rustls client and server in one thread, exchanging records through memory
  buffers. This measures CPU time only, with no network round trips. Each handshake is
  full, with a fresh key exchange and no resumption. Client and server both offer only the
  group under test. The certificate is the self-signed ECDSA P-256 one from
  `pq-vault gen-cert`. The server sends no session tickets, so the byte counts cover the
  handshake alone.

## Results

| Key exchange | Handshake time | Client → server | Server → client | Total |
|---|---:|---:|---:|---:|
| X25519MLKEM768 | 0.62 ms | 1,484 B | 1,751 B | 3,235 B |
| X25519 | 0.49 ms | 300 B | 663 B | 963 B |
| **Difference** | **+0.13 ms (+27%)** | **+1,184 B** | **+1,088 B** | **+2,272 B** |

The byte differences are exactly the ML-KEM-768 sizes:
- The client's key share grows by the 1,184-byte encapsulation key.
- The server's grows by the 1,088-byte ciphertext.
- The X25519 half (32 bytes each way) is present in both cases.

The extra time is ML-KEM key generation and encapsulation (client) and decapsulation
(server).

The handshake happens once per connection. Redis clients keep connections open and pool
them, so the extra 0.13 ms and 2.2 KB are paid once, not per command.

A default rustls client offers X25519MLKEM768 *and* sends a separate classical key share
(P-384, its first classical group). That adds about 100 bytes to its ClientHello; the
server still picks X25519MLKEM768.

## Certificate key type matters more than the key exchange

The first run used rcgen's default key type, **ECDSA P-384**:

| Key exchange | Handshake time (P-384 certificate) | Server → client |
|---|---:|---:|
| X25519MLKEM768 | 3.22 ms | 1,845 B |
| X25519 | 3.07 ms | 754 B |

Timing each handshake flight showed where the time went:
- About 2.4 ms was the client verifying the server's signature.
- About 0.5 ms was the server signing. Signing with P-384 alone takes about 0.36 ms on
  this build.

Switching the development certificate to **P-256** cut the handshake about fivefold. P-256
is the usual choice for TLS certificates. The post-quantum key exchange costs less than the
choice of signature curve did.
