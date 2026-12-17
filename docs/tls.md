# Connecting over TLS

Set up the proxy first, as in the [README quickstart](../README.md#quickstart): `.env`,
the master key, and blobasaur running.

The proxy's client listener can require TLS 1.3. It prefers the hybrid post-quantum key
exchange **X25519MLKEM768** and can be set to require it. See [threat-model.md](threat-model.md) for
what this protects and what it doesn't.

## 1. Create a development certificate

```powershell
cargo run -- gen-cert --out-dir keys
```

This writes `keys/tls-cert.pem` and `keys/tls-key.pem`: a self-signed ECDSA P-256
certificate for `localhost`, `127.0.0.1`, `::1` and `host.docker.internal`. The key file is
not encrypted. `keys/` is git-ignored. The command never overwrites existing files.

## 2. Turn TLS on

Uncomment the `[tls]` section in `config/pqv.toml`:

```toml
[tls]
cert_file = "../keys/tls-cert.pem"
key_file = "../keys/tls-key.pem"
require_post_quantum = false   # true: offer only X25519MLKEM768
```

From then on the listener accepts **only** TLS clients; a plain client is disconnected.
Start the proxy as usual:

```powershell
cargo run -- --config config/pqv.toml
```

## 3. Connect with redis-cli

redis-cli runs in Docker. Mount the certificate so it can verify the proxy.

On Windows, containers reach the proxy through `host.docker.internal`:

```powershell
docker run --rm -it -v ${PWD}/keys:/certs:ro redis:8 `
  redis-cli -h host.docker.internal -p 6390 --tls --cacert /certs/tls-cert.pem `
  --user admin --pass <admin password>
```

On Linux, `host.docker.internal` can't reach a proxy that listens on loopback, so use the
host's network:

```bash
docker run --rm -it --network host -v "$PWD/keys:/certs:ro" redis:8 \
  redis-cli -h 127.0.0.1 -p 6390 --tls --cacert /certs/tls-cert.pem \
  --user admin --pass <admin password>
```

The proxy logs one line per connection with the negotiated key exchange group. **That
line is the proof** that the post-quantum exchange happened:

```
TLS established kx=X25519MLKEM768 version=TLSv1_3 suite=TLS13_AES_256_GCM_SHA384 handshake=Full
```

## Which group does redis-cli negotiate?

redis-cli uses the system OpenSSL of its image. ML-KEM support arrived in OpenSSL 3.5,
whose default key shares are X25519MLKEM768 and X25519. redis-cli 8.12 can also set the
groups itself (`--tls-groups`); the table shows the defaults. redis-cli 7.4 has no such option.

These were measured against the proxy on 2026-12-14. The OpenSSL versions come from
`dpkg -s` in each image.

| Image | Base | OpenSSL | `require_post_quantum = false` | `require_post_quantum = true` |
|---|---|---|---|---|
| `redis:8` (8.12.2) | Debian 13 trixie | 3.5.10 | `kx=X25519MLKEM768`, `handshake=Full` | connects, `kx=X25519MLKEM768` |
| `redis:7` (7.4.12) | Debian 12 bookworm | 3.0.22 | `kx=secp384r1`, `handshake=FullWithHelloRetryRequest` | refused: `SSL_connect failed: sslv3 alert handshake failure` (proxy log: `NoKxGroupsInCommon`) |

Why redis:7 ends up on P-384: OpenSSL 3.0 lists several classical groups but sends a key
share only for X25519. rustls ranks P-384 above X25519, so the server asks the client to
retry with P-384 (a HelloRetryRequest, one extra round trip). The session is classical
and is not protected against a future quantum computer.

**Use `redis:8` (or any client with OpenSSL 3.5+) for post-quantum connections.**

A plain client (no `--tls`) against a TLS listener fails with something like
`Protocol error, got "\x15" as reply type byte`. `\x15` is the first byte of the TLS alert
the proxy sends before closing.

## Other clients

- **rustls** (Rust): the default `aws_lc_rs` provider offers X25519MLKEM768 first.
- **OpenSSL 3.5+** based clients: X25519MLKEM768 by default.
- **redis-benchmark** supports the same `--tls --cacert` options as redis-cli.

To check any client, connect once and read the proxy's `kx=` log line.
