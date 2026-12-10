# Phase 1 baseline: direct vs proxied

- Date: 2026-12-10 23:22
- Commit: 76acbad
- Machine: AMD Ryzen 7 7840HS w/ Radeon 780M Graphics, 8 cores / 16 threads, 15.3 GB RAM, Microsoft Windows 11 Home Single Language
- redis-benchmark: `-t set,get -n 100000 -c 50 -q` (redis:7 image, in Docker)
- Proxy: release build, upstream `pool_size = 64`, plain TCP (no TLS yet)

## Summary

| Test | Direct rps | Proxied rps | Change | Direct p50 (ms) | Proxied p50 (ms) |
|---|---:|---:|---:|---:|---:|
| SET | 2,078 | 2,022 | -2.7% | 22.91 | 23.18 |
| GET | 10,319 | 10,652 | +3.2% | 4.26 | 4.15 |

## Direct to blobasaur (:6379)

```
SET: 2078.40 requests per second, p50=22.911 msec
GET: 10318.85 requests per second, p50=4.255 msec
```

## Through PQ-Vault (:6390)

```
SET: 2022.45 requests per second, p50=23.183 msec
GET: 10651.90 requests per second, p50=4.151 msec
```

## Notes

- Both paths cross Docker Desktop's network boundary. The direct path crosses it once
  (benchmark container -> blobasaur container). The proxied path crosses it twice
  (benchmark container -> proxy on the host -> blobasaur container), so part of the
  overhead is Docker networking, not the proxy itself.
- redis-benchmark sends `CONFIG GET` at startup. Neither blobasaur nor the proxy (not on
  the allowlist) supports it; redis-benchmark prints a warning and carries on.
- Each proxy session handles one command at a time and each command borrows one upstream
  connection, so throughput is bounded by `min(clients, pool_size)` round trips in flight.
- SET throughput is dominated by blobasaur's write path (SQLite), which takes many
  milliseconds per write even when accessed directly, so the proxy's own overhead shows up
  mainly in the GET numbers.
- Single runs on a laptop vary by several percent between runs; compare trends, not digits.

## Run history (same day, same machine)

- An earlier run gave SET 2,590 → 2,371 rps (-8.5%) and GET 16,869 → 13,765 rps (-18%).
  Absolute numbers on this laptop moved by up to ~40% between runs (Docker Desktop and power
  state), so treat any single delta as noise unless it repeats.
- One run was aborted: throughput dropped to 0 for over 2 s during GET. The proxy's 2 s
  `request_timeout_ms` turned the 18 in-flight GETs into `ERR upstream unavailable`, and
  redis-benchmark exits on the first error reply. Six follow-up GET-only runs (3 direct,
  3 proxied) showed no stalls. The direct path has no timeout, so the same pause there would
  only show up as a slow interval, not an error.
