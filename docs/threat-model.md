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
