//! PQ-Vault: a privacy gateway that sits in front of a Redis-protocol data store.
//!
//! The library holds all proxy logic so that integration tests in `tests/` can start
//! the proxy in-process. `main.rs` is only a thin wrapper around it.
