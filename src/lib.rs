//! PQ-Vault: a privacy gateway that sits in front of a Redis-protocol data store.
//!
//! The library holds all proxy logic so that integration tests in `tests/` can start
//! the proxy in-process. `main.rs` is only a thin wrapper around it.

pub mod auth;
pub mod codec;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod detect;
pub mod error;
pub mod mask;
pub mod policy;
pub mod server;
pub mod session;
pub mod tls;
pub mod upstream;
