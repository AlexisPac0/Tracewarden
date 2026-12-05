//! Library part of `tw-core`, the unprivileged Tracewarden daemon.
//!
//! The daemon's internals live here rather than in `main.rs` so they can be tested with
//! `cargo test` as an ordinary user, without the daemon running and without any privilege.
//! The binary only wires these pieces together. See `docs/ARCHITECTURE.md`.
