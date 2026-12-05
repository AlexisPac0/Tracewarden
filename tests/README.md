# Integration tests

Tests that need a real kernel (loading eBPF programs, triggering system events) run in throwaway
virtual machines started by `cargo xtask vm-test`, on several kernels, never on the developer's
machine. They arrive with the first eBPF probes in phase P2.

Unit tests live next to the code in each crate (`cargo test --workspace`).
