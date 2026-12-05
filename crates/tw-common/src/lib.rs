//! Types shared between Tracewarden's eBPF programs (`tw-ebpf`) and userspace (`tw-sensor`).
//!
//! This crate is `no_std` so the same definitions compile for the kernel side and the host.
//! Every type sent through an eBPF map or ring buffer lives here, with a fixed `#[repr(C)]` layout.
//!
//! Status: placeholder, filled in phase P2.

#![no_std]
