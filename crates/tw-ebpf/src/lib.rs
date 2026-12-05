//! Tracewarden eBPF programs.
//!
//! Status: placeholder. Phase P2 replaces this with Aya probes (`aya-ebpf`) for exec, network,
//! file and credential events. Licensed `GPL-2.0 OR MIT` because the kernel rejects programs that
//! call GPL-only helpers without a GPL-compatible license.

#![no_std]
