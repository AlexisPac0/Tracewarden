# What runs in the kernel

`exec.bpf.c` tells which programs start ([ADR 0027](../../docs/adr/0027-which-programs-start.md)). `kernel.h` has the few things of the kernel it
reads. `build.rs` of `tw-sensor` compiles them with `clang`; it is not a crate.

Licensed `GPL-2.0 OR MIT`: the kernel refuses programs that call some of its helpers without a licence compatible with the GPL.

To try a change: `cargo xtask vm-test`, on a kernel in a virtual machine. Another one: `cargo xtask vm-test /path/to/vmlinuz`.
