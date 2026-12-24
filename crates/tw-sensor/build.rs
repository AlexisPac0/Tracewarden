//! Compiles what runs inside the kernel, `crates/tw-ebpf/exec.bpf.c`, with clang (ADR 0027).

use std::env;
use std::path::PathBuf;
use std::process::Command;

const PROGRAM: &str = "../tw-ebpf/exec.bpf.c";

fn main() -> Result<(), String> {
    println!("cargo::rerun-if-changed=../tw-ebpf");
    println!("cargo::rerun-if-env-changed=CLANG");
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os != "linux") {
        return Ok(());
    }
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_owned());
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("cargo did not say where to write")?);
    let is_big_endian = env::var("CARGO_CFG_TARGET_ENDIAN").is_ok_and(|endian| endian == "big");
    let status = Command::new(&clang)
        // `-g`: the loader needs the description of the types to find each field in the running kernel.
        .args(["-O2", "-g", "-Wall", "-Wextra", "-Werror", "-mcpu=v3"])
        .args(["-target", if is_big_endian { "bpfeb" } else { "bpfel" }])
        // The object is the same wherever it is built.
        .arg("-fdebug-compilation-dir=.")
        .args(["-c", PROGRAM, "-o"])
        .arg(out.join("exec.bpf.o"))
        .status()
        .map_err(|error| {
            format!(
                "{clang} cannot be run: {error}. It compiles what tw-sensor loads into the kernel. Install it: \
                 `sudo dnf install clang` on Fedora, `sudo apt install clang` on Debian and Ubuntu"
            )
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{clang} could not compile {PROGRAM}"))
    }
}
