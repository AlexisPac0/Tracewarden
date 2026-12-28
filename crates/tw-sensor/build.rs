//! Compiles what runs inside the kernel, `crates/tw-ebpf/exec.bpf.c`, with clang (ADR 0027), and lists the rules of this version, for `src/files/ours.rs`.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest as _, Sha256};

const PROGRAM: &str = "../tw-ebpf/exec.bpf.c";
const RULES: &str = "../../rules";

fn main() -> Result<(), String> {
    println!("cargo::rerun-if-changed=../tw-ebpf");
    println!("cargo::rerun-if-env-changed=CLANG");
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os != "linux") {
        return Ok(());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("cargo did not say where to write")?);
    let list = rules().map_err(|error| format!("cannot read {RULES}: {error}"))?;
    fs::write(out.join("rules.rs"), list).map_err(|error| error.to_string())?;
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_owned());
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

/// Each rule, as where it is in the folder of rules and the hash of what it holds.
fn rules() -> std::io::Result<String> {
    println!("cargo::rerun-if-changed={RULES}");
    let mut found = Vec::new();
    for folder in fs::read_dir(RULES)? {
        let folder = folder?.path();
        if !folder.is_dir() {
            continue;
        }
        for file in fs::read_dir(&folder)? {
            let file = file?.path();
            if file.extension().is_some_and(|end| end == "toml") {
                let name = file.strip_prefix(RULES).unwrap_or(Path::new(""));
                let hash = Sha256::digest(fs::read(&file)?);
                found.push((name.display().to_string(), hash));
            }
        }
    }
    found.sort();
    let mut list = String::from("&[\n");
    for (name, hash) in found {
        // Never fails: it is a text.
        let _ = writeln!(list, "    ({name:?}, {:?}),", hash.as_slice());
    }
    list.push(']');
    Ok(list)
}
