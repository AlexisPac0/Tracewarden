//! Build and test tasks for Tracewarden: `cargo xtask <task>`.
//!
//! Tasks that need a real kernel (loading eBPF programs) run in a throwaway VM, never on the
//! developer's machine.

use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

use tw_engine::TreeKind;
use xtask::test_rules::{self, Tree};

const HELP: &str = "\
Usage: cargo xtask <task>

Tasks:
  build        Build the workspace. What runs in the kernel is built with it, by clang
  test-rules   Check every rule against its test events, learning sheet and catalogue
  vm-test      Run the tests that load programs into the kernel, in a virtual machine.
               An argument is the kernel to try
  help         Show this message";

fn main() -> ExitCode {
    let task = env::args().nth(1);
    match task.as_deref() {
        Some("build") => build(),
        Some("test-rules") => run_test_rules(),
        Some("vm-test") => run(Command::new("scripts/vm-test.sh")
            .args(env::args().skip(2))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))),
        Some("help" | "--help" | "-h") | None => {
            eprintln!("{HELP}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown task `{other}`\n\n{HELP}");
            ExitCode::FAILURE
        }
    }
}

/// Builds the workspace. `build.rs` of `tw-sensor` builds what runs in the kernel (ADR 0027).
fn build() -> ExitCode {
    let cargo = env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    run(Command::new(cargo).args(["build", "--workspace"]))
}

fn run(command: &mut Command) -> ExitCode {
    match command.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("could not run {:?}: {error}", command.get_program());
            ExitCode::FAILURE
        }
    }
}

/// Checks every rule under `rules/` against its test events, its learning sheet and
/// `docs/FEATURES.md`, from the workspace root so that paths in messages are relative to it.
fn run_test_rules() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    if let Err(error) = env::set_current_dir(&root) {
        eprintln!(
            "cannot enter the workspace root {}: {error}",
            root.display()
        );
        return ExitCode::FAILURE;
    }
    let report = test_rules::check(&Tree {
        rules: Path::new("rules"),
        learn: Path::new("learn"),
        features: Path::new("docs/FEATURES.md"),
        kind: TreeKind::Rules,
    });
    for failure in &report.failures {
        eprintln!("{failure}");
    }
    if report.passed() {
        println!("{}", report.summary());
        ExitCode::SUCCESS
    } else {
        eprintln!("{}", report.summary());
        ExitCode::FAILURE
    }
}
