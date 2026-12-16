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
  build        Build eBPF programs (from P2), then the userspace workspace
  test-rules   Check every rule against its test events, learning sheet and catalogue
  vm-test      Run kernel integration tests in a throwaway VM (from P2)
  help         Show this message";

fn main() -> ExitCode {
    let task = env::args().nth(1);
    match task.as_deref() {
        Some("build") => build(),
        Some("test-rules") => run_test_rules(),
        Some("vm-test") => not_yet("vm-test", "P2"),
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

/// Builds the userspace workspace. The eBPF build step is added in phase P2.
fn build() -> ExitCode {
    let cargo = env::var("CARGO").unwrap_or_else(|_| String::from("cargo"));
    match Command::new(cargo).args(["build", "--workspace"]).status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("could not run cargo: {error}");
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

fn not_yet(task: &str, phase: &str) -> ExitCode {
    eprintln!("`{task}` is not available yet, it arrives in phase {phase}.");
    ExitCode::FAILURE
}
