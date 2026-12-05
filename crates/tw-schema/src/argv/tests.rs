use super::*;
use crate::ValidationError;

fn args(values: &[&str]) -> Vec<Arg> {
    values.iter().map(|v| Arg::new(*v).unwrap()).collect()
}

#[test]
fn empty_argv_is_valid() {
    // `execve(path, {NULL}, envp)` is legal; PwnKit (CVE-2021-4034) relied on it.
    let argv = Argv::new(Vec::new()).unwrap();
    assert!(argv.args().is_empty());
    assert!(!argv.is_truncated());
}

#[test]
fn new_enforces_count_and_total_limits() {
    assert!(Argv::new(args(&["x"; 256])).is_ok());
    assert_eq!(
        Argv::new(args(&["x"; 257])).unwrap_err(),
        ValidationError::TooManyItems {
            field: "argv",
            count: 257,
            max: 256
        }
    );

    // 8 arguments of 4096 bytes are exactly 32 KiB; one more byte is too many.
    let full = "a".repeat(4096);
    let mut values = vec![full.as_str(); 8];
    assert!(Argv::new(args(&values)).is_ok());
    values.push("b");
    assert_eq!(
        Argv::new(args(&values)).unwrap_err(),
        ValidationError::TooLong {
            field: "argv",
            len: 32 * 1024 + 1,
            max: 32 * 1024
        }
    );
}

#[test]
fn truncating_keeps_small_argv_untouched() {
    let argv = Argv::truncating(["/tmp/.x/run", "-d", ""]);
    assert_eq!(argv.args(), args(&["/tmp/.x/run", "-d", ""]).as_slice());
    assert_eq!(argv.truncation(), None);
}

#[test]
fn truncating_cuts_a_long_argument_and_records_the_original_size() {
    let long = "A".repeat(10_000);
    let argv = Argv::truncating(["sh", long.as_str()]);
    assert_eq!(argv.args().len(), 2);
    assert_eq!(argv.args()[1].as_str().len(), Arg::MAX_LEN);
    assert_eq!(
        argv.truncation(),
        Some(ArgvTruncation {
            original_count: 2,
            original_bytes: 10_002
        })
    );
}

#[test]
fn truncating_drops_arguments_past_256() {
    let many = vec!["x"; 1000];
    let argv = Argv::truncating(&many);
    assert_eq!(argv.args().len(), Argv::MAX_ARGS);
    assert_eq!(
        argv.truncation(),
        Some(ArgvTruncation {
            original_count: 1000,
            original_bytes: 1000
        })
    );
}

#[test]
fn truncating_stops_at_the_total_budget() {
    // A 2 MiB padded command line, the kind an attacker would use to hide a payload.
    let pad = "P".repeat(4096);
    let mut input = vec!["/bin/sh", "-c", "payload"];
    input.extend(std::iter::repeat_n(pad.as_str(), 512));
    let argv = Argv::truncating(&input);

    assert!(argv.total_bytes() <= Argv::MAX_TOTAL_BYTES);
    assert_eq!(
        &argv.args()[..3],
        args(&["/bin/sh", "-c", "payload"]).as_slice()
    );
    let truncation = argv.truncation().unwrap();
    assert_eq!(truncation.original_count(), 515);
    assert_eq!(truncation.original_bytes(), 7 + 2 + 7 + 512 * 4096);
}

#[test]
fn truncating_fills_the_budget_exactly_by_cutting_the_last_argument() {
    let big = "a".repeat(4000);
    let input = vec![big.as_str(); 9]; // 36 000 bytes
    let argv = Argv::truncating(&input);
    assert_eq!(argv.total_bytes(), Argv::MAX_TOTAL_BYTES);
    assert_eq!(argv.args().len(), 9);
    assert_eq!(argv.args()[8].as_str().len(), 32 * 1024 - 8 * 4000);
}

#[test]
fn truncating_never_splits_a_character() {
    let long = "é".repeat(3000); // 6000 bytes
    let argv = Argv::truncating([long.as_str()]);
    // 4096 is on a boundary of 2-byte characters; make it odd to force a step back.
    assert_eq!(argv.args()[0].as_str().len(), 4096);
    let odd = format!("x{long}");
    let argv = Argv::truncating([odd.as_str()]);
    assert_eq!(argv.args()[0].as_str().len(), 4095);
}

#[test]
fn with_truncation_rejects_inconsistent_metadata() {
    let kept = args(&["a", "b"]);
    // Original smaller than what was kept.
    assert!(matches!(
        Argv::with_truncation(kept.clone(), ArgvTruncation::new(1, 2)),
        Err(ValidationError::InconsistentTruncation { .. })
    ));
    assert!(matches!(
        Argv::with_truncation(kept.clone(), ArgvTruncation::new(2, 1)),
        Err(ValidationError::InconsistentTruncation { .. })
    ));
    // Claims a truncation but nothing was cut.
    assert!(matches!(
        Argv::with_truncation(kept.clone(), ArgvTruncation::new(2, 2)),
        Err(ValidationError::InconsistentTruncation { .. })
    ));
    // Valid: one argument dropped, or bytes cut.
    assert!(Argv::with_truncation(kept.clone(), ArgvTruncation::new(3, 3)).is_ok());
    assert!(Argv::with_truncation(kept, ArgvTruncation::new(2, 5000)).is_ok());
}

#[test]
fn with_truncation_still_enforces_limits() {
    assert!(matches!(
        Argv::with_truncation(args(&["x"; 257]), ArgvTruncation::new(1000, 1000)),
        Err(ValidationError::TooManyItems { .. })
    ));
}

#[test]
fn nothing_is_kept_after_an_argument_cut_by_the_total_budget() {
    // 7 arguments of 4096 bytes leave 4096 bytes of budget. The 8th argument starts with
    // one ASCII byte then 2-byte characters, so cutting it at 4096 bytes would split a
    // character: it is cut at 4095 bytes and 1 byte of budget is left over. The short
    // arguments after it must not be kept, or the event would show arguments out of the
    // context that was cut away.
    let full = "a".repeat(4096);
    let split = format!("x{}", "é".repeat(3000));
    let mut input: Vec<&str> = vec![full.as_str(); 7];
    input.extend([split.as_str(), "y", "-rf", "/"]);
    let argv = Argv::truncating(&input);

    assert_eq!(argv.args().len(), 8);
    assert_eq!(argv.args()[7].as_str().len(), 4095);
    assert_eq!(
        argv.truncation().map(ArgvTruncation::original_count),
        Some(11)
    );
}
