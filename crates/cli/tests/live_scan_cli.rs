//! `kotama live scan` on a real process (this test binary): unknown initial
//! value first, then narrowing — the CLI path, not just the library call.
#![cfg(target_os = "linux")]

use std::process::Command;

fn kotama() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kotama"));
    command.args(["live", "scan"]);
    command
}

fn pid() -> String {
    std::process::id().to_string()
}

/// Unknown initial value + `--then unchanged`: every aligned slot is a
/// candidate at first, and the unchanged filter keeps them all (a process's
/// memory is mostly stable in the milliseconds between the two reads).
///
/// mutate: M3 (the CLI refuses --unknown).
#[test]
fn unknown_initial_value_scan_runs_on_a_live_process() {
    let output = kotama()
        .args([&pid(), "--unknown", "u32"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count_line = stdout
        .lines()
        .find(|line| line.contains("\"count\""))
        .unwrap_or_else(|| panic!("no count in {stdout}"));
    let count: usize = count_line
        .split(':')
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(',')
        .parse()
        .unwrap();
    assert!(count > 32, "expected many candidates, got {count}");
    assert!(count <= 200_000, "the MAX_HITS fuse did not hold: {count}");
}

/// Narrowing after an unknown first scan: `--then unchanged` must not grow the
/// candidate set.
#[test]
fn unknown_initial_value_then_unchanged_never_grows() {
    let first = kotama()
        .args([&pid(), "--unknown", "u64"])
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let narrowed = kotama()
        .args([
            &pid(),
            "--unknown",
            "u64",
            "--then",
            "unchanged",
            "--times",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        narrowed.status.success(),
        "{}",
        String::from_utf8_lossy(&narrowed.stderr)
    );
    let count = |out: &[u8]| -> usize {
        String::from_utf8_lossy(out)
            .lines()
            .find(|line| line.contains("\"count\""))
            .and_then(|line| line.split(':').nth(1))
            .map(|n| n.trim().trim_end_matches(',').parse().unwrap())
            .unwrap()
    };
    assert!(count(&narrowed.stdout) <= count(&first.stdout));
}

/// `--exact` and `--unknown` are two different first scans; asking for both is
/// a usage error, not a silent preference.
///
/// mutate: M4 (both first-scan selectors are accepted).
#[test]
fn exact_and_unknown_together_are_refused() {
    let output = kotama()
        .args([&pid(), "--exact", "u32:0", "--unknown", "u32"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("mutually exclusive"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// No first-scan selector at all is also a usage error.
#[test]
fn a_missing_first_scan_selector_is_refused() {
    let output = kotama().args([&pid()]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--exact or --unknown"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `--unknown bytes` has no width template (an AOB needs a pattern), so it is
/// refused by the kind parser rather than guessed.
#[test]
fn unknown_bytes_is_refused() {
    let output = kotama()
        .args([&pid(), "--unknown", "bytes"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--unknown wants u32|i32|u64|f32"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
