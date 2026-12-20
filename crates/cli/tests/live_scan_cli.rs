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

/// `--times` is bounded: one parameter must not be able to hold the command for
/// hours of 400ms sleeps. The wait is bounded too — if the cap is dropped, the
/// child would run 101 rounds (40s), so this test kills it at 5s and fails
/// instead of hanging the suite.
///
/// mutate: M8 (the round cap is dropped).
#[test]
fn times_above_the_cap_is_refused() {
    let mut child = kotama()
        .args([
            &pid(),
            "--unknown",
            "u32",
            "--then",
            "unchanged",
            "--times",
            "101",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("--times 101 ran past 5s: the round cap did not hold");
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    };
    let mut stderr = String::new();
    use std::io::Read;
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(2));
    assert!(stderr.contains("at most 100 rounds"), "{stderr}");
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

/// The candidate fuse is honest: a process with more than 200,000 aligned u32
/// slots reports `truncated: true` and exactly 200,000 hits — never a silent
/// prefix that looks complete.
///
/// mutate: M10 (the `truncated` marker is always false).
#[test]
fn a_large_process_reports_truncated_instead_of_a_silent_prefix() {
    let output = kotama()
        .args([&pid(), "--unknown", "u32"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"truncated\": true"), "{stdout}");
    assert!(stdout.contains("\"count\": 200000"), "{stdout}");
}

/// A small process stays under the fuse, says so, and its u64 candidates all
/// sit on absolute 8-byte boundaries (not merely aligned inside their region).
///
/// mutate: M11 (`truncated` hard-coded true) / M6 (alignment counted from the
/// region start) / M5 (one query continues, one stops at the region edge).
#[test]
fn a_small_process_is_not_truncated_and_aligns_on_absolute_addresses() {
    let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
    let target = child.id().to_string();
    // Give execve a moment to replace the image before scanning its maps.
    std::thread::sleep(std::time::Duration::from_millis(250));
    let output = kotama()
        .args([&target, "--unknown", "u64"])
        .output()
        .unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"truncated\": false"), "{stdout}");
    let count: usize = stdout
        .lines()
        .find(|line| line.contains("\"count\""))
        .and_then(|line| line.split(':').nth(1))
        .map(|n| n.trim().trim_end_matches(',').parse().unwrap())
        .unwrap();
    assert!(count > 0 && count < 200_000, "count={count}");
    for line in stdout.lines() {
        let trimmed = line.trim().trim_matches(|c| c == '"' || c == ',');
        if let Some(hex) = trimmed.strip_prefix("0x") {
            let address = u64::from_str_radix(hex, 16).unwrap();
            assert_eq!(address % 8, 0, "candidate {trimmed} is not 8-byte aligned");
        }
    }
}

/// A helper: spawn `/bin/sleep 20` and hand its pid to `run`, then reap it.
fn with_sleep<T>(run: impl FnOnce(&str) -> T) -> T {
    let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
    let target = child.id().to_string();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let out = run(&target);
    let _ = child.kill();
    let _ = child.wait();
    out
}

fn count_of(stdout: &str) -> usize {
    stdout
        .lines()
        .find(|line| line.contains("\"count\""))
        .and_then(|line| line.split(':').nth(1))
        .map(|n| n.trim().trim_end_matches(',').parse().unwrap())
        .unwrap_or_else(|| panic!("no count in {stdout}"))
}

fn scan(args: &[&str]) -> String {
    let output = kotama().args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The unknown scan is a superset of the exact zero scan: zeros are candidates
/// like everything else. A policy that filtered them (or an `--unknown` wired
/// to the exact path) would make the two counts equal.
///
/// mutate: M12 (the unknown scan is routed to the exact zero scan) / M1 (the
/// policy filters).
#[test]
fn unknown_collects_more_than_the_exact_zero_scan() {
    with_sleep(|target| {
        let unknown = count_of(&scan(&[target, "--unknown", "u32"]));
        let exact = count_of(&scan(&[target, "--exact", "u32:0"]));
        assert!(
            exact > 0,
            "the exact scan must find the zero slots it always found"
        );
        assert!(
            unknown > exact,
            "unknown {unknown} must exceed exact-zero {exact}"
        );
    });
}

/// Narrowing with `unchanged` on a mostly idle process keeps candidates — a
/// session whose kind drifted (say u64 scanned as u32) would answer zero.
///
/// mutate: M13 (the session kind is replaced).
#[test]
fn unchanged_after_unknown_keeps_candidates() {
    with_sleep(|target| {
        let out = scan(&[
            target,
            "--unknown",
            "u64",
            "--then",
            "unchanged",
            "--times",
            "2",
        ]);
        assert!(
            count_of(&out) > 0,
            "unchanged must keep the stable slots: {out}"
        );
    });
}

/// `--times N` really runs N rounds — each round waits 400ms for the target to
/// change. Timing is the observable; a loop clamped to one round finishes in
/// one sleep.
///
/// mutate: M14 (the round count is clamped) / M8 (the cap is dropped, which this
/// test does not cover).
#[test]
fn times_runs_the_requested_number_of_rounds() {
    with_sleep(|target| {
        let started = std::time::Instant::now();
        let _ = scan(&[
            target,
            "--unknown",
            "u32",
            "--then",
            "unchanged",
            "--times",
            "6",
        ]);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(2200),
            "six rounds slept only {elapsed:?}"
        );
    });
}
