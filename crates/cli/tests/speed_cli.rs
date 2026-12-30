//! `kotama live speed`: the argument surface is checked without a payload; the
//! real scaling path needs a built payload (`KOTAMA_PAYLOAD_SO`) and a `cc`.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

/// The payload the lane built, resolved to an absolute path: `cargo test` runs
/// the binary from the crate directory, and a relative `LD_PRELOAD` would be
/// resolved against the *target's* working directory instead.
fn payload() -> Option<PathBuf> {
    let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
        eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so> to run the live speed e2e");
        return None;
    };
    Some(
        std::fs::canonicalize(&payload)
            .unwrap_or_else(|err| panic!("KOTAMA_PAYLOAD_SO={payload}: {err}")),
    )
}

/// Every malformed command line is a usage error (rc 2) before anything is
/// launched, and the message names the cause: a missing or repeated
/// `--preload` / `--factor`, a missing `--`, an empty command, a non-positive
/// or non-numeric factor, and an unknown flag.
///
/// mutate: M3 (factor positivity not checked) / M4 (a garbage factor parses as 1) /
/// M5 (unknown flags are ignored) / M6 (an empty command launches) / M7 (a repeated
/// flag is accepted).
#[test]
fn speed_refuses_malformed_arguments_before_launching() {
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec![], "speed wants -- before the command"),
        (vec!["--preload", "x"], "speed wants -- before the command"),
        (vec!["--factor", "2"], "speed wants -- before the command"),
        (
            vec!["--preload", "x", "--factor", "2"],
            "speed wants -- before the command",
        ),
        (
            vec!["--preload", "x", "--factor", "2", "--"],
            "speed wants a command after --",
        ),
        (
            vec!["--preload", "x", "--factor", "0", "--", "true"],
            "--factor must be positive and finite",
        ),
        (
            vec!["--preload", "x", "--factor", "-3", "--", "true"],
            "--factor must be positive and finite",
        ),
        (
            vec!["--preload", "x", "--factor", "nan", "--", "true"],
            "--factor must be positive and finite",
        ),
        (
            vec!["--preload", "x", "--factor", "inf", "--", "true"],
            "--factor must be positive and finite",
        ),
        (
            vec!["--preload", "x", "--factor", "two", "--", "true"],
            "--factor wants a number",
        ),
        (
            vec!["--preload", "x", "--bogus", "--", "true"],
            "unknown speed argument",
        ),
        (vec!["--factor", "2", "--", "true"], "speed wants --preload"),
        (vec!["--preload", "x", "--", "true"], "speed wants --factor"),
        (
            vec![
                "--preload",
                "x",
                "--preload",
                "y",
                "--factor",
                "2",
                "--",
                "true",
            ],
            "--preload is given twice",
        ),
        (
            vec![
                "--preload",
                "x",
                "--factor",
                "2",
                "--factor",
                "3",
                "--",
                "true",
            ],
            "--factor is given twice",
        ),
    ];
    for (bad, expected) in cases {
        let mut args = vec!["live", "speed"];
        args.extend(bad.iter().copied());
        let output = kotama().args(args).output().expect("run kotama");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{bad:?}: {stderr}{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            stderr.contains(expected),
            "{bad:?} should say {expected:?}: {stderr}"
        );
    }
}

/// A target built here: it imports the three read-group clock APIs. With no
/// argument it prints its pid and then `CLOCK_MONOTONIC` twenty times 50 ms
/// apart and exits 0; `exit7` and `term` keep calling the clocks for about a
/// second (long enough for the install to land) and then exit 7 / raise SIGTERM.
struct Ticker {
    binary: PathBuf,
    dir: PathBuf,
}

impl Ticker {
    fn build() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-speed-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).expect("make the target directory");
        let source = dir.join("ticker.c");
        let binary = dir.join("ticker");
        std::fs::write(
            &source,
            concat!(
                "#include <signal.h>\n#include <stdio.h>\n#include <time.h>\n",
                "#include <sys/time.h>\n#include <unistd.h>\n",
                "static void clocks(void){struct timespec ts;struct timeval tv;",
                "clock_gettime(CLOCK_MONOTONIC,&ts);gettimeofday(&tv,0);time(0);}\n",
                "int main(int argc,char **argv){\n",
                "  if(argc>1){for(int i=0;i<20;i++){clocks();usleep(50000);}",
                "if(argv[1][0]=='t'){raise(SIGTERM);}return 7;}\n",
                "  printf(\"%d\\n\",(int)getpid());fflush(stdout);\n",
                "  for(int i=0;i<20;i++){struct timespec ts;clocks();",
                "clock_gettime(CLOCK_MONOTONIC,&ts);",
                "printf(\"%lld\\n\",(long long)ts.tv_sec*1000000000LL+ts.tv_nsec);",
                "fflush(stdout);usleep(50000);}\n",
                "  return 0;}\n",
            ),
        )
        .expect("write the ticker source");
        let built = Command::new("cc")
            .args(["-O0", "-o"])
            .arg(&binary)
            .arg(&source)
            .output()
            .expect("run cc");
        assert!(
            built.status.success(),
            "cc failed to build the ticker: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        Self { binary, dir }
    }

    fn path(&self) -> &std::path::Path {
        &self.binary
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn speed(
    payload: &std::path::Path,
    target: &std::path::Path,
    extra: &[&str],
) -> std::process::Output {
    kotama()
        .args([
            "live",
            "speed",
            "--preload",
            &payload.to_string_lossy(),
            "--factor",
            "10",
            "--",
        ])
        .arg(target)
        .args(extra)
        .output()
        .expect("run kotama live speed")
}
/// The end-to-end proof: under `live speed --factor 10` the virtual monotonic
/// clock still reads about 1 s across its twenty 50 ms sleeps while only about a
/// tenth of that really passes (the wait group divides each sleep by the factor), the stderr report
/// names the target's pid (printed by the target itself), the factor and the
/// four redirected slots (three clocks and usleep), and the exit code is the
/// target's own.
///
/// mutate: M1 (the factor is forwarded as 1) / M2 (the report drops its hooks).
#[test]
fn speed_scales_a_preloaded_target_and_reports_the_hooks() {
    let Some(payload) = payload() else {
        return;
    };
    let ticker = Ticker::build();
    let started = Instant::now();
    let output = speed(&payload, ticker.path(), &[]);
    let wall = started.elapsed();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let report_line = stderr
        .lines()
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON report on stderr: {stderr}"));
    let report: serde_json::Value = serde_json::from_str(report_line).expect("report is JSON");
    assert_eq!(
        report["factor"].as_f64(),
        Some(10.0),
        "the report carries the factor: {report}"
    );
    let hooks = report["hooks"].as_array().expect("hooks array");
    assert_eq!(
        hooks.len(),
        4,
        "three clock APIs and usleep redirected: {report}"
    );
    let mut apis: Vec<&str> = hooks
        .iter()
        .map(|hook| hook["api"].as_str().unwrap())
        .collect();
    apis.sort();
    assert_eq!(
        apis,
        vec!["clock_gettime", "gettimeofday", "time", "usleep"]
    );
    for hook in hooks {
        assert!(hook["slot"].as_str().unwrap().starts_with("0x"), "{hook}");
        assert_ne!(hook["slot"], hook["body"], "{hook}");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let target_pid: i64 = lines
        .next()
        .expect("the target prints its pid first")
        .trim()
        .parse()
        .expect("the pid line parses");
    assert_eq!(
        report["pid"].as_i64(),
        Some(target_pid),
        "the report names the target, not kotama: {report}"
    );
    assert_ne!(target_pid, i64::from(std::process::id()));
    assert!(
        !std::path::Path::new(&format!("/proc/{target_pid}")).exists(),
        "the target is reaped"
    );

    let stamps: Vec<i128> = lines
        .map(|line| {
            line.trim()
                .parse::<i128>()
                .expect("a monotonic stamp per line")
        })
        .collect();
    assert_eq!(stamps.len(), 20, "{stdout}");
    let virtual_elapsed = stamps[19] - stamps[0];
    // Nineteen 50 ms sleeps read as about 0.95 s on the target's own clock; the
    // target's own overhead between sleeps is scaled too, so the band is wide.
    assert!(
        (800_000_000..2_500_000_000).contains(&virtual_elapsed),
        "nineteen 50 ms waits read as about 0.95 s: virtual={virtual_elapsed}ns"
    );
    // ... while at most a quarter of that really passed.
    assert!(
        (wall.as_nanos() as i128 * 4) < virtual_elapsed
            && wall < std::time::Duration::from_millis(600),
        "factor 10 makes 0.95 s of waits take about 0.1 s of wall time: {wall:?}"
    );
}

/// The exit code is the target's: a target that returns 7 gives rc 7; a target
/// killed by SIGTERM gives the shell's `128 + 15`.
///
/// mutate: M8 (a signal death maps to plain failure).
#[test]
fn speed_propagates_the_targets_exit_status() {
    let Some(payload) = payload() else {
        return;
    };
    let ticker = Ticker::build();
    let exited = speed(&payload, ticker.path(), &["exit7"]);
    assert_eq!(
        exited.status.code(),
        Some(7),
        "{}{}",
        String::from_utf8_lossy(&exited.stderr),
        String::from_utf8_lossy(&exited.stdout)
    );
    let signalled = speed(&payload, ticker.path(), &["term"]);
    assert_eq!(
        signalled.status.code(),
        Some(143),
        "{}{}",
        String::from_utf8_lossy(&signalled.stderr),
        String::from_utf8_lossy(&signalled.stdout)
    );
}

/// When the payload never connects (a `--preload` that does not exist), the
/// command gives up after the connect window with rc 1, the target it launched
/// is gone and its launch socket is not left behind. The target is found
/// through an environment variable of its own (`env` hands it to the shell,
/// which execs `sleep`), which every shell can do. kotama gets a private
/// `TMPDIR`, so the socket check reads this test's directory alone: nothing
/// another test or another kotama leaves in the shared /tmp can be mistaken for
/// this launch. Gated by `KOTAMA_LIVE_E2E`: the window is 15 s.
///
/// mutate: M9 (the connect-timeout branch leaves the target running).
#[test]
fn speed_kills_the_target_when_the_payload_never_connects() {
    if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
        eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
        return;
    }
    let marker = format!("kotama-speed-cli-never-{}", std::process::id());
    let probe = format!("KOTAMA_SPEED_PROBE={marker}");
    // Short on purpose: the launch socket lives under this directory and a
    // unix socket path is capped at 108 bytes. A stale directory of the same
    // name (a killed earlier run) is taken out first rather than failing here.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let scratch = std::env::temp_dir().join(format!(
        "kotama-spd-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    match std::fs::create_dir(&scratch) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).expect("make the private TMPDIR");
        }
        Err(err) => panic!("make the private TMPDIR {}: {err}", scratch.display()),
    }
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _scratch = Scratch(scratch.clone());
    let begun = Instant::now();
    let output = kotama()
        .env("TMPDIR", &scratch)
        .args([
            "live",
            "speed",
            "--preload",
            "/nonexistent/libkotama_payload.so",
            "--factor",
            "2",
            "--",
            "env",
            &probe,
            "sh",
            "-c",
            // The target detaches its own stdio: an orphan that kept our pipes
            // open would hold `output()` until it exited on its own, which is
            // exactly the survivor this test must see.
            "exec sleep 60 >/dev/null 2>&1",
        ])
        .output()
        .expect("run kotama live speed");
    assert_eq!(output.status.code(), Some(1), "{:?}", output.status);
    // Neither kill nor wait shows up as a survivor below; wait without kill
    // shows up as a command that only returns once the orphan expires. (Kill
    // without wait leaves a zombie whose environ cannot be read, so the scan
    // skips it: not seen here, and not a leak that outlives kotama.)
    assert!(
        begun.elapsed() < std::time::Duration::from_secs(40),
        "the connect window is 15 s; a wait without kill ran {:?}",
        begun.elapsed()
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("did not connect"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let survivors = processes_carrying(&marker);
    assert!(
        survivors.is_empty(),
        "the target outlived the failure: pids {survivors:?}"
    );
    let left: Vec<std::path::PathBuf> = std::fs::read_dir(&scratch)
        .expect("read the private TMPDIR")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(
        left.is_empty(),
        "the failed launch left files behind: {left:?}"
    );
}

/// Pids whose environment carries `marker` (the probe variable), read straight
/// off /proc; kotama itself never has it, the variable is only the target's.
fn processes_carrying(marker: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .expect("read /proc")
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_string_lossy().parse::<u32>().ok()?;
            let environ = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
            environ
                .windows(marker.len())
                .any(|w| w == marker.as_bytes())
                .then_some(pid)
        })
        .collect()
}

/// D1: the channel rescales a running target from stdin. Three lines go in
/// while the ticker is still looping (`exit7` keeps it about a second): a
/// valid factor is echoed, a non-number and a negative one are refused on
/// stderr without touching the channel, and the exit code is still the
/// target's own.
///
/// mutate: M10 (the rescaled factor is not echoed) / M11 (a bad line is
/// silently accepted).
#[test]
fn speed_rescales_a_running_target_from_stdin() {
    let Some(payload) = payload() else {
        return;
    };
    let ticker = Ticker::build();
    let mut child = kotama()
        .args([
            "live",
            "speed",
            "--preload",
            &payload.to_string_lossy(),
            "--factor",
            "10",
            "--",
        ])
        .arg(ticker.path())
        .arg("exit7")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn kotama live speed");
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(b"5\nabc\n-1\n").expect("write the factors");
    }
    let output = child.wait_with_output().expect("kotama exits");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(7),
        "the target's own exit code survives the rescales: {stderr}"
    );
    assert!(
        stderr.lines().any(|line| line == "kotama: factor 5"),
        "the valid factor is echoed: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("not a factor") && line.contains("abc")),
        "a non-number is named on stderr: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("factor -1") && line.contains("positive and finite")),
        "a negative factor is refused by the channel's own check: {stderr}"
    );
    // The three answers arrive in the order asked.
    let positions: Vec<usize> = ["kotama: factor 5", "not a factor", "positive and finite"]
        .iter()
        .map(|needle| {
            stderr
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} missing from {stderr}"))
        })
        .collect();
    assert!(
        positions[0] < positions[1] && positions[1] < positions[2],
        "{stderr}"
    );
}
