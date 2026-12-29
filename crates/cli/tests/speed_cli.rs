//! `kotama live speed`: the argument surface is checked without a payload; the
//! real scaling path needs a built payload (`KOTAMA_PAYLOAD_SO`) and a `cc`.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

/// Every malformed command line is a usage error (rc 2) before anything is
/// launched: a missing `--preload`, `--factor` or `--`, an empty command, a
/// non-positive or non-numeric factor, and an unknown flag.
///
/// mutate: M3 (factor positivity not checked) / M4 (a garbage factor parses as 1) /
/// M5 (unknown flags are ignored) / M6 (an empty command launches).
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

/// The end-to-end proof: a target built here calls the three read-group clock APIs
/// and prints `CLOCK_MONOTONIC` twenty times 50 ms apart. Under `live speed --factor 10` the virtual monotonic clock
/// advances more than 3 s across those ~1 s of wall time, the stderr report
/// names the pid, the factor and the three redirected slots, and the exit code
/// is the target's own.
///
/// mutate: M1 (the factor is forwarded as 1) / M2 (the report drops its hooks).
#[test]
fn speed_scales_a_preloaded_target_and_reports_the_hooks() {
    let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
        eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so> to run the live speed e2e");
        return;
    };
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-speed-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).expect("make the target directory");
    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(dir.clone());
    let source = dir.join("ticker.c");
    let binary = dir.join("ticker");
    std::fs::write(
        &source,
        b"#include <stdio.h>\n#include <time.h>\n#include <sys/time.h>\n#include <unistd.h>\nint main(void){for(int i=0;i<20;i++){struct timespec ts;struct timeval tv;clock_gettime(CLOCK_MONOTONIC,&ts);gettimeofday(&tv,0);time(0);printf(\"%lld\\n\",(long long)ts.tv_sec*1000000000LL+ts.tv_nsec);fflush(stdout);usleep(50000);}return 0;}\n",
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
    let started = Instant::now();
    let output = kotama()
        .args([
            "live",
            "speed",
            "--preload",
            &payload,
            "--factor",
            "10",
            "--",
        ])
        .arg(&binary)
        .output()
        .expect("run kotama live speed");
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
    assert_eq!(report["factor"].as_f64(), Some(10.0), "{report}");
    let hooks = report["hooks"].as_array().expect("hooks array");
    assert_eq!(hooks.len(), 3, "three clock APIs redirected: {report}");
    let mut apis: Vec<&str> = hooks
        .iter()
        .map(|hook| hook["api"].as_str().unwrap())
        .collect();
    apis.sort();
    assert_eq!(apis, vec!["clock_gettime", "gettimeofday", "time"]);
    for hook in hooks {
        assert!(hook["slot"].as_str().unwrap().starts_with("0x"), "{hook}");
        assert_ne!(hook["slot"], hook["body"], "{hook}");
    }
    let pid = report["pid"].as_i64().unwrap();
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "the target is reaped"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stamps: Vec<i128> = stdout
        .lines()
        .map(|line| {
            line.trim()
                .parse::<i128>()
                .expect("a monotonic stamp per line")
        })
        .collect();
    assert_eq!(stamps.len(), 20, "{stdout}");
    let virtual_elapsed = stamps[19] - stamps[0];
    assert!(
        virtual_elapsed > 3_000_000_000,
        "factor 10 over ~1 s: virtual={virtual_elapsed}ns wall={wall:?}"
    );
}
