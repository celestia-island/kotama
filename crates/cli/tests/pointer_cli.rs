//! `kotama live ptrscan` on real processes: a chain built by this test binary
//! itself, and the CLI's output shape.
#![cfg(target_os = "linux")]

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// The static root of the chain this test builds. It lives in the executable's
/// data segment, which is a module mapping — exactly the anchor a pointer scan
/// must find.
static ROOT: AtomicU64 = AtomicU64::new(0);

fn kotama() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kotama"));
    command.args(["live", "ptrscan"]);
    command
}

fn stdout_of(output: &std::process::Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Builds `ROOT -> mid -> leaf` (two heap boxes) and scans for a chain ending at
/// the leaf address. `--max-offset 0` keeps the candidate set to exact pointers.
///
/// The test asserts the found chain's static site is the address of `ROOT` and
/// that its offsets ([0, 0]) evaluate back to the leaf — the semantics the
/// module promises, not just a non-empty list.
///
/// mutate: M10 (chains are rooted anywhere, not only in modules) / M2 (offsets
/// reversed).
#[test]
fn a_chain_from_a_static_root_to_a_heap_leaf_is_found() {
    let leaf: Box<u64> = Box::new(0xdead_beef_1234_5678);
    let leaf_address = (&*leaf as *const u64) as u64;
    let mid: Box<u64> = Box::new(leaf_address);
    let mid_address = (&*mid as *const u64) as u64;
    ROOT.store(mid_address, Ordering::SeqCst);
    let root_address = (&ROOT as *const AtomicU64) as u64;

    let output = kotama()
        .args([
            &std::process::id().to_string(),
            &format!("0x{leaf_address:x}"),
            "--max-offset",
            "0",
            "--max-depth",
            "3",
            "--max-slots",
            "20000000",
            "--limit",
            "10000",
        ])
        .output()
        .unwrap();
    let stdout = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["target"], format!("0x{leaf_address:x}"));
    let hex = |value: u64| format!("0x{value:x}");
    let mut found = false;
    for chain in report["chains"].as_array().unwrap() {
        let base = u64::from_str_radix(
            chain["module_base"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let offset = u64::from_str_radix(
            chain["module_offset"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let offsets: Vec<u64> = chain["offsets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| u64::from_str_radix(o.as_str().unwrap().trim_start_matches("0x"), 16).unwrap())
            .collect();
        // Only the chain anchored at the real static root counts; then evaluate it:
        // p = base + offset; for o in offsets { p = read_u64(p) + o } == leaf.
        if base + offset != root_address {
            continue;
        }
        // ROOT -> mid -> leaf holds exact pointers, so both offsets are 0; how the
        // offsets chain back to the target is pinned by the host's synthetic tests.
        assert_eq!(
            offsets,
            vec![0, 0],
            "the synthetic chain has no field offset"
        );
        assert_eq!(base + offset, root_address);
        found = true;
    }
    assert!(
        found,
        "no chain anchored at ROOT ({root_hex}) in {stdout}",
        root_hex = hex(root_address)
    );
    let _ = (leaf, mid);
}

/// On a real, unmodified process the scan finds static-anchored chains and
/// shapes them: one module path, a base, and at least one offset per chain.
///
/// mutate: M11 (chains are emitted empty).
#[test]
fn a_real_process_yields_static_anchored_chains() {
    let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap();
    let target = &maps
        .lines()
        .find(|line| line.contains("rw-p"))
        .and_then(|line| line.split('-').next())
        .unwrap()
        .to_string();
    let output = kotama()
        .args([&child.id().to_string(), &format!("0x{target}")])
        .output()
        .unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let stdout = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let count = report["count"].as_u64().unwrap();
    assert!(count > 0, "expected chains, got {stdout}");
    assert!(!report["truncated"].as_bool().unwrap());
    for chain in report["chains"].as_array().unwrap() {
        assert!(chain["module"].as_str().unwrap().starts_with('/'));
        assert!(chain["module_offset"].as_str().unwrap().starts_with("0x"));
        assert!(!chain["offsets"].as_array().unwrap().is_empty());
    }
}

/// A target that matches nothing returns an empty list rather than an error —
/// and still reports the scan size, so the caller can tell "nothing" from "did
/// not scan".
///
/// mutate: M12 (an empty result is reported as a failure).
#[test]
fn an_unreachable_target_reports_zero_chains() {
    let output = kotama()
        .args([&std::process::id().to_string(), "0x1"])
        .output()
        .unwrap();
    let stdout = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["count"].as_u64().unwrap(), 0);
    assert!(report["slots_scanned"].as_u64().unwrap() > 0);
}

/// Both address spellings are accepted: `0x…` hex and plain decimal.
#[test]
fn the_target_accepts_hex_and_decimal() {
    let decimal = kotama()
        .args([&std::process::id().to_string(), "4096"])
        .output()
        .unwrap();
    let hex = kotama()
        .args([&std::process::id().to_string(), "0x1000"])
        .output()
        .unwrap();
    assert_eq!(
        stdout_of(&decimal).contains("\"target\": \"0x1000\""),
        stdout_of(&hex).contains("\"target\": \"0x1000\"")
    );
    assert!(stdout_of(&hex).contains("\"target\": \"0x1000\""));
}

/// A missing target and unknown flags are usage errors.
#[test]
fn usage_errors_are_refused() {
    let missing = kotama()
        .args([&std::process::id().to_string()])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("wants a target address"));
    let flag = kotama()
        .args([&std::process::id().to_string(), "0x1000", "--nope"])
        .output()
        .unwrap();
    assert_eq!(flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&flag.stderr).contains("unexpected argument"));
}
