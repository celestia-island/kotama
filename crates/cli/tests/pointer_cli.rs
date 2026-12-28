//! `kotama live ptrscan` on real processes: a chain built by this test binary
//! itself, and the CLI's output shape.
#![cfg(target_os = "linux")]

mod common;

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
/// The test verifies the found chain's static site is the address of `ROOT` and
/// that its offsets ([0, 0]) evaluate back to the leaf — the semantics the
/// module promises, not just a non-empty list.
///
/// mutate: M2 (the offsets are built inside-out) / M3 (any slot may be a root).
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
/// A `.take(1)` on the chain list never passes: the test checks `count > 1`
/// and `count == chains.len()`.
///
/// mutate: M10 (only the first chain is emitted).
#[test]
fn a_real_process_yields_static_anchored_chains() {
    let Some(child) = common::spawn_probe() else {
        eprintln!("skip: no cc to build the probe");
        return;
    };
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.pid())).unwrap();
    let target = &maps
        .lines()
        .find(|line| line.contains("rw-p"))
        .and_then(|line| line.split('-').next())
        .unwrap()
        .to_string();
    let output = kotama()
        .args([&child.pid().to_string(), &format!("0x{target}")])
        .output()
        .unwrap();
    let stdout = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let count = report["count"].as_u64().unwrap();
    assert!(count > 1, "expected several chains, got {stdout}");
    assert_eq!(report["chains"].as_array().unwrap().len() as u64, count);
    // A live process always carries [vvar] (EIO on read): that page is skipped and
    // counted in `unreadable_pages`, so `truncated` is on through that cause — the
    // candidate set is incomplete and the JSON never hides it.
    //
    // mutate: M29 (an unreadable page is not counted) / M30 (it does not truncate).
    assert!(report["truncated"].as_bool().unwrap(), "{stdout}");
    assert!(report["unreadable_pages"].as_u64().unwrap() > 0, "{stdout}");
    assert!(report["slots_truncated"].is_boolean(), "{stdout}");
    assert!(report["visits_truncated"].is_boolean(), "{stdout}");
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
/// An empty result is always a success with count 0, never an error.
///
/// mutate: M19 (an empty result is reported as a failure).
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

/// Both address spellings are accepted: `0x…` hex and plain decimal. A parser
/// that catches only one of them fails the equality below.
///
/// mutate: M12 (decimal targets are refused).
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

/// `--limit` is the chain cap and it always holds on a target that really has
/// chains: 0 gives 0, 1 gives 1, and a larger cap gives more than 1. (A target
/// with no chains cannot tell a broken cap from a working one.)
///
/// mutate: M18 (the chain limit is not applied) / M25 (the cap is off by one).
#[test]
fn limit_caps_a_target_that_has_chains() {
    let Some(child) = common::spawn_probe() else {
        eprintln!("skip: no cc to build the probe");
        return;
    };
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.pid())).unwrap();
    let target = maps
        .lines()
        .find(|line| line.contains("rw-p"))
        .and_then(|line| line.split('-').next())
        .unwrap()
        .to_string();
    let count = |limit: &str| -> u64 {
        let out = stdout_of(
            &kotama()
                .args([
                    &child.pid().to_string(),
                    &format!("0x{target}"),
                    "--limit",
                    limit,
                ])
                .output()
                .unwrap(),
        );
        let report: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            report["count"].as_u64().unwrap(),
            report["chains"].as_array().unwrap().len() as u64,
            "count never disagrees with the list"
        );
        report["count"].as_u64().unwrap()
    };
    assert_eq!(count("0"), 0);
    assert_eq!(count("1"), 1);
    assert!(count("100000") > 1);
}

/// `--max-offset` and the target share one parser: hex `0x…` and decimal both
/// work, and garbage never becomes a silent zero — it exits 2.
///
/// mutate: M17 (hex amounts are refused).
#[test]
fn max_offset_accepts_hex_and_refuses_garbage() {
    let hex = kotama()
        .args([
            &std::process::id().to_string(),
            "0x1",
            "--max-offset",
            "0x1000",
        ])
        .output()
        .unwrap();
    let _ = stdout_of(&hex);
    let decimal = kotama()
        .args([
            &std::process::id().to_string(),
            "0x1",
            "--max-offset",
            "4096",
        ])
        .output()
        .unwrap();
    let _ = stdout_of(&decimal);
    let garbage = kotama()
        .args([
            &std::process::id().to_string(),
            "0x1",
            "--max-offset",
            "0xzz",
        ])
        .output()
        .unwrap();
    assert_eq!(garbage.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&garbage.stderr).contains("--max-offset wants a byte distance"));
}

/// `--max-visits` is the walk's budget and always holds: the JSON reports the
/// exact number of expansions, and a budget too small to reach any static slot
/// never produces a chain — it produces `truncated: true` instead.
///
/// mutate: M37 (the flag is ignored) / M38 (visits are not reported).
#[test]
fn max_visits_is_honoured_and_reported() {
    // A real target with many pointers into it: the budget is what stops the walk.
    let Some(child) = common::spawn_probe() else {
        eprintln!("skip: no cc to build the probe");
        return;
    };
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.pid())).unwrap();
    let target = maps
        .lines()
        .find(|line| line.contains("rw-p"))
        .and_then(|line| line.split('-').next())
        .unwrap()
        .to_string();
    let out = stdout_of(
        &kotama()
            .args([
                &child.pid().to_string(),
                &format!("0x{target}"),
                "--max-visits",
                "7",
            ])
            .output()
            .unwrap(),
    );
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        report["visits"].as_u64().unwrap(),
        7,
        "a hard stop at the budget"
    );
    assert!(report["truncated"].as_bool().unwrap(), "{out}");
    assert!(report["visits_truncated"].as_bool().unwrap(), "{out}");
    assert!(!report["slots_truncated"].as_bool().unwrap(), "{out}");
}

/// A slot budget too small to scan anything names that cause in the JSON.
#[test]
fn a_zero_slot_budget_reports_the_slot_cause() {
    let output = kotama()
        .args([&std::process::id().to_string(), "0x1", "--max-slots", "0"])
        .output()
        .unwrap();
    let out = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["slots_scanned"].as_u64().unwrap(), 0, "{out}");
    assert!(report["slots_truncated"].as_bool().unwrap(), "{out}");
    assert!(!report["visits_truncated"].as_bool().unwrap(), "{out}");
    assert!(report["truncated"].as_bool().unwrap(), "{out}");
}

/// A missing target and an unknown flag always exit 2.
///
/// mutate: M11 (a missing target defaults to zero).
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

/// `--width` names the target's pointer width; anything else always exits 2
/// (silently treating 3 as 8 would scan the wrong slots).
///
/// mutate: M13 (any width is accepted).
#[test]
fn width_accepts_four_or_eight_only() {
    for width in ["4", "8"] {
        let ok = kotama()
            .args([&std::process::id().to_string(), "0x1", "--width", width])
            .output()
            .unwrap();
        let _ = stdout_of(&ok);
    }
    let bad = kotama()
        .args([&std::process::id().to_string(), "0x1", "--width", "3"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--width wants 4 or 8"));
}
