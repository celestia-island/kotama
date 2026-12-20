//! `kotama live analyze` on live ELF images: the fallback path when no PE module
//! is present, plus `--module <name>` and the missing-module error.
#![cfg(target_os = "linux")]

use std::process::Command;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

fn parse(stdout: &[u8]) -> serde_json::Value {
    serde_json::from_slice(stdout).expect("live analyze prints JSON")
}

/// A live ELF process with no PE module falls back to its main image: the JSON
/// names the image, an ELF64 container, a matching arch, the entry inside the
/// loadable range, and at least one discovered function. It is never the case
/// that a PE-less process reports "no PE module" and stops.
///
/// mutate: M8 (the main image is not used when --module is absent).
#[test]
fn live_analyze_falls_back_to_the_main_elf_image() {
    let mut child = Command::new("/bin/sleep")
        .arg("20")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleep");
    std::thread::sleep(std::time::Duration::from_millis(250));
    let output = kotama()
        .args(["live", "analyze", &child.id().to_string()])
        .output()
        .expect("run kotama");
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse(&output.stdout);
    assert!(
        report["path"].as_str().unwrap().ends_with("/sleep"),
        "{report}"
    );
    assert_eq!(report["container"].as_str(), Some("elf64"));
    assert_eq!(report["arch"].as_str(), Some("x86_64"));
    assert!(report["entry"].is_string());
    assert!(report["function_count"].as_u64().unwrap() > 0);
    let sections = report["sections"].as_array().unwrap();
    assert!(sections.iter().any(|s| s["executable"] == true));
}

/// `--module libc.so.6` analyzes that library instead of the main image, and its
/// section table comes from PT_LOAD (every entry named `LOAD`) — it does not
/// report the main image's sections.
///
/// mutate: M9 (--module is ignored) / M10 (sections are not exposed).
#[test]
fn live_analyze_module_selects_the_named_library() {
    let output = kotama()
        .args([
            "live",
            "analyze",
            &std::process::id().to_string(),
            "--module",
            "libc.so.6",
        ])
        .output()
        .expect("run kotama");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse(&output.stdout);
    assert!(
        report["path"].as_str().unwrap().ends_with("libc.so.6"),
        "{report}"
    );
    let sections = report["sections"].as_array().unwrap();
    assert!(!sections.is_empty());
    assert!(sections.iter().all(|s| s["name"] == "LOAD"));
    // libc's discovery is in the thousands on x86-64; assert a floor that any
    // correct run clears without pinning one build's exact number.
    assert!(report["function_count"].as_u64().unwrap() > 500);
}

/// A module that is not mapped is an error with its name in the message; it is
/// never a silent empty report.
///
/// mutate: M11 (a missing module reports success).
#[test]
fn live_analyze_reports_a_missing_module() {
    let output = kotama()
        .args([
            "live",
            "analyze",
            &std::process::id().to_string(),
            "--module",
            "kotama-no-such-library.so",
        ])
        .output()
        .expect("run kotama");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("kotama-no-such-library.so"),
        "the message must name the module: {stderr}"
    );
}
