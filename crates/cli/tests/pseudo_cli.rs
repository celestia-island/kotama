//! `kotama pseudo` 的集成测试：`kotama.pseudo/1` 伪 C 文档。
//!
//! 自建 `cc` 夹具（同 `functions_cli.rs`），不依赖 `fixtures/generated`；没有 `cc`
//! 的机器按名跳过。非 Linux 编译掉（PE 的 cc 夹具没有 symtab 的 evidence 语义）。

#![cfg(target_os = "linux")]

use std::process::Command;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

struct Tiny {
    dir: std::path::PathBuf,
    binary: std::path::PathBuf,
}

impl Drop for Tiny {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn build_tiny(source: &str) -> Option<Tiny> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-cli-pseudo-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).expect("make the tiny fixture directory");
    let source_path = dir.join("tiny.c");
    let binary = dir.join("tiny");
    std::fs::write(&source_path, source).expect("write the tiny source");
    let built = Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&source_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output();
    match built {
        Ok(out) if out.status.success() => Some(Tiny { dir, binary }),
        Ok(out) => panic!(
            "cc failed to build the tiny fixture ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let _ = std::fs::remove_dir_all(&dir);
            None
        }
        Err(err) => panic!("cc could not run: {err}"),
    }
}

const TINY_SOURCE: &str = r#"
__attribute__((noinline)) void helper(void) {}
int main(void) { helper(); return 0; }
"#;

/// `kotama pseudo <tiny>` 是 `kotama.pseudo/1`：schema、`module.id` 是 64 hex、
/// `uri` 与 `function.rva` 对得上、`text` 非空；两次运行逐字节相同。
///
/// mutate: pseudo-uri-mismatch (uri built from another rva), pseudo-not-deterministic.
#[test]
fn pseudo_emits_a_function_document_deterministically() {
    let Some(tiny) = build_tiny(TINY_SOURCE) else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let once = kotama()
        .args(["pseudo"])
        .arg(&tiny.binary)
        .output()
        .expect("kotama pseudo runs");
    assert!(
        once.status.success(),
        "{}",
        String::from_utf8_lossy(&once.stderr)
    );
    let twice = kotama()
        .args(["pseudo"])
        .arg(&tiny.binary)
        .output()
        .expect("kotama pseudo runs");
    assert!(twice.status.success());
    assert_eq!(
        once.stdout, twice.stdout,
        "pseudo output must be deterministic"
    );
    let doc: serde_json::Value = serde_json::from_slice(&once.stdout).expect("valid JSON");
    assert_eq!(doc["schema"], "kotama.pseudo/1");
    assert_eq!(doc["module"]["id"].as_str().map(str::len), Some(64));
    let rva = doc["function"]["rva"].as_str().expect("function.rva");
    assert!(rva.starts_with("0x"), "rva is 0x hex: {rva}");
    let uri = doc["uri"].as_str().expect("uri");
    assert!(uri.starts_with("kotama://"), "uri: {uri}");
    assert!(
        uri.ends_with(rva.trim_start_matches("0x")),
        "the uri ends with the function's rva hex: {uri} vs {rva}"
    );
    assert!(doc["function"]["size"].is_number());
    assert!(doc["function"]["size_inferred"].is_boolean());
    assert!(
        doc["function"]["evidence"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "the row carries evidence: {doc}"
    );
    let text = doc["text"].as_str().expect("text");
    assert!(!text.is_empty(), "pseudo-C text: {doc}");
}

/// `--function <rva>` 选函数：从 `kotama functions` 表里拿 `helper` 的 rva，
/// 输出 `function.rva` / `name` / `uri` 都对上 `helper`。
///
/// mutate: --function-ignored (always picks the first function).
#[test]
fn pseudo_selects_the_named_function_by_address() {
    let Some(tiny) = build_tiny(TINY_SOURCE) else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let table = kotama()
        .args(["functions"])
        .arg(&tiny.binary)
        .output()
        .expect("kotama functions runs");
    assert!(table.status.success());
    let rows: serde_json::Value = serde_json::from_slice(&table.stdout).unwrap();
    let helper = rows["functions"]
        .as_array()
        .expect("functions array")
        .iter()
        .find(|row| row["name"] == "helper")
        .expect("helper row");
    let rva = helper["rva"].as_str().expect("rva").to_string();
    let out = kotama()
        .args(["pseudo"])
        .arg(&tiny.binary)
        .args(["--function", &rva])
        .output()
        .expect("kotama pseudo runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(doc["function"]["rva"], rva.as_str());
    assert_eq!(doc["function"]["name"], "helper");
    let uri = doc["uri"].as_str().expect("uri");
    assert!(
        uri.ends_with(rva.trim_start_matches("0x")),
        "{uri} vs {rva}"
    );
    // A function inside the body selects the same function (pick_function's range).
    let inside = format!(
        "0x{:x}",
        u64::from_str_radix(rva.trim_start_matches("0x"), 16).unwrap() + 1
    );
    let out2 = kotama()
        .args(["pseudo"])
        .arg(&tiny.binary)
        .args(["--function", &inside])
        .output()
        .expect("kotama pseudo runs");
    assert!(out2.status.success());
    let doc2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(doc2["function"]["rva"], rva.as_str());
    // A request that names no function is refused in the shared CfgError words.
    let missing_fn = kotama()
        .args(["pseudo"])
        .arg(&tiny.binary)
        .args(["--function", "0xdeadbeef"])
        .output()
        .expect("kotama pseudo runs");
    assert_eq!(missing_fn.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&missing_fn.stderr).contains("no function at 0xdeadbeef"),
        "{}",
        String::from_utf8_lossy(&missing_fn.stderr)
    );
}

/// 参数面：无路径/坏地址/多余路径/未知选项退 2 并点名；`-h` 退 0；不存在的路径
/// 退 2 且文本是装载错误；`--function` 不存在 → `no function at …`。
#[test]
fn pseudo_refuses_bad_arguments_by_name() {
    let missing = kotama().arg("pseudo").output().expect("runs");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("needs a path"));
    let help = kotama().args(["pseudo", "-h"]).output().expect("runs");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: kotama pseudo <path>"));
    let bad = kotama()
        .args(["pseudo", "some-path", "--function", "nonsense"])
        .output()
        .expect("runs");
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("--function wants an address"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );
    let extra = kotama().args(["pseudo", "a", "b"]).output().expect("runs");
    assert_eq!(extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("takes one path"));
    let unknown = kotama()
        .args(["pseudo", "a", "--nope"])
        .output()
        .expect("runs");
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown option"));
    let gone = kotama()
        .args(["pseudo", "/nonexistent/path/kotama-282"])
        .output()
        .expect("runs");
    assert_eq!(gone.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&gone.stderr).contains("cannot read /nonexistent/path/kotama-282"),
        "{}",
        String::from_utf8_lossy(&gone.stderr)
    );
}
