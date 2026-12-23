//! `kotama functions` 的集成测试：函数表文档 `kotama.functions/1`。
//!
//! 测试自己用 `cc` 编一个两函数的小夹具，不依赖 `fixtures/generated`（那要
//! `tools/build_fixtures.py`）；没有 `cc` 的机器按名跳过。

#![cfg(target_os = "linux")]

use std::process::Command;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

/// 一个临时目录 + cc 编出的小 ELF；drop 时删目录。
struct Tiny {
    dir: std::path::PathBuf,
    binary: std::path::PathBuf,
}

impl Drop for Tiny {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 编译一个小 C 程序；没有 `cc` 时返回 `None`（调用方打 skip 行）。
fn build_tiny(source: &str) -> Option<Tiny> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-cli-functions-{}-{}",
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
        Err(err) => panic!("cc could not be run: {err}"),
    }
}

const TINY_SOURCE: &str = r#"
__attribute__((noinline)) void helper(void) {}
int main(void) { helper(); return 0; }
"#;

/// `kotama functions <tiny>` 是 `kotama.functions/1`：条目按 RVA 升序、`count`
/// 与 `functions.len()` 相等、每行 rva 是 `0x` hex 字符串、`main` 在表里；
/// 两次运行逐字节相同（确定性）。
///
/// mutate: functions-unsorted (reversing the rows) - the rva order assertion
/// catches it; count-not-len catches the count equality.
#[test]
fn functions_emits_the_table_deterministically() {
    let Some(tiny) = build_tiny(TINY_SOURCE) else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let once = kotama()
        .args(["functions"])
        .arg(&tiny.binary)
        .output()
        .expect("kotama functions runs");
    assert!(
        once.status.success(),
        "{}",
        String::from_utf8_lossy(&once.stderr)
    );
    let twice = kotama()
        .args(["functions"])
        .arg(&tiny.binary)
        .output()
        .expect("kotama functions runs");
    assert!(twice.status.success());
    assert_eq!(
        once.stdout, twice.stdout,
        "functions output must be deterministic"
    );
    let document: serde_json::Value = serde_json::from_slice(&once.stdout).expect("valid JSON");
    assert_eq!(document["schema"], "kotama.functions/1");
    assert_eq!(document["module"]["id"].as_str().map(str::len), Some(64));
    assert!(document["module"]["container"].is_string());
    let rows = document["functions"].as_array().expect("functions array");
    assert!(!rows.is_empty(), "the tiny fixture has at least main");
    assert_eq!(
        document["count"].as_u64(),
        Some(rows.len() as u64),
        "count is functions.len()"
    );
    let rvas: Vec<u64> = rows
        .iter()
        .map(|row| {
            let rva = row["rva"].as_str().expect("rva is a string");
            assert!(rva.starts_with("0x"), "rva is 0x hex: {rva}");
            assert_eq!(rva, rva.to_lowercase(), "rva hex is lowercase: {rva}");
            u64::from_str_radix(rva.trim_start_matches("0x"), 16).expect("hex rva")
        })
        .collect();
    let mut sorted = rvas.clone();
    sorted.sort_unstable();
    assert_eq!(rvas, sorted, "rows are by ascending RVA");
    // The fourteen short names of Evidence::short(), in enum order. The lookup
    // below catches a row whose short name is not in the list, and the
    // ascending check catches a list that is out of enum order.
    // mutate: short-names-stale (drop eh_frame and shrink the array to 13) -
    // the lookup catches the rows that carry it; short-names-order (swap
    // eh_frame and entry) - the ascending check catches it.
    const SHORT_NAMES: [&str; 14] = [
        "sym",
        "dynsym",
        "dwarf",
        "pdb",
        "pdata",
        "unwind",
        "eh_frame",
        "entry",
        "call",
        "pointer",
        "immediate",
        "function_starts",
        "tls_callback",
        "prologue",
    ];
    let mut inferred_rows = 0usize;
    let mut exact_rows = 0usize;
    for row in rows {
        let object = row.as_object().expect("a row is an object");
        assert!(
            object.contains_key("name"),
            "name is always present (null when unknown): {row}"
        );
        assert!(row["name"].is_null() || row["name"].is_string());
        assert!(row["size"].is_number(), "size is a JSON number");
        let size_inferred = row["size_inferred"]
            .as_bool()
            .expect("size_inferred is a bool");
        let evidence = row["evidence"].as_array().expect("evidence array");
        let short_names: Vec<&str> = evidence
            .iter()
            .map(|name| name.as_str().expect("evidence is a string"))
            .collect();
        assert!(
            !short_names.is_empty(),
            "every discovered row has evidence: {row}"
        );
        assert!(
            short_names.iter().all(|name| !name.is_empty()
                && *name == name.to_lowercase()
                && !name.contains(' ')),
            "evidence is lowercase short names: {row}"
        );
        // Every short name is one of the fourteen, and the list is in enum
        // order (the set is a BTreeSet over Evidence's declaration order).
        let indices: Vec<usize> = short_names
            .iter()
            .map(|name| {
                SHORT_NAMES
                    .iter()
                    .position(|known| known == name)
                    .unwrap_or_else(|| panic!("unknown evidence short name {name:?}: {row}"))
            })
            .collect();
        assert!(
            indices.windows(2).all(|pair| pair[0] < pair[1]),
            "evidence is in enum order: {row}"
        );
        // A size that is not inferred has to come from an exact-boundary
        // source (a sym with size 0 leaves the row inferred).
        const EXACT: [&str; 6] = ["sym", "dynsym", "dwarf", "pdb", "pdata", "eh_frame"];
        if size_inferred {
            inferred_rows += 1;
        } else {
            exact_rows += 1;
            assert!(
                short_names.iter().any(|name| EXACT.contains(name)),
                "a non-inferred size comes from an exact-boundary source: {row}"
            );
        }
    }
    assert!(
        inferred_rows > 0,
        "the fixture has at least one inferred size: {rows:?}"
    );
    assert!(
        exact_rows > 0,
        "the fixture has at least one exact size: {rows:?}"
    );
    let main_row = rows
        .iter()
        .find(|row| row["name"] == "main")
        .unwrap_or_else(|| panic!("main is in the table: {rows:?}"));
    let main_evidence: Vec<&str> = main_row["evidence"]
        .as_array()
        .expect("evidence array")
        .iter()
        .map(|name| name.as_str().expect("evidence is a string"))
        .collect();
    assert!(
        main_evidence.contains(&"sym"),
        "main carries symtab evidence: {main_row}"
    );
}

/// 参数面：无路径退出 2、`-h` 退出 0；两者都不写 stdout JSON。
#[test]
fn functions_refuses_a_missing_path_and_answers_help() {
    let missing = kotama()
        .arg("functions")
        .output()
        .expect("kotama functions runs");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("needs a path"));
    assert!(missing.stdout.is_empty());
    let extra = kotama()
        .args(["functions", "some-path", "extra"])
        .output()
        .expect("kotama functions runs");
    assert_eq!(extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("takes one path"));
    assert!(extra.stdout.is_empty());
    let help = kotama()
        .args(["functions", "-h"])
        .output()
        .expect("kotama functions -h runs");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: kotama functions <path>"));
}
