//! `kotama hex` 的集成测试：`kotama.hex/1` 映像字节窗口。
//!
//! 自建 `cc` 夹具（同 `functions_cli.rs` / `pseudo_cli.rs`），不依赖
//! `fixtures/generated`；没有 `cc` 的机器按名跳过。ELF 头是现成的已知量。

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

fn build_tiny() -> Option<Tiny> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-cli-hex-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).expect("make the tiny fixture directory");
    let source = dir.join("tiny.c");
    let binary = dir.join("tiny");
    std::fs::write(&source, "int main(void) { return 0; }\n").expect("write the tiny source");
    let built = Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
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

fn hex_at(binary: &std::path::Path, rva: &str, len: Option<&str>) -> serde_json::Value {
    let mut cmd = kotama();
    cmd.args(["hex"]).arg(binary).args(["--rva", rva]);
    if let Some(len) = len {
        cmd.args(["--len", len]);
    }
    let out = cmd.output().expect("kotama hex runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON")
}

/// text 节起点的窗口：`len` 是实际读到的数、hex 小写、每字节两个字符、`segment` 覆盖起点。
/// 窗口起点向右偏一个字节，读到的字节就不同——起点真的生效。
///
/// mutate: hex-window-off-by-one (the window starts one byte late) - the
/// byte comparison catches it; mutate: hex-len-is-the-request (len echoes
/// the request) - the truncated test below catches it.
#[test]
fn hex_reads_the_image_from_the_rva() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let doc = hex_at(&tiny.binary, "0x1000", Some("8"));
    assert_eq!(doc["schema"], "kotama.hex/1");
    assert_eq!(doc["module"]["id"].as_str().map(str::len), Some(64));
    assert_eq!(doc["rva"], "0x1000");
    assert_eq!(doc["len"], 8);
    let bytes = doc["bytes"].as_str().expect("bytes");
    assert_eq!(bytes.len(), 16, "two hex chars per byte: {bytes}");
    assert_eq!(bytes, bytes.to_lowercase());
    let shifted = hex_at(&tiny.binary, "0x1001", Some("8"))["bytes"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        bytes, shifted,
        "a window one byte to the right reads different bytes"
    );
}

/// 起点在 ELF 头（rva 0）：头不属于任何节，文件地址空间按节背书——读 0 字节，
/// 不补零、不报错；`segment` 为 null。
#[test]
fn hex_at_the_header_reads_nothing_not_padding() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let doc = hex_at(&tiny.binary, "0x0", Some("16"));
    assert_eq!(doc["len"], 0);
    assert_eq!(doc["bytes"], "");
    assert!(doc["segment"].is_null());
}

/// 起点在可执行段里：`segment` 覆盖它并带执行权限。
#[test]
fn hex_inside_the_text_segment_reports_the_segment() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let doc = hex_at(&tiny.binary, "0x1000", Some("8"));
    let segment = doc["segment"]
        .as_object()
        .expect("a segment covers the text");
    assert_eq!(segment["rva"], "0x1000");
    assert_eq!(segment["execute"], true);
    assert_eq!(doc["len"], 8);
}

/// 起点在非可执行节（`.rodata`）：`segment` **非 null**、权限位真实（execute 为 false）——
/// 契约说的是「任何有字节背书的节」，不是「只有可执行段」。
///
/// mutate: segment-executable-only (a non-executable section reports null) -
/// mutate: this test catches it.
#[test]
fn hex_inside_a_data_section_still_reports_the_segment() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    // Find a non-executable section from kotama functions evidence: the
    // tiny binary has .rodata right after .text; probe a few section starts
    // from the ELF section table via `readelf`-free means: scan for a
    // window whose segment says execute == false.
    let mut found = false;
    // The probes only have to LAND in a non-executable section, not start
    // one: under lld the data sections do not begin on page boundaries.
    for rva in [0x2000u64, 0x3000, 0x3e00, 0x4000] {
        let out = kotama()
            .args(["hex"])
            .arg(&tiny.binary)
            .args(["--rva", &format!("0x{rva:x}"), "--len", "8"])
            .output()
            .unwrap();
        if !out.status.success() {
            continue;
        }
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let Some(segment) = doc["segment"].as_object() else {
            continue;
        };
        if segment["execute"] != false {
            continue;
        }
        let start = u64::from_str_radix(
            segment["rva"].as_str().unwrap().trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let size = segment["size"].as_u64().unwrap();
        assert!(
            start <= rva && rva < start + size,
            "the probe {rva:#x} lies in the section {segment:?}"
        );
        assert!(segment["read"].as_bool().unwrap());
        assert!(doc["len"].as_u64().unwrap() > 0);
        found = true;
        break;
    }
    assert!(found, "the tiny fixture has a non-executable section");
}
/// 两跑逐字节相同；默认 `--len` 是 256。
#[test]
fn hex_is_deterministic_and_defaults_to_256() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let once = kotama()
        .args(["hex"])
        .arg(&tiny.binary)
        .args(["--rva", "0x1000"])
        .output()
        .unwrap();
    let twice = kotama()
        .args(["hex"])
        .arg(&tiny.binary)
        .args(["--rva", "0x1000"])
        .output()
        .unwrap();
    assert!(once.status.success());
    assert_eq!(
        once.stdout, twice.stdout,
        "hex output must be deterministic"
    );
    let doc: serde_json::Value = serde_json::from_slice(&once.stdout).unwrap();
    // The default asks for 256; the tiny text section is shorter, and the
    // window is honestly cut to what the section holds.
    let len = doc["len"].as_u64().unwrap();
    assert!(len > 0 && len < 256, "{}", doc["len"]);
    assert_eq!(doc["bytes"].as_str().unwrap().len(), len as usize * 2);
    // The cut is exactly at the section end, taken against the section's
    //
    // mutate: cut-one-byte-short (readable_prefix returns low - 1) - the
    // section-end assertion catches it.
    // own bounds rather than against another window: a window that stops a
    // byte early is one byte short of `segment.rva + segment.size`, and the
    // byte right after the cut lies in no section (the tiny fixture's .init
    // ends at 0x1017 and the next backed section, .plt, starts at 0x1020).
    let max = kotama()
        .args(["hex"])
        .arg(&tiny.binary)
        .args(["--rva", "0x1000", "--len", "65536"])
        .output()
        .unwrap();
    assert!(max.status.success());
    assert_eq!(
        max.stdout, once.stdout,
        "the max window is cut at the section end"
    );
    let section_end = u64::from_str_radix(
        doc["segment"]["rva"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap()
        + doc["segment"]["size"].as_u64().unwrap();
    assert_eq!(
        0x1000 + doc["len"].as_u64().unwrap(),
        section_end,
        "the window runs to the section's last byte, not one short"
    );
    let after = hex_at(&tiny.binary, &format!("0x{section_end:x}"), Some("1"));
    assert_eq!(
        after["len"], 0,
        "the byte after the cut is in no section: {after}"
    );
    // The default is 256 by name. The tiny section is shorter than that, so
    // the default cannot be read off this window; a host binary with a long
    // text section can. Skip when none is at hand.
    let host = ["/usr/bin/gzip", "/bin/gzip", "/bin/cat"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file());
    let Some(host) = host else {
        eprintln!("skip: no host sample to read the default off");
        return;
    };
    {
        let functions = kotama().args(["functions"]).arg(host).output().unwrap();
        let table: serde_json::Value = serde_json::from_slice(&functions.stdout).unwrap();
        // The first function's section is far longer than 256 bytes on any of
        // these; find a function whose rva sits in a section of > 256 bytes.
        let Some(rva) = table["functions"].as_array().and_then(|rows| {
            rows.iter().find_map(|row| {
                let size = row["size"].as_u64().unwrap_or(0);
                (size > 256).then(|| row["rva"].as_str().unwrap().to_string())
            })
        }) else {
            eprintln!("skip: no long function in the host sample");
            return;
        };
        let out = kotama()
            .args(["hex"])
            .arg(host)
            .args(["--rva", &rva])
            .output()
            .unwrap();
        assert!(out.status.success());
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["len"], 256, "no flag means --len 256");
    }
}

/// 起点落在映像之外：`len` 为 0、`bytes` 为空、`segment` 为 null——不是错误、不补零。
///
/// mutate: hex-past-the-end (an unmapped rva is padded instead of empty).
#[test]
fn hex_outside_the_image_is_empty_not_padded() {
    let Some(tiny) = build_tiny() else {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    };
    let doc = hex_at(&tiny.binary, "0x7fffffff0000", Some("16"));
    assert!(doc["segment"].is_null(), "{}", doc["segment"]);
    assert_eq!(doc["len"], 0);
    assert_eq!(doc["bytes"], "");
}

/// 参数面：`--len 0` / 超 65536 / 坏地址 / 缺 `--rva` / 未知选项 / 多余路径 / 缺路径退 2
/// 并点名；`-h` 退 0。
#[test]
fn hex_refuses_bad_arguments_by_name() {
    let cases: [(&[&str], &str); 7] = [
        (
            &["hex", "p", "--rva", "0x0", "--len", "0"],
            "len wants a positive number",
        ),
        (
            &["hex", "p", "--rva", "0x0", "--len", "65537"],
            "len wants at most 65536",
        ),
        (&["hex", "p", "--rva", "nonsense"], "--rva wants an address"),
        (&["hex", "p"], "hex needs --rva"),
        (&["hex", "p", "--rva", "0x0", "--nope"], "unknown option"),
        (&["hex", "a", "b", "--rva", "0x0"], "takes one path"),
        (&["hex"], "hex needs a path"),
    ];
    for (args, needle) in cases {
        let out = kotama().args(args).output().expect("kotama hex runs");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(needle),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let help = kotama().args(["hex", "-h"]).output().expect("runs");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: kotama hex <path> --rva <rva>"));
}
