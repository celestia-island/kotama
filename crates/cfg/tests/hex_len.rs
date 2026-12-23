//! `hex_window` 的库级参数守卫：`len` 不在 `1..=65536` 时返回 `HexError`——
//! CLI 在装载前已拒，这一层是桌面壳直调时的唯一闸门。

//! 夹具用 `cc` 现编一个最小 ELF；没有 `cc` 的机器按名跳过。

#![cfg(target_os = "linux")]

use kotama_cfg::{hex_window, HexError, HEX_MAX_LEN};

/// `len` 为 0 或超过上限：库层按名拒，`len` 恰好等于上限时接受。
///
/// mutate: M12 (the length guard dropped) - both equalities catch it.
#[test]
fn hex_window_refuses_a_length_outside_the_range() {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-cfg-hex-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).expect("mkdir");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let guard = Guard(dir.clone());
    let source = dir.join("tiny.c");
    let binary = dir.join("tiny");
    std::fs::write(&source, "int main(void) { return 0; }\n").unwrap();
    let built = std::process::Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output();
    // Only a missing cc is a skip. A cc that fails to build the fixture is a
    // broken fixture, and a skip would hide it behind a green.
    let built = match built {
        Ok(built) => built,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skip: no cc to build a tiny fixture");
            return;
        }
        Err(err) => panic!("cc could not be run: {err}"),
    };
    assert!(
        built.status.success(),
        "cc failed to build the tiny fixture: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let (module, _diagnostics) = kotama_cfg::load_module(binary.to_str().unwrap()).unwrap();
    match hex_window(&module, 0x1000, 0) {
        Err(HexError::ZeroLen) => {}
        _ => panic!("a zero length is refused"),
    }
    match hex_window(&module, 0x1000, HEX_MAX_LEN + 1) {
        Err(HexError::TooLong(n)) if n == HEX_MAX_LEN + 1 => {}
        _ => panic!("an oversized length is refused, and named with its size"),
    }
    let doc = hex_window(&module, 0x1000, HEX_MAX_LEN).unwrap();
    assert!(doc.len > 0 && doc.len <= HEX_MAX_LEN);
    drop(guard);
}
