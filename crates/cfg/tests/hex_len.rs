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
        .output()
        .expect("cc runs");
    if !built.status.success() {
        eprintln!("skip: no cc to build a tiny fixture");
        return;
    }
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
