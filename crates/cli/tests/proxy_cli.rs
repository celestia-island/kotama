//! Native end-to-end proof for generated forwarding mirrors (synthetic DLLs only).
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn zig() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("KOTAMA_ZIG") {
        let path = PathBuf::from(path);
        // An explicit pin that is not there is an error, never a skip: the variable
        // names the operator's intent, and a silently absent zig would otherwise
        // surface as a NotFound deep inside `run` with no path in the message.
        // mutate: pin-trusted (returning the path unchecked brings back the bare
        // NotFound; the panic text above is the assertion that catches it).
        assert!(
            path.is_file(),
            "KOTAMA_ZIG points at a file that is not there: {}",
            path.display()
        );
        return Some(path);
    }
    Command::new("zig")
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|_| PathBuf::from("zig"))
}

/// What a child is told about the zig this test resolved: `KOTAMA_ZIG` when the
/// environment named one, nothing when `PATH` answered. Forwarding the bare name
/// as `KOTAMA_ZIG` had the child report a `PATH` lookup as a pinned one.
fn pinned_zig(zig: &Path) -> Option<(&'static str, &Path)> {
    std::env::var_os("KOTAMA_ZIG").map(|_| ("KOTAMA_ZIG", zig))
}

fn run(command: &mut Command) {
    let output = command.output().expect("run command");
    assert!(
        output.status.success(),
        "command failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write(path: &Path, text: &str) {
    fs::write(path, text).expect("write fixture");
}

fn cc(zig: &Path, target: &str) -> Command {
    let mut command = Command::new(zig);
    command.arg("cc").arg("-target").arg(target);
    command
}

#[test]
fn mirror_forwards_exports_on_x64() {
    exercise("x86_64-windows-gnu");
}

#[test]
fn mirror_forwards_exports_on_x86() {
    exercise("x86-windows-gnu");
}

fn exercise(target: &str) {
    let Some(zig) = zig() else {
        eprintln!("skip: Zig is unavailable");
        return;
    };
    let root =
        std::env::temp_dir().join(format!("kotama-proxy-test-{}-{target}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let original = root.join("original.dll");
    write(
        &root.join("original.c"),
        "int __cdecl Alpha(void) { return 42; }\nint __cdecl Plain(void) { return 7; }\n",
    );
    write(
        &root.join("original.def"),
        "LIBRARY original\nEXPORTS\n    Alpha @5\n    Alias=Alpha @6\n    Plain @7 NONAME\n    Forwarded=kernel32.Sleep @8\n",
    );
    run(cc(&zig, target)
        .arg("-shared")
        .arg("-o")
        .arg(&original)
        .arg(root.join("original.c"))
        .arg(root.join("original.def")));

    let out = root.join("mirror");
    let output = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out)
        .arg("--backing")
        .arg("original_real.dll")
        .arg("--build")
        .envs(pinned_zig(&zig))
        .output()
        .expect("generate mirror");
    assert!(
        output.status.success(),
        "generation failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out.join("proxy.def").is_file());
    assert!(out.join("manifest.json").is_file());
    assert!(out.join("mirror.dll").is_file());
    fs::copy(&original, out.join("original_real.dll")).unwrap();

    write(
        &out.join("client.c"),
        r#"#include <windows.h>
typedef int (__cdecl *IntFn)(void);
typedef void (WINAPI *SleepFn)(DWORD);
int main(void) {
    HMODULE module = LoadLibraryW(L"mirror.dll");
    if (!module) return 10;
    IntFn alpha = (IntFn)GetProcAddress(module, "Alpha");
    IntFn alias = (IntFn)GetProcAddress(module, "Alias");
    IntFn plain = (IntFn)GetProcAddress(module, (LPCSTR)7);
    SleepFn forwarded = (SleepFn)GetProcAddress(module, "Forwarded");
    if (!alpha || !alias || !plain || !forwarded) return 11;
    if (alpha() != 42 || alias() != 42 || plain() != 7) return 12;
    forwarded(0);
    return 0;
}
"#,
    );
    run(cc(&zig, target)
        .arg("-o")
        .arg(out.join("client.exe"))
        .arg(out.join("client.c")));
    run(Command::new(out.join("client.exe")).current_dir(&out));

    let inspection = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "inspect"])
        .arg(out.join("mirror.dll"))
        .output()
        .expect("inspect mirror");
    assert!(inspection.status.success());
    let facts: serde_json::Value = serde_json::from_slice(&inspection.stdout).unwrap();
    assert_eq!(facts["export_count"].as_u64(), Some(4));
    let text = String::from_utf8_lossy(&inspection.stdout);
    assert!(text.contains("Alpha"));
    assert!(text.contains("Alias"));

    let second = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out)
        .arg("--build")
        .envs(pinned_zig(&zig))
        .output()
        .expect("overwrite refusal");
    assert!(
        !second.status.success(),
        "existing outputs must not be overwritten"
    );

    let hooks = root.join("hooks.c");
    write(
        &hooks,
        "int __cdecl KOTAMA_OVERRIDE_5(void) { return 99; }\nint __cdecl KOTAMA_OVERRIDE_7(void) { return 77; }\n",
    );
    let out_override = root.join("override");
    let override_output = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out_override)
        .arg("--backing")
        .arg("original_real.dll")
        .arg("--override")
        .arg("Alpha")
        .arg("--override-ordinal")
        .arg("7")
        .arg("--hooks")
        .arg(&hooks)
        .arg("--build")
        .envs(pinned_zig(&zig))
        .output()
        .expect("generate override mirror");
    assert!(
        override_output.status.success(),
        "override generation failed:\n{}\n{}",
        String::from_utf8_lossy(&override_output.stdout),
        String::from_utf8_lossy(&override_output.stderr)
    );
    fs::copy(&original, out_override.join("original_real.dll")).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out_override.join("manifest.json")).unwrap()).unwrap();
    let overridden = manifest["exports"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|export| export["action"] == "override")
        .count();
    assert_eq!(overridden, 2);
    assert_eq!(manifest["hooks"]["source"], "hooks.c");

    write(
        &out_override.join("client_override.c"),
        r#"#include <windows.h>
typedef int (__cdecl *IntFn)(void);
typedef void (WINAPI *SleepFn)(DWORD);
int main(void) {
    HMODULE module = LoadLibraryW(L"mirror.dll");
    if (!module) return 20;
    IntFn alpha = (IntFn)GetProcAddress(module, "Alpha");
    IntFn alias = (IntFn)GetProcAddress(module, "Alias");
    IntFn plain = (IntFn)GetProcAddress(module, (LPCSTR)7);
    SleepFn forwarded = (SleepFn)GetProcAddress(module, "Forwarded");
    if (!alpha || !alias || !plain || !forwarded) return 21;
    if (alpha() != 99 || alias() != 42 || plain() != 77) return 22;
    forwarded(0);
    return 0;
}
"#,
    );
    run(cc(&zig, target)
        .arg("-o")
        .arg(out_override.join("client.exe"))
        .arg(out_override.join("client_override.c")));
    run(Command::new(out_override.join("client.exe")).current_dir(&out_override));

    let out_log = root.join("log");
    let log_output = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out_log)
        .arg("--backing")
        .arg("original_real.dll")
        .args(["--log", "Alpha", "--log-ordinal", "7", "--build"])
        .envs(pinned_zig(&zig))
        .output()
        .expect("generate log mirror");
    assert!(
        log_output.status.success(),
        "log generation failed:\n{}\n{}",
        String::from_utf8_lossy(&log_output.stdout),
        String::from_utf8_lossy(&log_output.stderr)
    );
    fs::copy(&original, out_log.join("original_real.dll")).unwrap();
    write(
        &out_log.join("client_log.c"),
        r#"#include <windows.h>
typedef int (__cdecl *IntFn)(void);
int main(void) {
    HMODULE module = LoadLibraryW(L"mirror.dll");
    if (!module) return 30;
    IntFn alpha = (IntFn)GetProcAddress(module, "Alpha");
    IntFn alias = (IntFn)GetProcAddress(module, "Alias");
    IntFn plain = (IntFn)GetProcAddress(module, (LPCSTR)7);
    if (!alpha || !alias || !plain) return 31;
    if (alpha() != 42 || alias() != 42 || plain() != 7) return 32;
    Sleep(300);
    return 0;
}
"#,
    );
    run(cc(&zig, target)
        .arg("-o")
        .arg(out_log.join("client.exe"))
        .arg(out_log.join("client_log.c")));
    let log_path = out_log.join("calls.txt");
    run(Command::new(out_log.join("client.exe"))
        .current_dir(&out_log)
        .env("KOTAMA_PROXY_LOG", &log_path));
    let mut text = String::new();
    for _ in 0..40 {
        text = fs::read_to_string(&log_path).unwrap_or_default();
        if text.contains("ord=5") && text.contains("ord=7") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(text.contains("ord=5"), "log missing ordinal 5: {text:?}");
    assert!(text.contains("ord=7"), "log missing ordinal 7: {text:?}");
    assert!(
        !text.contains("ord=6"),
        "unselected alias was logged: {text:?}"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out_log.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["log_count"], 2);
    assert_eq!(
        manifest["exports"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|export| export["action"] == "log")
            .count(),
        2
    );

    let out_mixed = root.join("mixed");
    let mixed_output = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out_mixed)
        .arg("--backing")
        .arg("original_real.dll")
        .args(["--override", "Alpha", "--log-ordinal", "6", "--hooks"])
        .arg(&hooks)
        .arg("--build")
        .envs(pinned_zig(&zig))
        .output()
        .expect("generate mixed mirror");
    assert!(
        mixed_output.status.success(),
        "mixed generation failed:\n{}\n{}",
        String::from_utf8_lossy(&mixed_output.stdout),
        String::from_utf8_lossy(&mixed_output.stderr)
    );
    fs::copy(&original, out_mixed.join("original_real.dll")).unwrap();
    write(
        &out_mixed.join("client_mixed.c"),
        r#"#include <windows.h>
int main(void) {
    HMODULE module = LoadLibraryW(L"mirror.dll");
    if (!module) return 40;
    int (__cdecl *alpha)(void) = (int (__cdecl *)(void))GetProcAddress(module, "Alpha");
    int (__cdecl *alias)(void) = (int (__cdecl *)(void))GetProcAddress(module, "Alias");
    int (__cdecl *plain)(void) = (int (__cdecl *)(void))GetProcAddress(module, (LPCSTR)7);
    if (!alpha || !alias || !plain) return 41;
    if (alpha() != 99 || alias() != 42 || plain() != 7) return 42;
    Sleep(300);
    return 0;
}
"#,
    );
    run(cc(&zig, target)
        .arg("-o")
        .arg(out_mixed.join("client.exe"))
        .arg(out_mixed.join("client_mixed.c")));
    let mixed_log = out_mixed.join("calls.txt");
    run(Command::new(out_mixed.join("client.exe"))
        .current_dir(&out_mixed)
        .env("KOTAMA_PROXY_LOG", &mixed_log));
    let mut text = String::new();
    for _ in 0..40 {
        text = fs::read_to_string(&mixed_log).unwrap_or_default();
        if text.contains("ord=6") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(text.contains("ord=6"), "log missing ordinal 6: {text:?}");
    assert!(
        !text.contains("ord=5"),
        "override was also logged: {text:?}"
    );
    let mixed_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out_mixed.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(mixed_manifest["override_count"], 1);
    assert_eq!(mixed_manifest["log_count"], 1);
    assert_eq!(
        mixed_manifest["exports"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|export| export["action"] == "override")
            .count(),
        1
    );
    assert_eq!(
        mixed_manifest["exports"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|export| export["action"] == "log")
            .count(),
        1
    );
    fs::remove_dir_all(&root).unwrap();
}

/// A dependent DLL that calls through the mirror from its own DllMain: the
/// first forward runs under the loader lock, which is the path the lazy start
/// moved off the mirror's DllMain and can still land on. Windows allows a
/// nested LoadLibrary on the same thread, so this must succeed — and if it
/// deadlocks the test hangs rather than failing, which the harness reports.
///
/// The start is never re-run: a second dependent forwarding later in the
/// process must see the cached module, not reload it.
/// mutate: start-not-cached (dropping the module cache in kotama_original
/// makes every forward reload the backing; the dependent's DllMain call
/// succeeds but a later call would take the once lock again).
#[test]
fn a_forward_from_another_dllmain_under_the_loader_lock_succeeds() {
    let Some(zig) = zig() else {
        eprintln!("skip: Zig is unavailable");
        return;
    };
    let root = std::env::temp_dir().join(format!("kotama-proxy-loaderlock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let original = root.join("original.dll");
    write(
        &root.join("original.c"),
        "int __cdecl Alpha(void) { return 42; }\n",
    );
    write(
        &root.join("original.def"),
        "LIBRARY original\nEXPORTS\n    Alpha @5\n",
    );
    run(cc(&zig, "x86_64-windows-gnu")
        .arg("-shared")
        .arg("-o")
        .arg(&original)
        .arg(root.join("original.c"))
        .arg(root.join("original.def")));
    let out = root.join("mirror");
    let output = Command::new(env!("CARGO_BIN_EXE_kotama"))
        .args(["proxy", "generate"])
        .arg(&original)
        .arg("--output")
        .arg(&out)
        .arg("--backing")
        .arg("original_real.dll")
        .arg("--log")
        .arg("Alpha")
        .arg("--build")
        .envs(pinned_zig(&zig))
        .output()
        .expect("generate log mirror");
    assert!(
        output.status.success(),
        "generation failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    fs::copy(&original, out.join("original_real.dll")).unwrap();
    write(
        &out.join("dependent.c"),
        r#"#include <windows.h>
typedef int (__cdecl *IntFn)(void);
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        HMODULE mirror = LoadLibraryW(L"mirror.dll");
        if (!mirror) return FALSE;
        IntFn alpha = (IntFn)GetProcAddress(mirror, "Alpha");
        if (!alpha || alpha() != 42) return FALSE;
    }
    return TRUE;
}
"#,
    );
    write(&out.join("main.c"), "int main(void) { return 0; }\n");
    // dependent.dll resolves the mirror at run time: the point is the DllMain
    // call path, not linking against the import library the link writes beside
    // the mirror.
    run(cc(&zig, "x86_64-windows-gnu")
        .arg("-shared")
        .arg("-o")
        .arg(out.join("dependent.dll"))
        .arg(out.join("dependent.c")));
    run(cc(&zig, "x86_64-windows-gnu")
        .arg("-o")
        .arg(out.join("client.exe"))
        .arg(out.join("main.c"))
        .arg(out.join("dependent.dll")));
    run(Command::new(out.join("client.exe")).current_dir(&out));
}

/// `--build` does not take the linker's word for the mirror: it reads the DLL's
/// export table back, accepts one that is the plan's and refuses one that is
/// not — removing what the link wrote and writing no manifest.
///
/// mutate: drift-ignored (a mirror accepted on drift leaves the DLL and writes
/// the manifest); nothing-removed (skipping the removal leaves the DLL, the
/// import library and the PDB on disk); only-the-dll-removed (the import library
/// and the PDB stay); pre-existing-removed (a file that was there before the
/// link is deleted too); rewritten-kept (an earlier build's import library or
/// PDB that the link overwrote is kept); listing-empty (the listing taken as
/// empty removes the sources too); wrong-table (the plan held to the input's
/// own table refuses the forwarded export); actions-dropped (a plan read
/// without the override refuses the overridden one); toolchain-unnamed (the
/// error not saying where the zig came from); version-unnamed (the error not
/// saying which zig version built it).
///
/// The original has an export the plan overrides and one it forwards, so the
/// accepted half is a mirror that differs from its input on both; the refused
/// half is the same mirror with a hooks file that exports a helper of its own.
/// The case that found the hole needed no help from the hooks: zig 0.14.0's
/// linker prefixes every x86 `.def` forwarder with the cdecl underscore, so a
/// mirror's exports all pointed at `_original_real.dll`, and the command still
/// exited 0 with a manifest that named `original_real.dll`.
#[test]
fn a_built_mirror_whose_exports_are_not_the_plan_s_is_refused() {
    let Some(zig) = zig() else {
        eprintln!("skip: Zig is unavailable");
        return;
    };
    let root = std::env::temp_dir().join(format!("kotama-proxy-refused-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let original = root.join("original.dll");
    write(
        &root.join("original.c"),
        "int __cdecl Alpha(void) { return 42; }\nint __cdecl Plain(void) { return 7; }\n",
    );
    write(
        &root.join("original.def"),
        "LIBRARY original\nEXPORTS\n    Alpha @5\n    Plain @6\n",
    );
    run(cc(&zig, "x86_64-windows-gnu")
        .arg("-shared")
        .arg("-o")
        .arg(&original)
        .arg(root.join("original.c"))
        .arg(root.join("original.def")));
    write(
        &root.join("hooks.c"),
        "int __cdecl KOTAMA_OVERRIDE_5(void) { return 99; }\n",
    );
    write(
        &root.join("stray_hooks.c"),
        "int __cdecl KOTAMA_OVERRIDE_5(void) { return 99; }\n__declspec(dllexport) int __cdecl KOTAMA_STRAY(void) { return 1; }\n",
    );
    let generate = |hooks: &Path, out: &Path| {
        Command::new(env!("CARGO_BIN_EXE_kotama"))
            .args(["proxy", "generate"])
            .arg(&original)
            .arg("--output")
            .arg(out)
            .args(["--override", "Alpha", "--hooks"])
            .arg(hooks)
            .arg("--build")
            .envs(pinned_zig(&zig))
            .output()
            .expect("generate a mirror")
    };

    // The same plan from a hooks file that exports nothing of its own: ordinal
    // 5 overridden, 6 forwarded, and the mirror accepted.
    let faithful = root.join("faithful");
    let output = generate(&root.join("hooks.c"), &faithful);
    assert!(
        output.status.success(),
        "a mirror that is its plan was refused:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(faithful.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["built_dll_sha256"].as_str().map(str::len),
        Some(64),
        "the manifest must hash the DLL it checked"
    );

    let out = root.join("mirror");
    // Files that were in the directory before the run: one the link leaves
    // alone, and an earlier build's import library and PDB, which it overwrites.
    fs::create_dir_all(&out).unwrap();
    write(&out.join("keep.txt"), "not this run's\n");
    write(
        &out.join("proxy.lib"),
        "an earlier build's import library\n",
    );
    write(&out.join("mirror.pdb"), "an earlier build's PDB\n");
    let output = generate(&root.join("stray_hooks.c"), &out);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "an export the plan never asked for was accepted:\n{stderr}"
    );
    assert!(
        stderr.contains("built a mirror that is not the plan's (what the link wrote was removed)"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "the plan has nothing; the built mirror has `KOTAMA_STRAY` → an address in the mirror"
        ),
        "{stderr}"
    );
    let version = Command::new(&zig)
        .arg("version")
        .output()
        .expect("zig version");
    let version = String::from_utf8_lossy(&version.stdout).trim().to_string();
    let lookup = if std::env::var_os("KOTAMA_ZIG").is_some() {
        format!("built by `{}` {version} from KOTAMA_ZIG", zig.display())
    } else {
        format!("built by `zig` {version} found on PATH; set KOTAMA_ZIG to choose one")
    };
    assert!(
        stderr.contains(&lookup),
        "the error must name the zig that built it and say how it was found:\n{stderr}"
    );
    // The link wrote the DLL and rewrote the import library and the PDB in a
    // directory that held `keep.txt`, `proxy.def`, `proxy.c` and older copies of
    // those two when it started. What is left is what the build found.
    let mut left: Vec<std::ffi::OsString> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(
        left,
        ["keep.txt", "proxy.c", "proxy.def"].map(std::ffi::OsString::from),
        "a refused mirror leaves what the build found as it found it, and nothing the link wrote or rewrote"
    );
    assert_eq!(
        fs::read_to_string(out.join("keep.txt")).unwrap(),
        "not this run's\n"
    );
    fs::remove_dir_all(&root).unwrap();
}
