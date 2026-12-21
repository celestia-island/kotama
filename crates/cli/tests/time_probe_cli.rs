//! `kotama live time-probe` on a real process: which time APIs a target imports
//! and where their GOT slots point. Read-only — this is reconnaissance, not a hook.
#![cfg(target_os = "linux")]

use std::process::Command;

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

fn parse(stdout: &[u8]) -> serde_json::Value {
    serde_json::from_slice(stdout).expect("time-probe prints JSON")
}

/// `/bin/sleep` imports exactly one time API and its slot resolves into libc;
/// the report names the target pid and says `[vdso]` is mapped. It never lists
/// an API the target did not import.
///
/// mutate: M6 (the report is about kotama itself, not the target) /
/// M7 (unimported APIs are listed).
#[test]
fn time_probe_names_the_target_and_its_nanosleep() {
    let mut child = Command::new("/bin/sleep")
        .arg("20")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleep");
    std::thread::sleep(std::time::Duration::from_millis(250));
    let output = kotama()
        .args(["live", "time-probe", &child.id().to_string()])
        .output()
        .expect("run kotama");
    let target_pid = child.id() as i64;
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse(&output.stdout);
    // The report is about the target, not about kotama: the pid says which.
    assert_eq!(report["pid"].as_i64().unwrap(), target_pid);
    assert_ne!(target_pid, i64::from(std::process::id()));
    let apis = report["apis"].as_array().unwrap();
    assert_eq!(apis.len(), 1, "sleep imports one time API: {report}");
    assert_eq!(apis[0]["name"].as_str(), Some("nanosleep"));
    assert_eq!(apis[0]["where_"].as_str(), Some("libc"));
    assert_eq!(apis[0]["ifunc"].as_bool(), Some(false));
    assert!(report["vdso"].is_array(), "[vdso] is mapped: {report}");
}

/// `--api` narrows the report to the named APIs; `--api` with no value and an
/// unknown flag are usage errors (rc 2), never a silent default.
///
/// mutate: M8 (--api is ignored).
#[test]
fn time_probe_api_flag_narrows_and_refuses_garbage() {
    let output = kotama()
        .args([
            "live",
            "time-probe",
            &std::process::id().to_string(),
            "--api",
            "time",
        ])
        .output()
        .expect("run kotama");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse(&output.stdout);
    let names: Vec<&str> = report["apis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|api| api["name"].as_str().unwrap())
        .collect();
    assert!(names.iter().all(|name| *name == "time"), "{names:?}");
    for bad in [vec!["--api"], vec!["--bogus"]] {
        let mut args = vec![
            "live".to_string(),
            "time-probe".to_string(),
            std::process::id().to_string(),
        ];
        args.extend(bad.iter().map(|s| s.to_string()));
        let output = kotama().args(&args).output().expect("run kotama");
        assert_eq!(output.status.code(), Some(2), "{bad:?}");
    }
}
