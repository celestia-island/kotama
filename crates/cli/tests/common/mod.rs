//! Targets the CLI tests open: built here, not taken from the system.
//!
//! `kotama_host::test_support` builds the same probe for the host's own tests
//! (minus the `malloc`/`free` the host has no use for), but it is `cfg(test)`
//! inside that crate and an integration test cannot reach it. This is the CLI's
//! copy, written out for the same reason the image crate has its own: the
//! dependency order runs down, not up.
//!
//! What the tests need from a target is one of two things, and only the first
//! is about the binary: a target that imports `nanosleep` and nothing else
//! from the time APIs, so the time-probe report has exactly one entry; or any
//! live process with writable memory. `/bin/sleep` served both and made every
//! one of them a claim about the system's binary.

#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Child;

/// A spawned probe, with its directory: both go away on drop.
pub struct Target {
    pub child: Child,
    dir: Option<PathBuf>,
}

impl Target {
    /// The pid, as the CLI takes it.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The probe's directory, for a test that watches it go away.
    pub fn dir(&self) -> Option<&std::path::Path> {
        self.dir.as_deref()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(dir) = self.dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Spawn the built probe and give it a moment to map its libraries.
///
/// `None` only when there is no `cc`; a directory that cannot be made or a
/// build that fails is a panic, so a skip is never a lie about why. A probe
/// that builds but never imports `nanosleep` is caught downstream: the
/// time-probe report lists what the target imported.
///
/// mutate: probe-never-built (returning `None` here skips every CLI test
/// that opens a target - four files stay green and say nothing).
pub fn spawn_probe() -> Option<Target> {
    let (dir, binary) = build_probe()?;
    let child = std::process::Command::new(&binary)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn the probe {}: {error}", binary.display()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    Some(Target {
        child,
        dir: Some(dir),
    })
}

/// Build the probe; `None` when there is no `cc`. The directory is returned
/// for the caller to own.
fn build_probe() -> Option<(PathBuf, PathBuf)> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kotama-cli-probe-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir)
        .unwrap_or_else(|error| panic!("make the probe directory {}: {error}", dir.display()));
    let source = dir.join("probe.c");
    let binary = dir.join("probe");
    std::fs::write(
        &source,
        b"#include <stdlib.h>\n#include <time.h>\nint main(void){void*p=malloc(8);free(p);struct timespec t={30,0};for(;;)nanosleep(&t,0);return 0;}\n",
    )
    .unwrap_or_else(|error| panic!("write the probe source {}: {error}", source.display()));
    let built = std::process::Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        // `piped`, not `null`: a build that fails must say why. The
        // host's `cc()` does the same, for the same reason.
        .stderr(std::process::Stdio::piped())
        .output();
    match built {
        Ok(out) if out.status.success() => Some((dir, binary)),
        Ok(out) => panic!(
            "cc failed to build the probe ({}): {}",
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
