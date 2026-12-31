//! 停全线程写代码页（Linux x86_64）：目标**全部线程停住**期间应用一组字节写——
//! 替换式 patch 的 relay 与入口跳转、或任一需要在执行中目标上原子落地的字节——
//! 回读核对后放开。这是 K4 片①（``kotama_scan::install::plan_replace`` 的纯字节规划）与
//! 片②（槽位普查）的写入半段：它们只算地址，这里在停住的目标上把字节写下去。
//!
//! 口径：
//! - 门：写会话（``Session::with_write``）才动；只读会话按名拒。同 uid 门在 ``remote::Stopped::seize``。
//! - **先停再核**：seize 之后重新 ``TargetProcess::open`` 比 boot token——open→seize 窗口里 pid 被同 uid
//!   回收就按名拒、不写别的进程（与 B3 注入器同一道门）。
//! - **没有任何线程正在被写的字节里执行**：每条停住线程的 rip 落在任一写入区间内就拒绝——
//!   停在跳转中间的线程放开后会执行半个跳转。
//! - **期望值**：``PatchWrite::expect`` 给出时先读当前字节比对，不等就拒绝、一个字节不写。
//! - **全写→回读核对→放开**：任一写入或核对失败，把已写的字节按原值回滚（回滚失败与原错一起报）；
//!   全部成功才放开线程。放开失败如实报（字节已落地、线程可能仍被跟踪，``Stopped`` 的 Drop 会再试）。
//! - 不是原子的：``write_all_at`` 可能按页分次；本函数只保证「停住期间全部落地、或回滚到原值」。

#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

use crate::control::Session;
use crate::remote::Stopped;
use crate::HostError;

/// 一处写入。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PatchWrite {
    /// 目标进程里的绝对地址。
    pub address: u64,
    /// 要写下去的字节（非空）。
    pub bytes: Vec<u8>,
    /// 写前必须读到的字节；不等就拒绝、一个字节不写。``None`` = 不核。
    pub expect: Option<Vec<u8>>,
}

/// 一处已落地的写入。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AppliedWrite {
    /// 写入地址。
    pub address: u64,
    /// 写前的原字节（回滚与卸载用）。
    pub previous: Vec<u8>,
    /// 写下去的字节数。
    pub len: usize,
}

/// 一次停住写入的报告。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PatchReport {
    /// 被写的进程。
    pub pid: i32,
    /// 停住的线程 tid，升序。
    pub threads: Vec<i32>,
    /// 已落地的写入，按写入顺序。
    pub applied: Vec<AppliedWrite>,
}

/// 在目标**全部线程停住**期间应用 ``writes``，回读核对后放开。
///
/// 顺序：写会话门 → ``Stopped::seize``（同 uid、全线程停）→ boot token 复核 → 每条线程 rip 不在
/// 任一写入区间 → 期望值比对并记下原字节 → 逐个写 → 回读核对 → ``release``。
///
/// # Errors
/// 会话没有写能力；``writes`` 为空或含空字节；seize 被拒（跨用户 / Yama / 目标已死）；停住后
/// boot token 变了；线程 rip 落在写入区间；期望值不等；写入或回读失败（已写字节回滚，回滚
/// 失败与原错一起报）；放开失败（字节已落地）。
pub fn patch_stopped(session: &Session, writes: &[PatchWrite]) -> Result<PatchReport, HostError> {
    if !session.write_allowed() {
        return Err(HostError::CapabilityDenied(
            "patching a stopped target requires a write session (with_write); read-only sessions never write",
        ));
    }
    if writes.is_empty() {
        return Err(HostError::Proc("patch needs at least one write".into()));
    }
    for write in writes {
        if write.bytes.is_empty() {
            return Err(HostError::Proc(format!(
                "patch write at {:#x} has no bytes",
                write.address
            )));
        }
    }
    let pid = session.process().pid();
    let stopped = Stopped::seize(pid)?;
    // mutate: M5 (the boot token is not rechecked after the threads are stopped).
    let frozen = crate::TargetProcess::open(pid).map_err(|error| {
        HostError::Proc(format!(
            "pid {pid} vanished after its threads were stopped: {error}"
        ))
    })?;
    if frozen.boot_token() != session.process().boot_token() {
        let refusal = HostError::Inject(format!(
            "pid {pid} was recycled between the probe and the stop (boot token changed); refusing to patch it"
        ));
        return refuse(stopped, refusal);
    }
    let threads = stopped.threads();
    for tid in &threads {
        let rip = stopped.rip(*tid)?;
        for write in writes {
            let end = write.address.saturating_add(write.bytes.len() as u64);
            // mutate: M2 (a thread executing inside a write range is not refused).
            if rip >= write.address && rip < end {
                let refusal = HostError::Proc(format!(
                    "tid {tid} is executing inside {:#x}..{end:#x}; the patch would land under its feet — nothing written",
                    write.address
                ));
                return refuse(stopped, refusal);
            }
        }
    }
    let mut previous: Vec<Vec<u8>> = Vec::with_capacity(writes.len());
    for write in writes {
        let current = session
            .process()
            .read_absolute(write.address, write.bytes.len())
            .map_err(|error| {
                HostError::Proc(format!(
                    "cannot read {:#x}+{} in pid {pid} before patching: {error}",
                    write.address,
                    write.bytes.len()
                ))
            })?;
        // mutate: M1 (the expected bytes are not compared).
        if let Some(expected) = &write.expect {
            if &current != expected {
                let refusal = HostError::Proc(format!(
                    "bytes at {:#x} are {current:02x?}, expected {expected:02x?}; nothing written",
                    write.address
                ));
                return refuse(stopped, refusal);
            }
        }
        previous.push(current);
    }
    let mut applied = Vec::with_capacity(writes.len());
    for (write, before) in writes.iter().zip(&previous) {
        if let Err(error) = session.write_bytes(write.address, &write.bytes) {
            let rollback = rollback(session, &applied);
            let _ = stopped.release();
            return Err(HostError::Proc(format!(
                "write {:#x}+{} in pid {pid} failed after {} write(s): {error}{}",
                write.address,
                write.bytes.len(),
                applied.len(),
                rollback_note(&rollback)
            )));
        }
        // mutate: M4 (the previous bytes are recorded after the write).
        applied.push(AppliedWrite {
            address: write.address,
            previous: before.clone(),
            len: write.bytes.len(),
        });
    }
    for write in writes {
        let now = session
            .process()
            .read_absolute(write.address, write.bytes.len());
        if !now
            .as_deref()
            .is_ok_and(|bytes| bytes == write.bytes.as_slice())
        {
            let rollback = rollback(session, &applied);
            let _ = stopped.release();
            return Err(HostError::Proc(format!(
                "read-back of {:#x}+{} in pid {pid} did not return the written bytes{}",
                write.address,
                write.bytes.len(),
                rollback_note(&rollback)
            )));
        }
    }
    stopped.release().map_err(|error| {
        HostError::Proc(format!(
            "patch applied but releasing pid {pid} failed: {error}"
        ))
    })?;
    Ok(PatchReport {
        pid,
        threads,
        applied,
    })
}

/// 拒绝出口：放开线程再报原因；放开失败时两个原因一起报。
fn refuse(stopped: Stopped, refusal: HostError) -> Result<PatchReport, HostError> {
    match stopped.release() {
        Ok(()) => Err(refusal),
        Err(release) => Err(HostError::Proc(format!(
            "{refusal}; then releasing the threads failed: {release}"
        ))),
    }
}

/// 把已落地的写入按原值逆序写回；返回第一个回滚错误（``None`` = 全部回滚成功或无需回滚）。
fn rollback(session: &Session, applied: &[AppliedWrite]) -> Option<HostError> {
    // mutate: M3 (a failed later write leaves the earlier ones in place).
    applied
        .iter()
        .rev()
        .find_map(|write| session.write_bytes(write.address, &write.previous).err())
}

fn rollback_note(rollback: &Option<HostError>) -> String {
    match rollback {
        None => "; earlier writes rolled back".to_string(),
        Some(error) => format!("; rolling back the earlier writes failed too: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Session;
    use crate::TargetProcess;
    use std::io::BufRead;

    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// 起一个把地址逐行打到 stdout 的靶子，读回前 `count` 行。
    fn spawn_addresses(program: &std::path::Path, count: usize) -> (Kill, Vec<u64>) {
        let mut child = std::process::Command::new(program)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the target");
        let mut reader = std::io::BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read an address line");
            addresses.push(u64::from_str_radix(line.trim(), 16).expect("a hex address"));
        }
        if let Some(dir) = program.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
        (Kill(child), addresses)
    }

    fn patch(address: u64, bytes: &[u8], expect: Option<&[u8]>) -> PatchWrite {
        PatchWrite {
            address,
            bytes: bytes.to_vec(),
            expect: expect.map(<[u8]>::to_vec),
        }
    }

    fn flag_target() -> Option<std::path::PathBuf> {
        crate::test_support::Spawned::patch_flag_path()
    }

    fn spin_target() -> Option<std::path::PathBuf> {
        crate::test_support::Spawned::patch_spin_path()
    }

    /// 轮询一个标志的靶子：停全线程把标志从 0 写成 1，回读相等、放开后靶子自己退出 7。
    /// 报告记下原字节 0 与停住的线程。
    ///
    /// mutate: M4 (the previous bytes are recorded after the write).
    #[test]
    fn a_stopped_patch_flips_a_flag_and_the_target_runs_on() {
        let Some(path) = flag_target() else {
            eprintln!("skip: no cc to build the patch flag target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 2);
        let flag = addresses[0];
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        assert_eq!(
            session.process().read_absolute(flag, 4).unwrap(),
            vec![0, 0, 0, 0],
            "the flag starts at zero"
        );
        let report = patch_stopped(&session, &[patch(flag, &[1, 0, 0, 0], Some(&[0, 0, 0, 0]))])
            .expect("patch the flag");
        assert_eq!(report.pid, child.0.id() as i32);
        assert!(!report.threads.is_empty(), "{report:?}");
        assert_eq!(report.applied.len(), 1);
        assert_eq!(report.applied[0].address, flag);
        assert_eq!(report.applied[0].previous, vec![0, 0, 0, 0]);
        assert_eq!(report.applied[0].len, 4);
        let status = child.0.wait().expect("the target exits on its own");
        assert_eq!(
            status.code(),
            Some(7),
            "the patched flag let it leave the loop"
        );
    }

    /// 只读会话按名拒，一个字节不写、靶子原样活着。
    #[test]
    fn a_read_only_session_never_patches() {
        let Some(path) = flag_target() else {
            eprintln!("skip: no cc to build the patch flag target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 2);
        let flag = addresses[0];
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::read_only(process);
        let error = patch_stopped(&session, &[patch(flag, &[1], Some(&[0]))]).expect_err("refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "the target is untouched"
        );
    }

    /// 期望值不等就拒绝、一个字节不写；放开后靶子活着，再按真实期望写一次就能退出 7。
    ///
    /// mutate: M1 (the expected bytes are not compared).
    #[test]
    fn a_wrong_expectation_writes_nothing() {
        let Some(path) = flag_target() else {
            eprintln!("skip: no cc to build the patch flag target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 2);
        let flag = addresses[0];
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        let error =
            patch_stopped(&session, &[patch(flag, &[1], Some(&[0xff]))]).expect_err("refused");
        assert!(error.to_string().contains("expected"), "{error}");
        assert_eq!(
            session.process().read_absolute(flag, 1).unwrap(),
            vec![0],
            "nothing was written"
        );
        assert!(child.0.try_wait().unwrap().is_none(), "the target runs on");
        patch_stopped(&session, &[patch(flag, &[1], Some(&[0]))]).expect("the right expectation");
        assert_eq!(child.0.wait().unwrap().code(), Some(7));
    }

    /// 自旋靶：停住时 rip 落在写入区间内就拒绝、字节不变、靶子放开后仍活着。
    ///
    /// mutate: M2 (a thread executing inside a write range is not refused).
    #[test]
    fn a_thread_executing_inside_the_range_refuses_the_patch() {
        let Some(path) = spin_target() else {
            eprintln!("skip: no cc to build the patch spin target");
            return;
        };
        let (mut child, _addresses) = spawn_addresses(&path, 1);
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        // Read the spinning thread's rip with the same primitive the patcher uses,
        // then aim a one-byte write at it.
        let rip = {
            let stopped = Stopped::seize(session.process().pid()).expect("seize the spinner");
            let tid = stopped.threads()[0];
            let rip = stopped.rip(tid).expect("rip");
            stopped.release().expect("release");
            rip
        };
        let here = session
            .process()
            .read_absolute(rip, 1)
            .expect("the spinning byte");
        let error = patch_stopped(&session, &[patch(rip, &[here[0] ^ 0xff], Some(&here))])
            .expect_err("refused");
        assert!(error.to_string().contains("executing inside"), "{error}");
        assert_eq!(
            session.process().read_absolute(rip, 1).unwrap(),
            here,
            "the byte under rip is untouched"
        );
        assert!(child.0.try_wait().unwrap().is_none(), "the spinner runs on");
    }

    /// 第二处写到只读共享映射（读得出、写不进）：第一处已落地的字节按原值回滚，靶子活着；
    /// 再正确写一次就能退出 7。
    ///
    /// mutate: M3 (a failed later write leaves the earlier ones in place).
    #[test]
    fn a_failed_later_write_rolls_back_the_earlier_ones() {
        let Some(path) = flag_target() else {
            eprintln!("skip: no cc to build the patch flag target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 2);
        let flag = addresses[0];
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        // The shared read-only mapping reads back fine but cannot be written
        // through /proc/<pid>/mem, so the second write fails after the first landed.
        let shared = addresses[1];
        let error = patch_stopped(
            &session,
            &[
                patch(flag, &[1], Some(&[0])),
                patch(shared, &[1], Some(&[0])),
            ],
        )
        .expect_err("the second write fails");
        assert!(error.to_string().contains("rolled back"), "{error}");
        assert_eq!(
            session.process().read_absolute(flag, 1).unwrap(),
            vec![0],
            "the flag write was rolled back"
        );
        assert!(child.0.try_wait().unwrap().is_none(), "the target runs on");
        patch_stopped(&session, &[patch(flag, &[1], Some(&[0]))]).expect("the second attempt");
        assert_eq!(child.0.wait().unwrap().code(), Some(7));
    }
}
