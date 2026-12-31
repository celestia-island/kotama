//! 停全线程写代码页（Linux x86_64）：目标**全部线程停住**期间应用一组字节写——
//! 替换式 patch 的 relay 与入口跳转、或任一需要在执行中目标上整体落地的字节——
//! 回读核对后放开。这是 K4 片①（`kotama_scan::install::plan_replace` 的纯字节规划）与
//! 片②（槽位普查）的写入半段：它们只算地址，这里在停住的目标上把字节写下去。
//!
//! 与既有写路径的关系：`speed::install_clock_speed` 对主映像 GOT 槽的 8 字节写是**活写**（不停线程、
//! 自带回滚）；代码页字节与多处写入走本函数（停住期间整体落地）。片④ 的安装器按此分工选路。
//!
//! 口径：
//! - 门：写会话（`Session::with_write`）才动；只读会话按名拒。同 uid 门在 `remote::Stopped::seize`。
//! - **先停再核**：seize 之后重新 `TargetProcess::open` 比 boot token——open→seize 窗口里 pid 被同 uid
//!   回收就按名拒、不写别的进程（与 B3 注入器同一道门）。
//! - **没有任何线程放开后会从被写的字节里继续执行**：每条停住线程的继续执行窗口（`Stopped::resume_window` 加 `rip` 处整条指令的长度〔`kotama_scan::patchable::instruction_length`，不可读 / 不可解码按 16 字节保守〕——
//!   停在可重启 syscall 里的线程放开时内核把 rip 倒退 2 字节到 `syscall` 指令本身）与任一写入区间重叠就拒绝。
//! - **期望值**：`PatchWrite::expect` 给出时先读当前字节比对，不等就拒绝、一个字节不写。停住只冻结目标
//!   自己的线程：同 uid 的别的进程经 `/proc/<pid>/mem` 或共享映射仍能改字节，期望值与回读不是原子 CAS。
//! - **全写→回读核对→放开**：任一写入或核对失败，把已写的字节（含失败那笔——`write_all_at` 跨页时
//!   可能已落一半；它先读回，确实没变才跳过，读不回也尽力写回）按原值逆序回滚，逐笔做完、回滚失败逐笔与原错一起报；
//!   全部成功才放开线程。
//! - **放开失败如实报**（成功、拒绝与失败出口都把放开错误与原错合并）：此时字节状态如报错所述、目标线程可能
//!   仍被跟踪——`Stopped::release` 失败后 Drop 不再重试。
//! - 不是原子的：`write_all_at` 可能按页分次；本函数只保证「停住期间全部落地、或回滚到原值」。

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
    /// 写前必须读到的字节；不等就拒绝、一个字节不写。`None` = 不核。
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

/// 在目标**全部线程停住**期间应用 `writes`，回读核对后放开。
///
/// 顺序：写会话门 → `Stopped::seize`（同 uid、全线程停）→ boot token 复核 → 每条线程的继续执行窗口（`resume_window` + `rip` 处整条指令）
/// 不与任一写入区间重叠 → 期望值比对并记下原字节 → 逐个写 → 回读核对 → `release`。
///
/// # Errors
/// 会话没有写能力；`writes` 为空或含空字节；seize 被拒（跨用户 / Yama / 目标已死）；停住后
/// boot token 变了；线程的继续执行窗口与写入区间重叠；期望值不等；写入或回读失败（已写字节含失败那笔
/// 回滚，回滚失败与原错一起报）；放开失败（字节状态如报错所述，与原错一起报）。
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
    // 停住后复核身份（boot token 复核无夹具无变异：pid 回收在 open→seize 窗口里不可确定性造，缺口已记）。
    let frozen = match crate::TargetProcess::open(pid) {
        Ok(frozen) => frozen,
        Err(error) => {
            return refuse(
                stopped,
                HostError::Proc(format!(
                    "pid {pid} vanished after its threads were stopped: {error}"
                )),
            );
        }
    };
    if frozen.boot_token() != session.process().boot_token() {
        return refuse(stopped, HostError::Inject(format!(
            "pid {pid} was recycled between the probe and the stop (boot token changed); refusing to patch it"
        )));
    }
    let threads = stopped.threads();
    for tid in &threads {
        let (resume_from, rip) = match stopped.resume_window(*tid) {
            Ok(window) => window,
            Err(error) => return refuse(stopped, error),
        };
        // The window runs to the end of the instruction at rip: overwriting the
        // back half of a multi-byte instruction is as bad as overwriting its first
        // byte. An unreadable or undecodable instruction gets a conservative 16.
        let instruction = session
            .process()
            .read_absolute(rip, 16)
            .ok()
            .and_then(|code| kotama_scan::patchable::instruction_length(&code, 64))
            .unwrap_or(16);
        let resume_to = rip.saturating_add(instruction as u64);
        for write in writes {
            let end = write.address.saturating_add(write.bytes.len() as u64);
            // mutate: M2 (a thread that would resume inside a write range is not refused).
            if write.address < resume_to && resume_from < end {
                return refuse(stopped, HostError::Proc(format!(
                    "tid {tid} would resume inside {:#x}..{end:#x}; the patch would land under its feet — nothing written",
                    write.address
                )));
            }
        }
    }
    let mut previous: Vec<Vec<u8>> = Vec::with_capacity(writes.len());
    for write in writes {
        let current = match session
            .process()
            .read_absolute(write.address, write.bytes.len())
        {
            Ok(current) => current,
            Err(error) => {
                return refuse(
                    stopped,
                    HostError::Proc(format!(
                        "cannot read {:#x}+{} in pid {pid} before patching: {error}",
                        write.address,
                        write.bytes.len()
                    )),
                );
            }
        };
        // mutate: M1 (the expected bytes are not compared).
        if let Some(expected) = &write.expect {
            if &current != expected {
                return refuse(
                    stopped,
                    HostError::Proc(format!(
                    "bytes at {:#x} are {current:02x?}, expected {expected:02x?}; nothing written",
                    write.address
                )),
                );
            }
        }
        previous.push(current);
    }
    let mut applied: Vec<AppliedWrite> = Vec::with_capacity(writes.len());
    for (write, before) in writes.iter().zip(&previous) {
        if let Err(error) = session.write_bytes(write.address, &write.bytes) {
            // The failed write may have landed page by page: read its range back,
            // restore whatever landed, then the earlier writes; every restore is attempted.
            let rollback = rollback(
                session,
                applied.iter().map(|w| (w.address, w.previous.as_slice())),
                Some((write.address, before)),
            );
            return refuse(
                stopped,
                HostError::Proc(format!(
                    "write {:#x}+{} in pid {pid} failed after {} write(s): {error}{}",
                    write.address,
                    write.bytes.len(),
                    applied.len(),
                    rollback_note(&rollback)
                )),
            );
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
            let rollback = rollback(
                session,
                applied.iter().map(|w| (w.address, w.previous.as_slice())),
                None,
            );
            return refuse(
                stopped,
                HostError::Proc(format!(
                    "read-back of {:#x}+{} in pid {pid} did not return the written bytes{}",
                    write.address,
                    write.bytes.len(),
                    rollback_note(&rollback)
                )),
            );
        }
    }
    stopped.release().map_err(|error| {
        HostError::Proc(format!(
            "patch applied but releasing pid {pid} failed: {error} (they may still be traced)"
        ))
    })?;
    Ok(PatchReport {
        pid,
        threads,
        applied,
    })
}

/// 拒绝 / 失败出口：放开线程再报原因；放开失败时两个原因一起报。
fn refuse(stopped: Stopped, refusal: HostError) -> Result<PatchReport, HostError> {
    match stopped.release() {
        Ok(()) => Err(refusal),
        Err(release) => Err(HostError::Proc(format!(
            "{refusal}; then releasing the threads failed: {release} (they may still be traced)"
        ))),
    }
}

/// 回滚结果：每笔都试过；列出回滚失败的（地址, 错误）。
type Rollback = Vec<(u64, HostError)>;

/// 把已落地的写入按原值逆序写回，逐笔做完。`partial` 是刚失败的那笔（可能跨页落了一半）：
/// 先读回，确实没变才跳过；读不回（后半页未映射）也算落了、照样尽力写回——对本来就写不进的区域
/// 多出一个失败条目，比留半页改写好。
fn rollback<'a>(
    session: &Session,
    applied: impl DoubleEndedIterator<Item = (u64, &'a [u8])>,
    partial: Option<(u64, &Vec<u8>)>,
) -> Rollback {
    // mutate: M3 (a failed later write leaves the earlier ones in place).
    let mut failures = Vec::new();
    let mut restore = |address: u64, previous: &[u8]| {
        if let Err(error) = session.write_bytes(address, previous) {
            failures.push((address, error));
        }
    };
    for (address, previous) in applied.rev() {
        restore(address, previous);
    }
    if let Some((address, before)) = partial {
        // Read the failed range back; restore unless it certainly did not land.
        // An unreadable range (an unmapped tail page) may still hold a landed
        // prefix, so that counts as landed and the restore is attempted.
        let unchanged = session
            .process()
            .read_absolute(address, before.len())
            .is_ok_and(|now| now == before[..]);
        if !unchanged {
            restore(address, before);
        }
    }
    failures
}

fn rollback_note(rollback: &Rollback) -> String {
    if rollback.is_empty() {
        "; earlier writes rolled back".to_string()
    } else {
        format!(
            "; rolling back failed too: {}",
            rollback
                .iter()
                .map(|(address, error)| format!("{address:#x}: {error}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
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

    /// 起一个把地址逐行打到 stdout 的靶子，读回前 `count` 行；读完删掉靶子目录（映像已映射）。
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
        crate::test_support::patch_flag_path()
    }

    fn spin_target() -> Option<std::path::PathBuf> {
        crate::test_support::patch_spin_path()
    }

    /// 停全线程把轮询靶的标志从 0 写成 1，回读相等、放开后靶子自己退出 7；报告记下原字节 0 与停住的线程。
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

    /// 空写入表与空字节都在停机前按名拒（对自己开写会话即可，不需要靶子）。
    #[test]
    fn empty_writes_are_refused_before_anything_is_stopped() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::with_write(process).expect("a write session on self");
        let error = patch_stopped(&session, &[]).expect_err("no writes");
        assert!(error.to_string().contains("at least one write"), "{error}");
        let error = patch_stopped(&session, &[patch(0x1000, &[], None)]).expect_err("no bytes");
        assert!(error.to_string().contains("has no bytes"), "{error}");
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

    /// 自旋靶：等到 rip 落进自旋函数，再对准它。
    fn spinning_rip(session: &Session, entry: u64) -> u64 {
        for _ in 0..100 {
            let rip = {
                let stopped = Stopped::seize(session.process().pid()).expect("seize the spinner");
                let rip = stopped.rip(stopped.threads()[0]).expect("rip");
                stopped.release().expect("release");
                rip
            };
            if (entry..entry + 64).contains(&rip) {
                return rip;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the spinner never entered its loop");
    }

    /// 自旋靶：rip 前一个字节（区间 [rip-1, rip)）不与继续执行窗口重叠、放行；rip 自己被写、或它在
    /// 第二处写入里被写，都拒绝、字节不变、靶子放开后仍活着。
    ///
    /// mutate: M2 (a thread that would resume inside a write range is not refused).
    #[test]
    fn a_thread_resuming_inside_the_range_refuses_the_patch() {
        let Some(path) = spin_target() else {
            eprintln!("skip: no cc to build the patch spin target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 1);
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        let rip = spinning_rip(&session, addresses[0]);
        let here = session
            .process()
            .read_absolute(rip, 1)
            .expect("the spinning byte");
        // The byte before rip is outside the resume window: a same-byte write there is allowed.
        let before = session
            .process()
            .read_absolute(rip - 1, 1)
            .expect("the byte before the spinning byte");
        patch_stopped(&session, &[patch(rip - 1, &[before[0]], Some(&before))])
            .expect("the byte before rip is outside the window");
        let error = patch_stopped(&session, &[patch(rip, &[here[0] ^ 0xff], Some(&here))])
            .expect_err("refused");
        assert!(error.to_string().contains("would resume inside"), "{error}");
        // Every write is checked, not only the first: a harmless no-op first, rip second.
        let error = patch_stopped(
            &session,
            &[
                patch(
                    rip + 2,
                    &[session.process().read_absolute(rip + 2, 1).unwrap()[0]],
                    None,
                ),
                patch(rip, &[here[0] ^ 0xff], Some(&here)),
            ],
        )
        .expect_err("refused");
        assert!(error.to_string().contains("would resume inside"), "{error}");
        assert_eq!(
            session.process().read_absolute(rip, 1).unwrap(),
            here,
            "the byte under rip is untouched"
        );
        assert!(child.0.try_wait().unwrap().is_none(), "the spinner runs on");
    }

    /// 轮询靶睡在 `usleep` 的系统调用里：停住时 rip 记在 `syscall` 之后，放开时内核倒退 2 字节回到
    /// `syscall` 本身——写入窗口盖住 [rip-2, rip+1) 必须拒绝。停住时线程也可能恰在两次 `usleep`
    /// 之间的用户态（窗口只有 rip 那条指令），所以用**同字节**的无操作写反复试，直到在系统调用里被拒；
    /// 等不到就按名跳过。
    #[test]
    fn a_thread_stopped_in_a_syscall_refuses_a_patch_over_its_syscall_instruction() {
        let Some(path) = flag_target() else {
            eprintln!("skip: no cc to build the patch flag target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 2);
        let flag = addresses[0];
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        let mut refused = None;
        for _ in 0..50 {
            let (from, rip) = {
                let stopped = Stopped::seize(session.process().pid()).expect("seize the sleeper");
                let window = stopped.resume_window(stopped.threads()[0]).expect("window");
                stopped.release().expect("release");
                window
            };
            if rip - from != 2 {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            let here = session
                .process()
                .read_absolute(from, 2)
                .expect("the syscall bytes");
            assert_eq!(here, vec![0x0f, 0x05], "rip-2 is the syscall instruction");
            // A same-byte write: landing it changes nothing, so a user-space window
            // between two usleep calls is harmless; the refusal is what we pin.
            if let Err(error) = patch_stopped(&session, &[patch(from, &here, Some(&here))]) {
                assert!(error.to_string().contains("would resume inside"), "{error}");
                assert_eq!(
                    session.process().read_absolute(from, 2).unwrap(),
                    here,
                    "the syscall instruction is untouched"
                );
                refused = Some(from);
                break;
            }
        }
        let Some(_from) = refused else {
            eprintln!("skip: the sleeper was never refused inside its syscall");
            return;
        };
        assert!(child.0.try_wait().unwrap().is_none(), "the sleeper runs on");
        patch_stopped(&session, &[patch(flag, &[1], Some(&[0]))]).expect("the flag");
        assert_eq!(child.0.wait().unwrap().code(), Some(7));
    }

    /// 自旋靶的 `jmp` 是两字节：窗口盖到 `rip + 2`，写 `[rip+1, rip+2)`（指令后半）也拒。
    #[test]
    fn the_resume_window_covers_the_whole_instruction_at_rip() {
        let Some(path) = spin_target() else {
            eprintln!("skip: no cc to build the patch spin target");
            return;
        };
        let (mut child, addresses) = spawn_addresses(&path, 1);
        let process = TargetProcess::open(child.0.id() as i32).expect("open the target");
        let session = Session::with_write(process).expect("a write session");
        let rip = spinning_rip(&session, addresses[0]);
        let code = session.process().read_absolute(rip, 2).expect("the loop");
        assert_eq!(code, vec![0xeb, 0xfe], "the loop is jmp -2");
        let back = code[1];
        let error = patch_stopped(&session, &[patch(rip + 1, &[back ^ 0x01], Some(&[back]))])
            .expect_err("the back half of the instruction");
        assert!(error.to_string().contains("would resume inside"), "{error}");
        assert_eq!(
            session.process().read_absolute(rip, 2).unwrap(),
            code,
            "the instruction is untouched"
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
