//! P4 trace 车道：ptrace 软件断点（INT3）。
//!
//! 形态：附加目标 → 在指定地址下 `0xCC` → 持续运行捕获命中（恢复原字节 → 单步执行
//! 原指令 → 重新装回 INT3 → 继续）→ 到时卸下全部断点并分离。这是「谁在执行这个地址」
//! 的最小真实现，不是采样近似。
//!
//! 进程格式无关：ptrace 作用在 Linux 进程上，ELF 与 wine 宿主 PE 一视同仁。
//!
//! 安全性：本模块是 kotama 中第一个 `unsafe` 密集区（ptrace 是 C ABI）。约束：
//! - 只对自己的会话 pid 发 ptrace 请求，参数由 [`TraceSession`] 的状态派生；
//! - `PTRACE_PEEKDATA` 的 -1/errno 歧义按 man 语义处理（调用前后清 errno 再比对）；
//! - 失败按类型分（`AttachError` / `RunError` / `DetachError`；内部 helper 仍 `HostError`），不 panic 跨 FFI；
//! - 会话 Drop 保证分离（尽力而为；目标已死时分离失败按静默处理）。

#![allow(unsafe_code)] // ptrace C ABI；安全性论据见模块文档。

use std::collections::BTreeMap;

use crate::HostError;

use crate::DetachError;

/// 一个已装载的断点（地址 + 被替换出的原字节）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Breakpoint {
    /// 断点地址（任意对齐；INT3 写在字节粒度上）。
    address: u64,
    /// 原字节（恢复用）。
    original: u8,
}

use crate::HitReport;
/// ptrace 会话：附加 → 下断点 → 跑 → 分离。
pub struct TraceSession {
    pid: i32,
    breakpoints: BTreeMap<u64, Breakpoint>,
}

/// 目标进程的线程数（`/proc/<pid>/task` 的条目数）。
///
/// # Errors
/// 任务表读不到（进程不存在、无权）。
pub fn thread_count(pid: i32) -> Result<usize, HostError> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|entries| entries.count())
        .map_err(|error| HostError::Proc(format!("pid {pid} task list: {error}")))
}

/// 收停失败（[`TraceSession::hold_with_sigstop`]）的两种。
enum HoldFailure {
    /// 目标已经退出（或已经 wait 不到它）：没有字节要恢复，命中照常返回。
    Gone,
    /// 目标还在，但没能把它停住——断点字节可能仍是 `0xCC`，而跑着的 tracee
    /// 对 POKE 答 ESRCH，恢复不了。这是必须说出去的事。文案**无地址**（io 错误
    /// 与固定句），可直接上线。
    Stuck(String),
    /// 收停路上处理 SIGTRAP 时 peek/poke 失败：OS 文案可能带地址，走 `Host` 折叠。
    Trap(HostError),
}

/// `attach` 的失败：多线程按名拒（无地址）vs host 错误。
#[derive(Debug)]
pub enum AttachError {
    /// 多线程目标（带线程数）：车道只附加主线程。
    MultiThreaded(usize),
    /// 附加失败（权限 / 进程不存在 / 已被别的 tracer 持有）。
    Host(HostError),
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MultiThreaded(threads) => write!(
                f,
                "trace attaches the main thread only; this target has {threads} threads"
            ),
            Self::Host(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AttachError {}

/// `run` 的失败：按名、无地址的「停不下来」（可上线）vs 其它 host 错误。
#[derive(Debug)]
pub enum RunError {
    /// 目标还在，但没能停住——断点字节可能仍带 `0xCC`（文案无地址）。
    Stuck(String),
    /// 其它 host 错误（OS 文案，可能带地址）。
    Host(HostError),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stuck(reason) => f.write_str(reason),
            Self::Host(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RunError {}

impl TraceSession {
    /// 附加到目标进程（`PTRACE_ATTACH` + 等待就位）。
    ///
    /// **只附加主线程**：`PTRACE_ATTACH` 不带 `PTRACE_O_TRACECLONE`，别的线程
    /// 照常跑；worker 线程执行到断点会收到 SIGTRAP 而无人接——目标被杀。
    /// 所以多线程目标在 attach 之前就按名拒掉（这一步放在 `attach` 里，
    /// 而不是只在某个调用方，CLI 与测试也走同一道门）。
    ///
    /// # Errors
    /// 附加失败（权限 / 进程不存在 / 已被别的 tracer 持有）；多线程目标。
    pub fn attach(pid: i32) -> Result<Self, AttachError> {
        let threads = thread_count(pid).map_err(AttachError::Host)?;
        if threads > 1 {
            return Err(AttachError::MultiThreaded(threads));
        }
        let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0) };
        if rc == -1 {
            return Err(AttachError::Host(HostError::Process(format!(
                "PTRACE_ATTACH {pid}: {}",
                std::io::Error::last_os_error()
            ))));
        }
        let mut status = 0;
        if unsafe { libc::waitpid(pid, &mut status, 0) } == -1 {
            return Err(AttachError::Host(HostError::Process(format!(
                "waitpid after attach: {}",
                std::io::Error::last_os_error()
            ))));
        }
        Ok(Self {
            pid,
            breakpoints: BTreeMap::new(),
        })
    }

    /// 目标 PID。
    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    /// 在某地址装载断点（读所在 8 字节字 → 低 8 位替换为 `0xCC` → 写回）。
    ///
    /// # Errors
    /// peek/poke 失败（地址未映射）。
    pub fn set_breakpoint(&mut self, address: u64) -> Result<(), HostError> {
        if self.breakpoints.contains_key(&address) {
            return Ok(());
        }
        let aligned = address & !7;
        let offset = (address & 7) as usize;
        let word = peek_word(self.pid, aligned)?;
        let original = ((word as u64) >> (8 * offset)) as u8;
        let patched = ((word as u64) & !(0xffu64 << (8 * offset))) | (0xccu64 << (8 * offset));
        poke_word(self.pid, aligned, patched as libc::c_long)?;
        self.breakpoints
            .insert(address, Breakpoint { address, original });
        Ok(())
    }

    /// 持续运行 `duration`，收集断点命中。
    ///
    /// 事件循环：`waitpid(WNOHANG)` 轮询（2ms 间隔）+ 到时退出；SIGTRAP 时按
    /// RIP−1 定位断点 → 恢复原字节 → 单步 → 重装 INT3 → 继续；其他信号按原信号转发。
    ///
    /// # Errors
    /// 目标死亡前未产生任何事件不算错误（返回已收集的命中）；目标在 `run`
    /// 期间退出也是 `Ok(hits)`。**目标还活着却停不下来**（`hold_with_sigstop`
    /// 给 `Stuck`）是错误——断点字节可能仍是 `0xCC`，而跑着的 tracee 对
    /// POKE 答 ESRCH，恢复不了。
    pub fn run(&mut self, duration: std::time::Duration) -> Result<Vec<HitReport>, RunError> {
        let mut hits: BTreeMap<u64, u64> = BTreeMap::new();
        let deadline = std::time::Instant::now() + duration;
        // 先继续运行（附加后目标停在就位点）。
        self.continue_all(0).map_err(RunError::Host)?;
        while std::time::Instant::now() < deadline {
            let mut status = 0;
            let rc = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if rc == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
                continue;
            }
            if rc == -1 {
                // 目标不在了：收工返回已收集的命中。
                break;
            }
            if libc::WIFSTOPPED(status) {
                let signal = libc::WSTOPSIG(status);
                if signal == libc::SIGTRAP {
                    if let Some(report) = self.handle_trap(&mut hits).map_err(RunError::Host)? {
                        let _ = report;
                    }
                    continue;
                }
                // 非断点信号：原样转发，保持目标语义。
                self.continue_all(signal).map_err(RunError::Host)?;
            } else if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                break;
            }
        }
        // 收停：ptrace 的 DETACH / POKE 要求 tracee 处于停止态；run 结束时它可能在跑
        // 或停在未处理的 trap 上。标准套路：注入 SIGSTOP → 收停（路上把残留 trap
        // 处理掉）→ 之后 detach 才合法（e2e 实踩：目标最后停挂在 SIGTRAP 上）。
        match self.hold_with_sigstop(&mut hits) {
            Ok(()) | Err(HoldFailure::Gone) => Ok(collect(hits)),
            // The target is still there but would not be put into a stop: the
            // breakpoint bytes may still be 0xCC, and a running tracee answers
            // ESRCH to a poke, so they cannot be put back from here. Say so
            // instead of answering Ok with the hits.
            Err(HoldFailure::Stuck(why)) => Err(RunError::Stuck(format!(
                "could not put the target into a stop to restore breakpoints; \
                 breakpoint bytes may still be armed: {why}"
            ))),
            Err(HoldFailure::Trap(error)) => Err(RunError::Host(error)),
        }
    }

    /// 注入 SIGSTOP 并等待收停；路上的 SIGTRAP 按断点往返处理。
    fn hold_with_sigstop(&mut self, hits: &mut BTreeMap<u64, u64>) -> Result<(), HoldFailure> {
        for _ in 0..32 {
            let rc = unsafe { libc::kill(self.pid, libc::SIGSTOP) };
            if rc == -1 {
                let error = std::io::Error::last_os_error();
                return Err(if error.raw_os_error() == Some(libc::ESRCH) {
                    HoldFailure::Gone
                } else {
                    HoldFailure::Stuck(format!("kill SIGSTOP: {error}"))
                });
            }
            let mut status = 0;
            if unsafe { libc::waitpid(self.pid, &mut status, 0) } == -1 {
                let error = std::io::Error::last_os_error();
                // ECHILD: the tracee is not ours to wait for any more - it
                // has exited (or was already reaped), the same as an exit.
                return Err(if error.raw_os_error() == Some(libc::ECHILD) {
                    HoldFailure::Gone
                } else {
                    HoldFailure::Stuck(format!("waitpid for SIGSTOP: {error}"))
                });
            }
            if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP {
                return Ok(());
            }
            if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP {
                self.handle_trap(hits).map_err(HoldFailure::Trap)?;
                continue;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return Err(HoldFailure::Gone);
            }
        }
        Err(HoldFailure::Stuck("could not reach a SIGSTOP hold".into()))
    }

    /// 处理一次 SIGTRAP：断点往返（恢复 → 单步 → 重装）。
    fn handle_trap(&mut self, hits: &mut BTreeMap<u64, u64>) -> Result<Option<u64>, HostError> {
        let rip = get_regs_rip(self.pid)?;
        // INT3 执行后 RIP 指向下一条；断点地址 = RIP − 1。
        let address = rip.wrapping_sub(1);
        let Some(breakpoint) = self.breakpoints.get(&address).copied() else {
            // 不是我们的断点（别的 SIGTRAP 源）：当普通信号继续。
            self.continue_all(libc::SIGTRAP)?;
            return Ok(None);
        };
        *hits.entry(address).or_insert(0) += 1;
        // 恢复原字节。
        let aligned = address & !7;
        let offset = (address & 7) as usize;
        let word = peek_word(self.pid, aligned)? as u64;
        let restored =
            (word & !(0xffu64 << (8 * offset))) | (u64::from(breakpoint.original) << (8 * offset));
        poke_word(self.pid, aligned, restored as libc::c_long)?;
        // 回退 RIP 到断点地址并单步执行原指令。
        set_regs_rip(self.pid, address)?;
        let step = unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, self.pid, 0, 0) };
        if step == -1 {
            return Err(HostError::Proc(format!(
                "PTRACE_SINGLESTEP: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut status = 0;
        if unsafe { libc::waitpid(self.pid, &mut status, 0) } == -1 {
            return Err(HostError::Proc("waitpid after single-step failed".into()));
        }
        // 重新装回 INT3 并继续。
        let word = peek_word(self.pid, aligned)? as u64;
        let patched = (word & !(0xffu64 << (8 * offset))) | (0xccu64 << (8 * offset));
        poke_word(self.pid, aligned, patched as libc::c_long)?;
        self.continue_all(0)?;
        Ok(Some(address))
    }

    fn continue_all(&self, signal: i32) -> Result<(), HostError> {
        let rc = unsafe { libc::ptrace(libc::PTRACE_CONT, self.pid, 0, signal) };
        if rc == -1 {
            return Err(HostError::Proc(format!(
                "PTRACE_CONT: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// 分离：恢复全部原字节后 `PTRACE_DETACH`。目标已死时静默。
    ///
    /// # Errors
    /// 恢复或分离失败（目标存活时的失败才是错误）。
    pub fn detach(mut self) -> Result<(), DetachError> {
        // The restore wording carries absolute addresses (dropped, never on the wire);
        // what leaves this function is only which half failed and the OS's kind.
        let restore = self.restore_all().err();
        let rc = unsafe { libc::ptrace(libc::PTRACE_DETACH, self.pid, 0, 0) };
        if rc == -1 {
            let error = std::io::Error::last_os_error();
            // ESRCH：目标已退出，或者还活着但在跑（run() 收停失败时报 Err，
            // 调用方仍可能接着 detach，trace_module 就无条件这么做）。两种都
            // 无字节可恢复，静默成功；后者带着 0xCC 继续跑——调用方已从 run
            // 的 Err 里听到了。
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(DetachError {
                    restore_failed: restore.is_some(),
                    detach_refused: true,
                    os: Some(error.kind()),
                });
            }
        }
        match restore {
            Some(_) => Err(DetachError {
                restore_failed: true,
                detach_refused: false,
                os: None,
            }),
            None => Ok(()),
        }
    }

    fn restore_all(&mut self) -> Result<(), HostError> {
        let addresses: Vec<u64> = self.breakpoints.keys().copied().collect();
        // The first failure that is not "the target is gone" is the answer,
        // but every breakpoint is still tried: giving up at the first one
        // would leave the rest with 0xCC in them for no reason. ESRCH on an
        // address is taken as nothing to restore, which is what it means for an
        // exited target. A live target that is running rather than stopped also
        // answers ESRCH - the kernel refuses a peek at a tracee that is not in
        // ptrace-stop - and the two cannot be told apart here. run() reports
        // that case as an error, but the caller may still go on to detach it
        // (`trace_module` does), so this path does see the live case: the bytes
        // stay armed, PTRACE_DETACH answers ESRCH too and is taken as a quiet
        // exit. The caller was told by run(); nothing more can be done here.
        let mut failure: Option<HostError> = None;
        for address in addresses {
            let Some(breakpoint) = self.breakpoints.get(&address).copied() else {
                continue;
            };
            let aligned = address & !7;
            let offset = (address & 7) as usize;
            unsafe {
                *libc::__errno_location() = 0;
            }
            let word = match peek_word(self.pid, aligned) {
                Ok(word) => word,
                Err(error) => {
                    if Self::errno_is_esrch() {
                        continue;
                    }
                    failure = failure.or_else(|| {
                        Some(HostError::Proc(format!("restore {address:#x}: {error}")))
                    });
                    continue;
                }
            };
            let restored = (word as u64 & !(0xffu64 << (8 * offset)))
                | (u64::from(breakpoint.original) << (8 * offset));
            unsafe {
                *libc::__errno_location() = 0;
            }
            if poke_word(self.pid, aligned, restored as libc::c_long).is_err() {
                if Self::errno_is_esrch() {
                    continue;
                }
                failure = failure.or_else(|| {
                    Some(HostError::Proc(format!(
                        "restore {address:#x}: poke refused"
                    )))
                });
                continue;
            }
            // A restored breakpoint leaves the table. One that could not be
            // stays as a record of what is still armed; nothing comes back for
            // it, since detach consumes the session and the drop only ever sees
            // ESRCH.
            self.breakpoints.remove(&address);
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl TraceSession {
    /// 上一次 ptrace 调用的 errno 是不是 ESRCH。目标已退出时是它；目标活着
    /// 但没停住时也是它——调用方自己知道是哪一种。
    fn errno_is_esrch() -> bool {
        unsafe { *libc::__errno_location() == libc::ESRCH }
    }
}

impl TraceSession {}

impl Drop for TraceSession {
    fn drop(&mut self) {
        // 尽力而为的恢复 + 分离；错误吞掉（Drop 不能 panic）。
        let _ = self.restore_all();
        unsafe {
            let _ = libc::ptrace(libc::PTRACE_DETACH, self.pid, 0, 0);
        }
    }
}

/// `PTRACE_PEEKDATA`：读一个机器字（-1/errno 歧义按 man 语义处理）。
fn collect(hits: BTreeMap<u64, u64>) -> Vec<HitReport> {
    hits.into_iter()
        .map(|(address, hits)| HitReport { address, hits })
        .collect()
}

fn peek_word(pid: i32, address: u64) -> Result<libc::c_long, HostError> {
    unsafe {
        // man 语义：PEEK 的 -1 是合法数据；先清 errno 再判变化。
        *libc::__errno_location() = 0;
        let word = libc::ptrace(libc::PTRACE_PEEKDATA, pid, address as *mut libc::c_void, 0);
        let errno = *libc::__errno_location();
        if word == -1 && errno != 0 {
            return Err(HostError::Proc(format!(
                "PEEKDATA {address:#x}: {}",
                std::io::Error::from_raw_os_error(errno)
            )));
        }
        Ok(word)
    }
}

/// `PTRACE_POKEDATA`：写一个机器字。
fn poke_word(pid: i32, address: u64, word: libc::c_long) -> Result<(), HostError> {
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_POKEDATA,
            pid,
            address as *mut libc::c_void,
            word as *mut libc::c_void,
        )
    };
    if rc == -1 {
        return Err(HostError::Proc(format!(
            "POKEDATA {address:#x}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// `PTRACE_GETREGS` 取 RIP。
fn get_regs_rip(pid: i32) -> Result<u64, HostError> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) };
    if rc == -1 {
        return Err(HostError::Proc(format!(
            "GETREGS: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(regs.rip)
}

/// `PTRACE_SETREGS` 回退 RIP。
fn set_regs_rip(pid: i32, rip: u64) -> Result<(), HostError> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) };
    if rc == -1 {
        return Err(HostError::Proc(format!(
            "GETREGS: {}",
            std::io::Error::last_os_error()
        )));
    }
    regs.rip = rip;
    let rc = unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid, 0, &regs) };
    if rc == -1 {
        return Err(HostError::Proc(format!(
            "SETREGS: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 非 ESRCH 的恢复失败被报出来、带地址，且不放弃后面的断点。
    /// 夹具直接往私有表里塞两个未映射地址：peek 得到 EIO，不是 ESRCH。
    /// 同一个表里另有一个真断点——它必须照样被恢复（字节回到原样）。
    /// 报的是**第一个**失败的地址（BTreeMap 升序），后面的失败不覆盖它。
    ///
    /// mutate: continue-past-failure, last-failure-wins (both keep the tests green before this one).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_restore_failure_is_reported_and_the_rest_are_still_tried() {
        fn byte_at(pid: i32, address: u64) -> u8 {
            let word = peek_word(pid, address & !7).expect("peek") as u64;
            (word >> (8 * (address & 7))) as u8
        }
        let mut spawned = crate::test_support::spawned_after_exec("/bin/sleep");
        let pid = spawned.1;
        let mut trace = TraceSession::attach(pid).expect("attach");
        // A real breakpoint on a mapped byte.
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("maps");
        let mapped = maps
            .lines()
            .next()
            .and_then(|line| line.split('-').next())
            .and_then(|start| u64::from_str_radix(start, 16).ok())
            .expect("a mapping start");
        trace.set_breakpoint(mapped).expect("set the real one");
        let armed = byte_at(pid, mapped);
        assert_eq!(armed, 0xcc, "the real breakpoint is armed");
        // Two ghosts at addresses no mapping covers; both below the real one
        // in BTreeMap order, so both fail before it.
        for ghost in [0x10_u64, 0x20] {
            trace.breakpoints.insert(
                ghost,
                Breakpoint {
                    address: ghost,
                    original: 0x90,
                },
            );
        }
        let restored = trace.restore_all();
        let text = restored
            .expect_err("the ghosts cannot be restored")
            .to_string();
        assert!(
            text.contains("restore 0x10") && !text.contains("0x20"),
            "the first failure is the answer and later ones do not replace it: {text}"
        );
        // The real one was still restored, despite the ghosts coming first.
        let after = byte_at(pid, mapped);
        assert_ne!(after, 0xcc, "the real breakpoint byte is back: {after:#x}");
        // And it left the table; only the ghosts stay.
        let mut left = trace.breakpoints.keys().copied().collect::<Vec<_>>();
        left.sort();
        assert_eq!(left, vec![0x10, 0x20]);
        trace.breakpoints.clear();
        trace.detach().expect("detach");
        let _ = spawned.0.kill();
        let _ = spawned.0.wait();
    }
    /// 目标在 run 之前死了：detach 是静默成功（ESRCH 不是恢复失败）。
    #[cfg(target_os = "linux")]
    #[test]
    fn detach_after_the_target_died_is_quietly_ok() {
        let mut spawned = crate::test_support::spawned_after_exec("/bin/sleep");
        let pid = spawned.1;
        let mut trace = TraceSession::attach(pid).expect("attach");
        // Any mapped address: the first line of maps.
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("maps");
        let first = maps
            .lines()
            .next()
            .and_then(|line| line.split('-').next())
            .and_then(|start| u64::from_str_radix(start, 16).ok())
            .expect("a mapping start");
        trace.set_breakpoint(first).expect("set");
        let _ = spawned.0.kill();
        let _ = spawned.0.wait();
        // The breakpoint is still in the table; the target is gone.
        let detached = trace.detach();
        assert!(
            detached.is_ok(),
            "a dead target is not a restore failure: {detached:?}"
        );
    }
    /// 非子进程目标（CLI `live trace` / MCP 的常态）在 trace 期间退出：`run`
    /// 报 `Ok(hits)`，不是「停不下来」的错。目标没了的一侧是 `HoldFailure::Gone`
    /// （kill 的 ESRCH / waitpid 的 ECHILD / WIFEXITED），不是 `kill(pid, 0)`
    /// 的 alive 判断——僵尸对 kill 答 0。
    ///
    /// mutate: gone-is-stuck (ECHILD → Stuck).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_non_child_target_that_exits_mid_trace_answers_ok() {
        use std::io::BufRead as _;
        // `sleep 1` is a grandchild of this test: not ours to wait for, so
        // when it exits nothing here reaps it and /proc still lists it.
        let mut shell = std::process::Command::new("sh")
            .arg("-c")
            .arg("sleep 1 & echo $!; sleep 3")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sh");
        let mut line = String::new();
        std::io::BufReader::new(shell.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("read the grandchild pid");
        let pid: i32 = line.trim().parse().expect("pid");
        let mut trace = TraceSession::attach(pid).expect("attach the grandchild");
        // It exits after ~1 s; run watches for 2.5 s.
        let hits = trace
            .run(std::time::Duration::from_millis(2500))
            .expect("an exited target is not a hold failure");
        assert!(hits.is_empty(), "nothing runs the breakpoint: {hits:?}");
        let _ = trace.detach();
        let _ = shell.kill();
        let _ = shell.wait();
    }

    /// 数不出线程时是错误，不是「当作一个线程」。
    #[cfg(target_os = "linux")]
    #[test]
    fn thread_count_of_a_missing_pid_is_an_error() {
        assert!(thread_count(i32::MAX).is_err());
    }

    /// 活体 trace e2e（宿主机 + `KOTAMA_LIVE_E2E=1`）：ELF spin(-O0) 的 `tick`
    /// 每秒执行 10 次——断点 3 秒应命中 ≥ 15 次，且分离后目标继续活到自然退出。
    #[test]
    fn live_e2e_breakpoint_counts_tick_hits() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-linux-gnu/-O0/spin");
        if !fixture.exists() {
            panic!("fixture missing: run tools/build_fixtures.py first");
        }
        let fixture = fixture.canonicalize().expect("canonicalize fixture");
        let data = std::fs::read(&fixture).unwrap();
        let module = kotama_image::LoadedModule::parse(&data).unwrap();
        let functions = kotama_scan::discover(&module);
        let tick = functions
            .iter()
            .find(|f| f.name.as_deref() == Some("tick"))
            .expect("tick symbol present at -O0");
        // 绝对地址：非 PIE ELF 的 symtab 值已是绝对地址；PIE（zig 默认 ET_DYN）运行时
        // 基址由装载器定——我们用自己的 image_base 口径（最小 LOAD vaddr）换算：
        // 绝对 = 进程基址 + (symtab_addr - image_base)。这里直接用子进程的 /proc/maps
        // 找基址（第一个可执行映射的文件偏移 0 页）。
        let mut child = std::process::Command::new(&fixture)
            .arg("8")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn spin");
        let pid = child.id() as i32;
        std::thread::sleep(std::time::Duration::from_millis(700));

        // 映像基址 = 与目标二进制同路径的映射的最小起始（r-x 段的 file-offset 非 0，
        // 早期「exec+offset==0」的判法会选错映射——PEEKDATA EIO 实抓）。
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        let load_base = crate::parse_maps(&maps)
            .iter()
            .filter(|entry| entry.path == fixture.to_string_lossy())
            .map(|entry| entry.start)
            .min()
            .expect("image base mapping");
        let absolute = load_base + tick.rva;

        let mut session = TraceSession::attach(pid).expect("attach");
        session.set_breakpoint(absolute).expect("set breakpoint");
        let reports = session.run(std::time::Duration::from_secs(3)).expect("run");
        session.detach().expect("detach");

        assert!(!reports.is_empty(), "no hits recorded");
        assert!(reports[0].hits >= 15, "hits: {reports:?}");
        // 分离后目标应活着自然退出（退出码 0）。
        let status = child.wait().expect("wait");
        assert!(status.success(), "target died or misbehaved: {status}");
    }
}
