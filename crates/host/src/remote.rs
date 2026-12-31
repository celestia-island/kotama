//! Linux 远程调用原语（B 路线 B2，2026-12-31）：停住目标的**全部**线程，在选定的
//! 一条线程上以它自己的栈调用一个函数，读回返回值，再把一切放回去。
//!
//! 口径：
//! - **同 uid 才动**：`seize` 先核 `/proc/<pid>` 的属主等于本进程 uid，跨用户按名拒；
//!   `PTRACE_SEIZE` 被拒（Yama `ptrace_scope`、非 dumpable、容器 seccomp）同样按名拒，
//!   不提权、不绕。
//! - **`PTRACE_SEIZE` 而不是 `PTRACE_ATTACH`**：attach 会发 SIGSTOP 且不能中断正在跑的
//!   线程；seize 不打断、`PTRACE_INTERRUPT` 随时可停，失败清理（Drop）只做 detach。
//! - **调用在目标自己的栈上**：返回地址写成一个不可映射的哨兵地址（`1`），函数返回
//!   时在那里取到 SIGSEGV——这就是「调用结束」的信号；参数走寄存器（SysV：rdi/rsi/rdx/
//!   rcx/r8/r9），需要落地的字节（如路径串）写在返回地址之下的 scratch 区。线程停着，
//!   这段红区以下的栈没人用；调用完寄存器原样放回，哨兵 SIGSEGV 被吞掉不下发。
//! - **超时**：到期 `PTRACE_INTERRUPT` 把线程停住再放回寄存器；目标进程本身不受影响。
//! - **tracer 线程归属**：内核只认 seize 的那条线程发来的 ptrace 请求与 `waitpid`——`call` /
//!   `release` 必须与 `seize` 在同一线程上调用（在别的线程上会按 ESRCH 拒，实测）。
//!
//! 与 Windows 侧 `inject.rs`（`CreateRemoteThread`）同属「宿主在目标里执行一段代码」的
//! 原语，但 Linux 侧复用被停住的线程而不是造新线程——目标线程数不变。

#![allow(unsafe_code)] // ptrace 是 C ABI；逐处 SAFETY 注。

#[cfg(target_arch = "x86_64")]
mod imp {
    use std::time::{Duration, Instant};

    use crate::HostError;

    /// 返回哨兵：不可映射的地址，函数返回时在那里触发 SIGSEGV。
    const SENTINEL: u64 = 1;
    /// 调用帧在原 rsp 之下留出的栈区大小（返回地址 8 字节 + scratch 等）。
    const FRAME: u64 = 0x800;
    /// 等待线程停住的轮询间隔。
    const POLL: Duration = Duration::from_millis(2);

    /// 一条被 seize 的线程。
    struct Seized {
        tid: i32,
    }

    /// 目标被停住期间的句柄：drop 时对全部线程 `PTRACE_DETACH`。
    pub struct Stopped {
        pid: i32,
        threads: Vec<Seized>,
        released: bool,
    }

    /// 同 uid 门：`/proc/<pid>` 的属主必须等于本进程 uid。
    ///
    /// mutate: M1 (the owner check is dropped: a cross-user target gets seized).
    fn same_owner(target_uid: u32, own_uid: u32) -> bool {
        target_uid == own_uid
    }

    /// 目标的全部线程 tid（`/proc/<pid>/task`），升序。
    fn thread_ids(pid: i32) -> Result<Vec<i32>, HostError> {
        let dir = format!("/proc/{pid}/task");
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            HostError::Inject(format!("pid {pid}: read {dir}: {e} (no such process?)"))
        })?;
        let mut tids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| HostError::Inject(format!("read {dir}: {e}")))?;
            if let Some(tid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            {
                tids.push(tid);
            }
        }
        if tids.is_empty() {
            return Err(HostError::Inject(format!(
                "pid {pid} has no threads in {dir}"
            )));
        }
        tids.sort_unstable();
        Ok(tids)
    }

    /// ptrace 一个请求；-1 → 带请求名的 OS 错误。
    fn ptrace(
        request: libc::c_uint,
        tid: i32,
        addr: libc::c_ulong,
        data: libc::c_ulong,
    ) -> Result<(), HostError> {
        // SAFETY: request/tid are the tracer's own; addr/data are scalar arguments.
        let rc = unsafe {
            libc::ptrace(
                request,
                tid,
                addr as *mut libc::c_void,
                data as *mut libc::c_void,
            )
        };
        if rc == -1 {
            return Err(HostError::Inject(format!(
                "ptrace({request:#x}) on tid {tid}: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// 全寄存器。
    fn get_regs(tid: i32) -> Result<libc::user_regs_struct, HostError> {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        // SAFETY: regs is writable for one user_regs_struct.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGS,
                tid,
                0,
                &mut regs as *mut _ as *mut libc::c_void,
            )
        };
        if rc == -1 {
            return Err(HostError::Inject(format!(
                "GETREGS tid {tid}: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(regs)
    }

    fn set_regs(tid: i32, regs: &libc::user_regs_struct) -> Result<(), HostError> {
        // SAFETY: regs is readable for one user_regs_struct.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGS,
                tid,
                0,
                regs as *const _ as *mut libc::c_void,
            )
        };
        if rc == -1 {
            return Err(HostError::Inject(format!(
                "SETREGS tid {tid}: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// 写目标内存（`process_vm_writev`）。
    fn write_memory(pid: i32, address: u64, bytes: &[u8]) -> Result<(), HostError> {
        let local = libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        let remote = libc::iovec {
            iov_base: address as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        // SAFETY: both iovecs describe valid ranges for their process.
        let rc = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
        if rc != bytes.len() as libc::ssize_t {
            return Err(HostError::Inject(format!(
                "process_vm_writev {address:#x} ({} bytes) to pid {pid}: got {rc}, {}",
                bytes.len(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// 拆 `waitpid` 状态：(signal, event)；线程已退出 → `Err`。
    ///
    /// mutate: M2 (an exited thread is read as a stop).
    fn stop_of(status: libc::c_int) -> Result<(i32, i32), HostError> {
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Err(HostError::Inject(format!(
                "thread exited or was killed (status {status:#x})"
            )));
        }
        let event = if libc::WIFSTOPPED(status) && status >> 16 == libc::PTRACE_EVENT_STOP {
            libc::PTRACE_EVENT_STOP
        } else {
            0
        };
        Ok((libc::WSTOPSIG(status), event))
    }

    /// 等 `deadline` 前一条线程停住；轮询 `WNOHANG`。
    fn wait_stop_until(tid: i32, deadline: Instant) -> Result<(i32, i32), HostError> {
        loop {
            let mut status = 0;
            // SAFETY: status is writable.
            let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if rc == tid {
                return stop_of(status);
            }
            if rc == -1 {
                return Err(HostError::Inject(format!(
                    "waitpid tid {tid}: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if Instant::now() >= deadline {
                return Err(HostError::Inject(format!(
                    "tid {tid} did not stop before the deadline"
                )));
            }
            std::thread::sleep(POLL);
        }
    }

    /// 一次远程调用的参数：六个整型/指针寄存器 + 可选的落地字节（写到 scratch 区，
    /// 其地址由调用方填进寄存器）。
    #[derive(Clone, Copy, Debug, Default)]
    pub struct CallFrame {
        /// 第 1 个整型 / 指针参数。
        pub rdi: u64,
        /// 第 2 个整型 / 指针参数。
        pub rsi: u64,
        /// 第 3 个整型 / 指针参数。
        pub rdx: u64,
        /// 第 4 个整型 / 指针参数。
        pub rcx: u64,
        /// 第 5 个整型 / 指针参数。
        pub r8: u64,
        /// 第 6 个整型 / 指针参数。
        pub r9: u64,
        /// 写到 scratch 区的字节（返回地址之下、16 字节对齐）；`scratch` 的地址回填在
        /// [`CallResult::scratch`]。
        pub scratch: [u8; 16],
        /// `scratch` 里实际写入的字节数。
        pub scratch_len: usize,
    }

    /// 调用结束后的返回值与 scratch 地址。
    #[derive(Clone, Copy, Debug)]
    pub struct CallResult {
        /// 函数的返回值（rax）。
        pub rax: u64,
        /// 本次调用 scratch 区在目标里的地址（与下一次调用的布局相同：同一线程、同一 rsp）。
        pub scratch: u64,
    }

    /// 调用帧在栈上的布局。
    struct FrameLayout {
        /// 写入目标的整段栈区的起点（低地址）。
        stack_base: u64,
        /// 函数入口处的 rsp（已压入返回地址）：必须 ≡ 8 (mod 16)。
        entry_rsp: u64,
        scratch_offset: usize,
        scratch_address: u64,
    }

    /// mutate: M3 (the entry rsp is not 16-byte aligned: a call into SSE code faults).
    fn frame_layout(rsp: u64) -> FrameLayout {
        // 留出 FRAME 字节，按 16 对齐；顶部 8 字节是返回地址 → entry_rsp = base + FRAME - 8。
        let top = rsp.saturating_sub(FRAME) & !0xF;
        let scratch_offset = 0x10;
        FrameLayout {
            stack_base: top,
            entry_rsp: top + FRAME - 8,
            scratch_offset,
            scratch_address: top + scratch_offset as u64,
        }
    }

    impl Stopped {
        /// 停住 `pid` 的全部线程。同 uid、可 ptrace 才动；失败时已 seize 的线程全部 detach。
        pub fn seize(pid: i32) -> Result<Self, HostError> {
            // mutate: M4 (a non-positive pid is accepted)
            if pid <= 0 {
                return Err(HostError::Inject(format!("pid must be positive: {pid}")));
            }
            // `/proc/<pid>` 的属主是进程的 real uid（setuid 目标为 root）。
            let meta = std::fs::metadata(format!("/proc/{pid}"))
                .map_err(|e| HostError::Inject(format!("pid {pid}: {e} (no such process?)")))?;
            use std::os::unix::fs::MetadataExt;
            // SAFETY: getuid is always valid.
            let own_uid = unsafe { libc::getuid() };
            if !same_owner(meta.uid(), own_uid) {
                return Err(HostError::Inject(format!(
                    "pid {pid} runs as uid {}, not {own_uid}: cross-user attach is refused",
                    meta.uid()
                )));
            }
            let tids = thread_ids(pid)?;
            let mut threads: Vec<Seized> = Vec::with_capacity(tids.len());
            for tid in tids {
                if let Err(e) = ptrace(libc::PTRACE_SEIZE, tid, 0, 0) {
                    for seized in threads {
                        let _ = ptrace(libc::PTRACE_DETACH, seized.tid, 0, 0);
                    }
                    return Err(match e {
                        HostError::Inject(msg)
                            if msg.contains("EPERM") || msg.contains("Operation not permitted") =>
                        {
                            HostError::Inject(format!(
                                "PTRACE_SEIZE tid {tid}: ptrace refused (Yama ptrace_scope, a non-dumpable target, or a seccomp profile) — kotama does not escalate"
                            ))
                        }
                        other => other,
                    });
                }
                threads.push(Seized { tid });
            }
            // 每条线程 INTERRUPT 到 group-stop。
            for seized in &threads {
                if let Err(e) = ptrace(libc::PTRACE_INTERRUPT, seized.tid, 0, 0) {
                    let mut this = Stopped {
                        pid,
                        threads,
                        released: false,
                    };
                    let _ = this.release_inner();
                    return Err(e);
                }
                if let Err(e) = wait_stop_until(seized.tid, Instant::now() + Duration::from_secs(5))
                {
                    let mut this = Stopped {
                        pid,
                        threads,
                        released: false,
                    };
                    let _ = this.release_inner();
                    return Err(e);
                }
            }
            Ok(Stopped {
                pid,
                threads,
                released: false,
            })
        }

        /// 被停住的进程 pid。
        pub fn pid(&self) -> i32 {
            self.pid
        }

        /// 被停住的线程 tid，升序。
        pub fn threads(&self) -> Vec<i32> {
            self.threads.iter().map(|s| s.tid).collect()
        }

        /// 在 `tid` 上调用 `address`：参数按 SysV 进寄存器，scratch 字节落到栈上，
        /// 返回值为 rax。调用完寄存器原样放回、哨兵信号不下发。
        ///
        /// 必须在 [`Self::seize`] 的同一线程上调用（tracer 线程归属）。
        ///
        /// # Errors
        /// `tid` 不在被停住的线程里、scratch 超长、写目标栈失败、超时、线程在调用中
        /// 退出、函数在哨兵之前崩掉。
        pub fn call(
            &self,
            tid: i32,
            address: u64,
            frame: &CallFrame,
            timeout: Duration,
        ) -> Result<CallResult, HostError> {
            if !self.threads.iter().any(|s| s.tid == tid) {
                return Err(HostError::Inject(format!(
                    "tid {tid} is not one of the stopped threads"
                )));
            }
            if frame.scratch_len > frame.scratch.len() {
                return Err(HostError::Inject(format!(
                    "scratch_len {} exceeds {}",
                    frame.scratch_len,
                    frame.scratch.len()
                )));
            }
            let saved = get_regs(tid)?;
            let layout = frame_layout(saved.rsp);
            // 返回地址 + scratch 落到目标栈上。
            let mut stack = vec![0u8; FRAME as usize];
            let frame_len = FRAME as usize;
            stack[frame_len - 8..].copy_from_slice(&SENTINEL.to_le_bytes());
            stack[layout.scratch_offset..layout.scratch_offset + frame.scratch_len]
                .copy_from_slice(&frame.scratch[..frame.scratch_len]);
            write_memory(self.pid, layout.stack_base, &stack)?;
            let mut regs = saved;
            regs.rdi = frame.rdi;
            regs.rsi = frame.rsi;
            regs.rdx = frame.rdx;
            regs.rcx = frame.rcx;
            regs.r8 = frame.r8;
            regs.r9 = frame.r9;
            regs.rsp = layout.entry_rsp;
            regs.rip = address;
            // The thread was stopped inside a syscall (nanosleep, pause, …): its rax
            // holds -ERESTARTSYS and the kernel would rewind rip by two bytes on the
            // way back to user mode to re-issue that syscall — landing two bytes
            // before the callee. Cancelling the pending restart (orig_rax = -1, rax = 0)
            // makes the cont enter the callee exactly; the saved regs carry the
            // restart state back when we restore them.
            // mutate: M5 (the pending syscall restart is left armed: rax keeps -ERESTARTSYS and
            // the kernel rewinds rip by two bytes on the way back to user mode, landing before
            // the callee)
            regs.rax = 0;
            regs.orig_rax = u64::MAX;
            set_regs(tid, &regs)?;
            ptrace(libc::PTRACE_CONT, tid, 0, 0)?;
            // wait_return 把线程放回原状（哨兵 SIGSEGV 处恢复寄存器；超时则先
            // INTERRUPT 再恢复；线程已退出就没什么可恢复）。
            let rax = self.wait_return(tid, timeout, &saved)?;
            // mutate: M6 (the saved registers are not restored: the thread is left inside the call frame)
            set_regs(tid, &saved)?;
            Ok(CallResult {
                rax,
                scratch: layout.scratch_address,
            })
        }

        /// 等函数返回：哨兵处的 SIGSEGV，rip 必须正是哨兵。线程停着（哨兵 / 超时）时
        /// 由这里放回寄存器；线程退出则直接报。
        fn wait_return(
            &self,
            tid: i32,
            timeout: Duration,
            saved: &libc::user_regs_struct,
        ) -> Result<u64, HostError> {
            let deadline = Instant::now() + timeout;
            loop {
                let (signal, event) = match wait_stop_until(tid, deadline) {
                    Ok(stop) => stop,
                    Err(e) if e.to_string().contains("deadline") => {
                        // 超时：把线程停住再放回寄存器；放不回去（退出）就原样报。
                        let _ = ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
                        if wait_stop_until(tid, Instant::now() + Duration::from_secs(2)).is_ok() {
                            let _ = set_regs(tid, saved);
                        }
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                if signal == libc::SIGTRAP && event == libc::PTRACE_EVENT_STOP {
                    // 我们自己的 INTERRUPT：继续等。
                    ptrace(libc::PTRACE_CONT, tid, 0, 0)?;
                    continue;
                }
                // mutate: M8 (a signal meant for the target is swallowed instead of delivered)
                if signal != libc::SIGSEGV {
                    // 别的信号：原样下发，不替目标吞信号。
                    ptrace(libc::PTRACE_CONT, tid, 0, signal as libc::c_ulong)?;
                    continue;
                }
                let regs = get_regs(tid)?;
                // mutate: M7 (a fault anywhere is read as the call's return)
                if regs.rip == SENTINEL {
                    return Ok(regs.rax);
                }
                // 函数在别处崩了：线程停在这里，寄存器放回原状，哨兵信号不下发。
                let _ = set_regs(tid, saved);
                return Err(HostError::Inject(format!(
                    "the remote call faulted at {:#x} before returning",
                    regs.rip
                )));
            }
        }

        /// 放开全部线程（吞掉哨兵信号）。
        pub fn release(mut self) -> Result<(), HostError> {
            self.release_inner()
        }

        fn release_inner(&mut self) -> Result<(), HostError> {
            if self.released {
                return Ok(());
            }
            self.released = true;
            let mut first = None;
            for seized in &self.threads {
                if let Err(e) = ptrace(libc::PTRACE_DETACH, seized.tid, 0, 0) {
                    // 目标已退出（ESRCH）不算错。
                    if !e.to_string().contains("No such process") {
                        first = first.or(Some(e));
                    }
                }
            }
            first.map_or(Ok(()), Err)
        }
    }

    impl Drop for Stopped {
        fn drop(&mut self) {
            let _ = self.release_inner();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn remote_frame_keeps_the_abi_alignment_and_a_sentinel_return() {
            let layout = frame_layout(0x7fff_1234_5678);
            assert_eq!(layout.entry_rsp % 16, 8, "entry rsp must be 8 mod 16");
            assert_eq!(layout.entry_rsp, layout.stack_base + FRAME - 8);
            assert!(layout.scratch_address < layout.entry_rsp);
            assert_eq!(layout.scratch_address % 16, 0);
        }

        #[test]
        fn remote_an_exited_thread_is_not_a_stop() {
            let exited = 1 << 8; // __W_EXITED(0)
            assert!(stop_of(exited).is_err());
            let stopped = (libc::SIGTRAP << 8) | 0x7f | (libc::PTRACE_EVENT_STOP << 16);
            assert_eq!(
                stop_of(stopped).unwrap(),
                (libc::SIGTRAP, libc::PTRACE_EVENT_STOP)
            );
        }

        #[test]
        fn remote_only_a_same_uid_target_is_seized() {
            assert!(same_owner(1000, 1000));
            assert!(!same_owner(0, 1000), "a root target is refused");
        }

        /// 现编一个 `pause()` 的靶，远程调 libc 的 `getpid` / `getppid`，并核 scratch 地址稳定。
        #[test]
        fn remote_calls_libc_in_a_paused_target() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize the sleeper");
            let tids = stopped.threads();
            assert_eq!(tids, vec![pid], "the sleeper is single-threaded");
            let process = crate::TargetProcess::open(pid).expect("open");
            let resolve = |name: &str| {
                crate::exports::remote_symbol(&process, &format!("libc.so.6!{name}"))
                    .expect("resolve")
                    .into_iter()
                    .find(|s| !s.is_ifunc_resolver)
                    .expect("a non-ifunc symbol")
                    .address
            };
            let getpid = resolve("getpid");
            let getppid = resolve("getppid");
            let before = get_regs(pid).expect("regs before");
            // getpid() → the target's pid, not ours.
            let result = stopped
                .call(pid, getpid, &CallFrame::default(), Duration::from_secs(5))
                .expect("call getpid");
            assert_eq!(result.rax, pid as u64);
            let after = get_regs(pid).expect("regs after");
            assert_eq!(
                after.rip, before.rip,
                "rip is back where the thread was stopped"
            );
            assert_eq!(
                after.rsp, before.rsp,
                "rsp is back where the thread was stopped"
            );
            assert_eq!(after.rdi, before.rdi, "argument registers are restored too");
            // A pointer argument on the target's stack: `getppid` takes none, so the
            // scratch round-trip is proven by writing the bytes and reading the same
            // address back on the next call (same thread, same rsp → same layout).
            let mut frame = CallFrame::default();
            frame.scratch[..6].copy_from_slice(b"kotama");
            frame.scratch_len = 6;
            let first = stopped
                .call(pid, getppid, &frame, Duration::from_secs(5))
                .expect("call getppid");
            let second = stopped
                .call(pid, getpid, &frame, Duration::from_secs(5))
                .expect("call getpid again");
            assert_eq!(
                first.scratch, second.scratch,
                "the scratch address is stable"
            );
            assert_ne!(first.rax, 0, "getppid answered");
            assert_eq!(second.rax, pid as u64);
            stopped.release().expect("detach");
            assert!(
                std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "the target survives"
            );
        }

        /// 跨 uid 的目标（本机 pid 1 多为 root）按名拒，且不留 seize。
        #[test]
        fn remote_a_cross_user_target_is_refused_before_ptrace() {
            // SAFETY: getuid is always valid.
            let own = unsafe { libc::getuid() };
            if own == 0 {
                eprintln!("skip: running as root");
                return;
            }
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = std::fs::metadata("/proc/1") else {
                eprintln!("skip: no /proc/1");
                return;
            };
            if meta.uid() == own {
                eprintln!("skip: pid 1 runs as our own uid");
                return;
            }
            let err = match Stopped::seize(1) {
                Err(err) => err,
                Ok(stopped) => {
                    let _ = stopped.release();
                    panic!("pid 1 was seized");
                }
            };
            let text = err.to_string();
            assert!(text.contains("cross-user attach is refused"), "{text}");
        }

        /// A call that never returns is cut off at the deadline and the thread is put back.
        #[test]
        fn remote_a_call_that_never_returns_times_out_and_restores_the_thread() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize the sleeper");
            let process = crate::TargetProcess::open(pid).expect("open");
            let pause = crate::exports::remote_symbol(&process, "libc.so.6!pause")
                .expect("resolve pause")
                .into_iter()
                .find(|s| !s.is_ifunc_resolver)
                .expect("a non-ifunc pause")
                .address;
            let before = get_regs(pid).expect("regs before").rip;
            let err = match stopped.call(
                pid,
                pause,
                &CallFrame::default(),
                Duration::from_millis(300),
            ) {
                Err(err) => err,
                Ok(result) => panic!("pause returned {result:?}"),
            };
            assert!(err.to_string().contains("deadline"), "{err}");
            let after = get_regs(pid).expect("regs after");
            assert_eq!(after.rip, before, "the thread is back where it was stopped");
            stopped.release().expect("detach");
            assert!(
                std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "the target survives a timed-out call"
            );
        }

        /// Drop without an explicit release detaches too.
        #[test]
        fn remote_drop_detaches_the_target() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            drop(Stopped::seize(pid).expect("seize"));
            // Seizing again succeeds only if the first tracer let go.
            let again = Stopped::seize(pid).expect("re-seize after drop");
            again.release().expect("detach");
        }

        #[test]
        fn remote_refuses_a_non_positive_or_unknown_pid() {
            for pid in [0, -1] {
                let err = match Stopped::seize(pid) {
                    Err(err) => err,
                    Ok(stopped) => {
                        let _ = stopped.release();
                        panic!("pid {pid} was seized");
                    }
                };
                assert!(err.to_string().contains("pid must be positive"), "{err}");
            }
            let err = match Stopped::seize(i32::MAX) {
                Err(err) => err,
                Ok(_) => panic!("pid i32::MAX was seized"),
            };
            assert!(err.to_string().contains("no such process"), "{err}");
        }

        /// A call to an unmapped address faults there; the fault is reported, not
        /// read as a return value, and the thread is put back.
        #[test]
        fn remote_a_faulting_call_is_reported_and_the_thread_restored() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize the sleeper");
            let before = get_regs(pid).expect("regs before").rip;
            let err = match stopped.call(pid, 2, &CallFrame::default(), Duration::from_secs(5)) {
                Err(err) => err,
                Ok(result) => panic!("an unmapped callee returned {result:?}"),
            };
            let text = err.to_string();
            assert!(text.contains("faulted at 0x2"), "{text}");
            assert_eq!(get_regs(pid).expect("regs after").rip, before);
            stopped.release().expect("detach");
        }

        /// A signal the target receives during a call is delivered to it, not swallowed:
        /// SIGUSR1 to a target with no handler terminates it, as it would without us.
        #[test]
        fn remote_a_signal_for_the_target_is_delivered_not_swallowed() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize the sleeper");
            let process = crate::TargetProcess::open(pid).expect("open");
            let pause = crate::exports::remote_symbol(&process, "libc.so.6!pause")
                .expect("resolve pause")
                .into_iter()
                .find(|s| !s.is_ifunc_resolver)
                .expect("a non-ifunc pause")
                .address;
            // ptrace requests belong to the thread that seized: the call stays here,
            // a helper only sends the signal.
            let sender = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                // SAFETY: kill(2) on a pid we spawned.
                unsafe { libc::kill(pid, libc::SIGUSR1) }
            });
            let err = match stopped.call(pid, pause, &CallFrame::default(), Duration::from_secs(10))
            {
                Err(err) => err,
                Ok(result) => panic!("pause returned {result:?}"),
            };
            assert_eq!(sender.join().expect("sender thread"), 0);
            // The target died by the delivered signal, so the wait saw an exit, not a deadline.
            assert!(err.to_string().contains("exited"), "{err}");
            assert!(
                !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "SIGUSR1 ended the target"
            );
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod imp {
    use crate::HostError;

    pub struct Stopped;

    impl Stopped {
        pub fn seize(_pid: i32) -> Result<Self, HostError> {
            Err(HostError::Unsupported(
                "remote calls are an x86_64 payload capability",
            ))
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use imp::{CallFrame, CallResult, Stopped};

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub use imp::Stopped;
