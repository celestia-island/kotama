//! Linux 远程调用原语（B 路线 B2，2026-12-31）：停住目标的**全部**线程，在选定的
//! 一条线程上以它自己的栈调用一个函数，读回返回值，再把一切放回去。
//!
//! 口径：
//! - **同 uid 才动**：`seize` 先核 `/proc/<pid>` 的属主（进程的有效 uid）等于本进程 uid，跨用户按名拒；
//!   `PTRACE_SEIZE` 被拒（Yama `ptrace_scope`、非 dumpable、容器 seccomp）同样按名拒，
//!   不提权、不绕。内核的 ptrace 权限检查才是最终的门，这道只是前置滤镜。
//! - **`PTRACE_SEIZE` 而不是 `PTRACE_ATTACH`**：attach 会发 SIGSTOP 且不能中断正在跑的
//!   线程；seize 不打断、`PTRACE_INTERRUPT` 随时可停。
//! - **停住全部线程**：循环「重扫 `/proc/<pid>/task` → seize 新出现的 tid → 把还没停的线程
//!   `PTRACE_INTERRUPT` 到 `PTRACE_EVENT_STOP`」直到重扫为空——快照与 seize 之间克隆出来的
//!   线程也停住（全部已知线程停住后就不可能再克隆）。失败清理对每条已 seize 的线程先
//!   INTERRUPT 停住再 `DETACH`——对还在跑的线程 DETACH 会 ESRCH。
//! - **调用在目标自己的栈上**：返回地址写成一个不可映射的哨兵地址（`1`），函数返回
//!   时在那里取到 SIGSEGV——这就是「调用结束」的信号；参数走寄存器（SysV：rdi/rsi/rdx/
//!   rcx/r8/r9），需要落地的字节（如路径串）写在返回地址之下的 scratch 区。线程停着，
//!   这段红区（128 字节）以下没人用；调用完寄存器原样放回，哨兵 SIGSEGV 被吞掉不下发。
//! - **超时**：到期 `PTRACE_INTERRUPT` 把线程停住再放回寄存器；目标进程本身不受影响。
//! - **tracer 线程归属**：内核只认 seize 的那条线程发来的 ptrace 请求与 `waitpid`——`Stopped`
//!   带 `PhantomData<*mut ()>`，类型上就 `!Send + !Sync`：`call` / `release` 只能与 `seize` 在同
//!   一线程（别的线程会被内核按 ESRCH 拒，实测）。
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
    /// 调用帧在红区之下留出的栈区大小（返回地址 8 字节 + scratch 等）。
    const FRAME: u64 = 0x800;
    /// SysV x86_64 红区：`[rsp - 128, rsp)` 属于被打断的函数，不能碰。
    const RED_ZONE: u64 = 128;
    /// 等待线程停住的轮询间隔。
    const POLL: Duration = Duration::from_millis(2);

    /// 一条被 seize 的线程：`stopped` 为真时它正停在 `PTRACE_EVENT_STOP`。
    struct Seized {
        tid: i32,
        stopped: bool,
    }

    /// 目标被停住期间的句柄：drop 时对全部线程 `PTRACE_DETACH`。`PhantomData<*mut ()>`
    /// 让它 `!Send + !Sync`——ptrace 请求与 `waitpid` 只认 seize 的那条线程。
    pub struct Stopped {
        pid: i32,
        threads: Vec<Seized>,
        released: bool,
        _tracer: std::marker::PhantomData<*mut ()>,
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

    /// 一次 ptrace 的失败：带 OS 错误码，供按码分类（不靠 locale 敏感的文案）。
    #[derive(Debug)]
    struct PtraceFailure {
        request: libc::c_uint,
        tid: i32,
        errno: std::io::Error,
    }

    impl std::fmt::Display for PtraceFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "ptrace({:#x}) on tid {}: {}",
                self.request, self.tid, self.errno
            )
        }
    }

    impl From<PtraceFailure> for HostError {
        fn from(failure: PtraceFailure) -> Self {
            HostError::Inject(failure.to_string())
        }
    }

    /// ptrace 一个请求；-1 → 带错误码的失败。
    fn ptrace(
        request: libc::c_uint,
        tid: i32,
        addr: libc::c_ulong,
        data: libc::c_ulong,
    ) -> Result<(), PtraceFailure> {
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
            return Err(PtraceFailure {
                request,
                tid,
                errno: std::io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    /// 线程是否还在我们的掌控下：`/proc/<tid>/status` 的 TracerPid 非零即仍在被 traced
    /// （仍被 traced 的僵尸 TracerPid 还是我们——判死不靠它，见 `thread_is_dead` / `reaped_or_gone`）。
    fn still_traced(tid: i32) -> bool {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{tid}/status")) else {
            return false;
        };
        status
            .lines()
            .find_map(|line| line.strip_prefix("TracerPid:"))
            .is_some_and(|rest| rest.trim() != "0")
    }

    /// 线程是否已是僵尸（`/proc/<tid>/stat` 的状态位 Z）或已不在——对它 SEIZE 会 EPERM/ESRCH。
    fn thread_is_dead(tid: i32) -> bool {
        if thread_is_gone(tid) {
            return true;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{tid}/stat")) else {
            return false;
        };
        // comm 可能含空格与括号：状态位是最后一个 ')' 之后的那个字符。
        stat.rfind(')')
            .is_some_and(|close| stat[close + 1..].trim_start().starts_with('Z'))
    }

    /// 对一条已退出的 tracee 收尸：waitpid 报出退出（或已经没有可等的）→ 真。
    /// 刚被 SIGKILL 的线程会短暂处在「退出中」：DETACH 已 ESRCH 而 waitpid 还答 0，
    /// 所以有界轮询等内核报出退出。
    fn reaped_or_gone(tid: i32) -> bool {
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let mut status = 0;
            // SAFETY: status is writable.
            let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if rc == tid {
                return libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
            }
            if rc == -1 {
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// 线程是否已经不在了（`/proc/<tid>` 消失）。
    fn thread_is_gone(tid: i32) -> bool {
        !std::path::Path::new(&format!("/proc/{tid}")).exists()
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
            return Err(PtraceFailure {
                request: libc::PTRACE_GETREGS,
                tid,
                errno: std::io::Error::last_os_error(),
            }
            .into());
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
            return Err(PtraceFailure {
                request: libc::PTRACE_SETREGS,
                tid,
                errno: std::io::Error::last_os_error(),
            }
            .into());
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
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(HostError::Inject(format!("waitpid tid {tid}: {errno}")));
            }
            if Instant::now() >= deadline {
                return Err(HostError::Inject(format!(
                    "tid {tid} did not stop before the deadline"
                )));
            }
            std::thread::sleep(POLL);
        }
    }

    /// 错误返回时线程是否已被停住并放回寄存器（哨兵崩溃 / 超时两路带此标记）。
    fn restored_after_error(e: &HostError) -> bool {
        matches!(e, HostError::Inject(msg) if msg.ends_with("(thread restored)"))
    }

    /// 线程退出的错误（waitpid 看到退出 / 被杀）。
    fn is_exit_error(e: &HostError) -> bool {
        matches!(e, HostError::Inject(msg) if msg.starts_with("thread exited or was killed"))
    }

    /// 超时错误（`wait_stop_until` 到期）。
    fn is_deadline(e: &HostError) -> bool {
        matches!(e, HostError::Inject(msg) if msg.contains("did not stop before the deadline"))
    }

    /// 等线程进入 `PTRACE_EVENT_STOP`（我们自己的 INTERRUPT 造成的那种停）。别的停因
    /// （信号投递停）不是停好——把信号原样下发继续等，不替目标吞信号。
    ///
    /// mutate: M9 (a signal-delivery stop is taken as the interrupt stop and the signal is swallowed)
    fn wait_interrupted(tid: i32, deadline: Instant) -> Result<(), HostError> {
        loop {
            let (signal, event) = wait_stop_until(tid, deadline)?;
            if event == libc::PTRACE_EVENT_STOP {
                return Ok(());
            }
            ptrace(libc::PTRACE_CONT, tid, 0, signal as libc::c_ulong)?;
        }
    }

    /// 一次远程调用的参数：六个整型/指针寄存器 + 可选的落地字节（写到 scratch 区，
    /// 其地址由调用方填进寄存器）。
    #[derive(Clone, Copy, Debug)]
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
        pub scratch: [u8; 256],
        /// `scratch` 里实际写入的字节数。
        pub scratch_len: usize,
    }

    impl Default for CallFrame {
        fn default() -> Self {
            Self {
                rdi: 0,
                rsi: 0,
                rdx: 0,
                rcx: 0,
                r8: 0,
                r9: 0,
                scratch: [0u8; 256],
                scratch_len: 0,
            }
        }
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

    /// mutate: M10 (the frame is laid over the 128-byte red zone: a leaf function's live locals are overwritten) /
    /// M3 (the entry rsp is not 16-byte aligned: a call into SSE code faults) /
    /// M10 (the frame is laid over the 128-byte red zone: a leaf function's live locals are overwritten).
    fn frame_layout(rsp: u64) -> FrameLayout {
        // 红区（rsp 之下 128 字节）留给目标自己的叶子函数，再留 FRAME 字节，按 16 对齐；
        // 顶部 8 字节是返回地址 → entry_rsp = base + FRAME - 8。
        let top = rsp.saturating_sub(FRAME + RED_ZONE) & !0xF;
        let scratch_offset = 0x10;
        FrameLayout {
            stack_base: top,
            entry_rsp: top + FRAME - 8,
            scratch_offset,
            scratch_address: top + scratch_offset as u64,
        }
    }

    impl Stopped {
        /// 停住 `pid` 的全部线程。同 uid、可 ptrace 才动；任何一步失败都对已 seize 的
        /// 线程先 INTERRUPT 停住再 detach。
        pub fn seize(pid: i32) -> Result<Self, HostError> {
            // mutate: M4 (a non-positive pid is accepted)
            if pid <= 0 {
                return Err(HostError::Inject(format!("pid must be positive: {pid}")));
            }
            // `/proc/<pid>` 的属主是进程的有效 uid（setuid 目标为 root；非 dumpable 同 uid 仍是原 euid）。
            let meta = std::fs::metadata(format!("/proc/{pid}"))
                .map_err(|e| HostError::Inject(format!("pid {pid}: {e} (no such process?)")))?;
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid is always valid.
            let own_uid = unsafe { libc::geteuid() };
            if !same_owner(meta.uid(), own_uid) {
                return Err(HostError::Inject(format!(
                    "pid {pid} runs as uid {}, not {own_uid}: cross-user attach is refused",
                    meta.uid()
                )));
            }
            let mut this = Stopped {
                pid,
                threads: Vec::new(),
                released: false,
                _tracer: std::marker::PhantomData,
            };
            // 已判死 / 已退出的 tid：僵尸在 `/proc/<pid>/task` 里还会被列出、SEIZE 答
            // EPERM，不记下来每轮重扫都会再遇见它——循环永不收敛（R2 三席实测）。
            let mut dead: Vec<i32> = Vec::new();
            // 快照与 seize 之间克隆出来的线程：重扫直到没有新 tid。每轮：seize 新出现的
            // 线程 → 把还没停的线程 INTERRUPT 到 PTRACE_EVENT_STOP → 重扫。全部已知线程
            // 停住之后就不可能再克隆，所以最后一次重扫为空即「全部停住」。不用
            // PTRACE_O_TRACECLONE：自动 attach 的克隆子线程再 SEIZE 会 EPERM，与真拒绝分不开。
            // mutate: M11 (the thread list is seized once: a thread cloned during the sweep is left running)
            loop {
                let tids = thread_ids(pid)?;
                let fresh: Vec<i32> = tids
                    .into_iter()
                    .filter(|tid| {
                        !this.threads.iter().any(|s| s.tid == *tid) && !dead.contains(tid)
                    })
                    .collect();
                if fresh.is_empty() {
                    if this.threads.is_empty() {
                        return Err(HostError::Inject(format!(
                            "pid {pid} has no live thread to seize (a zombie or already gone)"
                        )));
                    }
                    break;
                }
                for tid in fresh {
                    match ptrace(libc::PTRACE_SEIZE, tid, 0, 0) {
                        Ok(()) => {}
                        Err(e)
                            if e.errno.raw_os_error() == Some(libc::ESRCH)
                                && thread_is_gone(tid) =>
                        {
                            // 快照后退出：不算我们的。
                            dead.push(tid);
                            continue;
                        }
                        // 正在退出的线程对 SEIZE 答 EPERM（僵尸），不算拒绝。
                        Err(e)
                            if e.errno.raw_os_error() == Some(libc::EPERM)
                                && thread_is_dead(tid) =>
                        {
                            dead.push(tid);
                            continue;
                        }
                        Err(e) if e.errno.raw_os_error() == Some(libc::EPERM) => {
                            let _ = this.release_inner();
                            return Err(HostError::Inject(format!(
                                "PTRACE_SEIZE tid {tid}: ptrace refused (Yama ptrace_scope, a non-dumpable target, or a seccomp profile) — kotama does not escalate"
                            )));
                        }
                        Err(e) => {
                            let _ = this.release_inner();
                            return Err(e.into());
                        }
                    }
                    this.threads.push(Seized {
                        tid,
                        stopped: false,
                    });
                }
                let mut exited = Vec::new();
                for seized in &mut this.threads {
                    if seized.stopped {
                        continue;
                    }
                    if let Err(e) = ptrace(libc::PTRACE_INTERRUPT, seized.tid, 0, 0) {
                        if e.errno.raw_os_error() == Some(libc::ESRCH) && !still_traced(seized.tid)
                        {
                            dead.push(seized.tid);
                            exited.push(seized.tid);
                            continue;
                        }
                        let _ = this.release_inner();
                        return Err(e.into());
                    }
                    if let Err(e) =
                        wait_interrupted(seized.tid, Instant::now() + Duration::from_secs(5))
                    {
                        // 短命线程在停住前就退出了：不再是我们的，从名单里拿掉。
                        // waitpid 已经看到退出就是权威（僵尸在被 reap 前 TracerPid 仍是
                        // 我们，按 still_traced 判会漏）。
                        if is_exit_error(&e) || !still_traced(seized.tid) {
                            dead.push(seized.tid);
                            exited.push(seized.tid);
                            continue;
                        }
                        let _ = this.release_inner();
                        return Err(e);
                    }
                    seized.stopped = true;
                }
                this.threads.retain(|s| !exited.contains(&s.tid));
            }
            Ok(this)
        }

        /// 该线程下一次 `call` 的 scratch 区地址（同一停住状态下稳定：布局只取决于 rsp）。
        ///
        /// # Errors
        /// `tid` 不在被停住的线程里，或 `GETREGS` 失败。
        pub fn scratch_address(&self, tid: i32) -> Result<u64, HostError> {
            // mutate: M13 (an unknown tid is handed the frame's scratch address).
            if !self.threads.iter().any(|s| s.tid == tid) {
                return Err(HostError::Inject(format!(
                    "tid {tid} is not one of the stopped threads"
                )));
            }
            let saved = get_regs(tid)?;
            Ok(frame_layout(saved.rsp).scratch_address)
        }

        /// 停住的线程 `tid` 此刻的 `rip`（下一条要执行的指令）。
        ///
        /// # Errors
        /// `tid` 不在被停住的线程里，或 `GETREGS` 失败。
        pub fn rip(&self, tid: i32) -> Result<u64, HostError> {
            // mutate: M15 (an unknown tid is handed a rip).
            if !self.threads.iter().any(|s| s.tid == tid) {
                return Err(HostError::Inject(format!(
                    "tid {tid} is not one of the stopped threads"
                )));
            }
            Ok(get_regs(tid)?.rip)
        }

        /// 停住的线程 `tid` 放开后会从哪里继续执行：`(from, rip)`——`from` 是放开后第一条会执行的
        /// 字节，`rip` 是此刻记录的下一条指令。
        ///
        /// 停在**可重启的系统调用**里（`orig_rax != -1`：`nanosleep` / `pause` 这类被停住后内核会重跑的
        /// 调用）时，内核回用户态会把 `rip` 倒退 2 字节回到 `syscall` 指令本身（`call` 为此清 `orig_rax`），
        /// 所以 `from = rip - 2`；否则 `from = rip`。`rip` 处那条指令本身占的字节由调用方按指令长度
        /// 补上（它需要读目标内存），窗口 = `[from, rip + len)`。
        ///
        /// # Errors
        /// `tid` 不在被停住的线程里，或 `GETREGS` 失败。
        pub fn resume_window(&self, tid: i32) -> Result<(u64, u64), HostError> {
            let rip = self.rip(tid)?;
            let regs = get_regs(tid)?;
            let from = if regs.orig_rax != u64::MAX {
                rip.saturating_sub(2)
            } else {
                rip
            };
            Ok((from, rip))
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
            &mut self,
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
            // mutate: M14 (a scratch longer than the frame is accepted).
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
            self.mark_running(tid);
            // wait_return 把线程放回原状（哨兵 SIGSEGV 处恢复寄存器；超时则先
            // INTERRUPT 再恢复；线程已退出就没什么可恢复）。
            let rax = match self.wait_return(tid, timeout, &saved) {
                Ok(rax) => rax,
                Err(e) => {
                    // 哨兵崩溃与超时两路由 wait_return 放回寄存器后才报错（带标记）；
                    // waitpid 的其它错误 / 线程退出没有停住，不标——release 要能先停它。
                    if restored_after_error(&e) && !thread_is_gone(tid) {
                        self.mark_stopped(tid);
                    }
                    return Err(e);
                }
            };
            self.mark_stopped(tid);
            // mutate: M6 (the saved registers are not restored: the thread is left inside the call frame)
            set_regs(tid, &saved)?;
            Ok(CallResult {
                rax,
                scratch: layout.scratch_address,
            })
        }

        fn mark_running(&mut self, tid: i32) {
            if let Some(seized) = self.threads.iter_mut().find(|s| s.tid == tid) {
                seized.stopped = false;
            }
        }

        /// 线程停住了（哨兵处 / 超时停）：之后的清理不必再 INTERRUPT。
        fn mark_stopped(&mut self, tid: i32) {
            if let Some(seized) = self.threads.iter_mut().find(|s| s.tid == tid) {
                seized.stopped = true;
            }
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
                    Err(e) if is_deadline(&e) => {
                        // 超时：把线程停住再放回寄存器；放不回去（退出）就原样报。
                        let _ = ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
                        match wait_interrupted(tid, Instant::now() + Duration::from_secs(2)) {
                            Ok(()) => {
                                set_regs(tid, saved)?;
                            }
                            Err(_) if thread_is_gone(tid) => {}
                            Err(stop_err) => return Err(stop_err),
                        }
                        return Err(HostError::Inject(format!("{e} (thread restored)")));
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
                set_regs(tid, saved)?;
                return Err(HostError::Inject(format!(
                    "the remote call faulted at {:#x} before returning (thread restored)",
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
            for seized in &mut self.threads {
                // 对还在跑的已 seize 线程 DETACH 会 ESRCH：先停住再放。
                if !seized.stopped && thread_is_gone(seized.tid) {
                    continue;
                }
                if !seized.stopped {
                    // 对还在跑的线程 DETACH 会 ESRCH：先停住。停不住就如实报，不盲 detach。
                    let stopped = ptrace(libc::PTRACE_INTERRUPT, seized.tid, 0, 0).is_ok()
                        && wait_interrupted(seized.tid, Instant::now() + Duration::from_secs(2))
                            .is_ok();
                    if !stopped {
                        if thread_is_dead(seized.tid) {
                            continue;
                        }
                        first = first.or(Some(HostError::Inject(format!(
                            "tid {} could not be stopped for detach (still traced by us)",
                            seized.tid
                        ))));
                        continue;
                    }
                }
                // 僵尸（退出但未 reap）对 DETACH 答 ESRCH——只在这种情况放过；
                // running 的 tracee 也答 ESRCH，所以不能无条件当退出（R2 三席实测）。
                // mutate: M12 (a dead thread's ESRCH is reported as a detach failure)
                if let Err(e) = ptrace(libc::PTRACE_DETACH, seized.tid, 0, 0) {
                    // ESRCH：线程正在退出 / 已退出。僵尸与「退出中」都以 waitpid 为准：
                    // 它要么报出退出（顺手 reap），要么答没有这个 tracee 了。
                    let gone = e.errno.raw_os_error() == Some(libc::ESRCH)
                        && (thread_is_dead(seized.tid) || reaped_or_gone(seized.tid));
                    if !gone {
                        first = first.or(Some(e.into()));
                    }
                }
                seized.stopped = false;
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
            let mut stopped = Stopped::seize(pid).expect("seize the sleeper");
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
            let mut stopped = Stopped::seize(pid).expect("seize the sleeper");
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

        /// A signal that arrives during seize (between SEIZE and INTERRUPT) surfaces as a
        /// signal-delivery stop, not as our interrupt stop: seize must deliver it on and
        /// keep waiting, so the target's handler runs as it would have without us.
        #[test]
        fn remote_a_signal_landing_during_seize_is_delivered_not_swallowed() {
            let dir =
                std::env::temp_dir().join(format!("kotama-remote-sig-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let source = dir.join("sig.c");
            let binary = dir.join("sig");
            // The handler drops a byte into a file named by the environment; the test
            // reads the file afterwards, so no symbol resolution is involved.
            std::fs::write(
                &source,
                r#"#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
static void h(int s) {
    (void)s;
    int fd = open("/tmp/kotama-remote-sig-hits", O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) { write(fd, "1", 1); close(fd); }
}
int main(void) { signal(SIGUSR1, h); for (;;) usleep(1000); return 0; }
"#,
            )
            .expect("source");
            let hits_path = "/tmp/kotama-remote-sig-hits";
            let _ = std::fs::remove_file(hits_path);
            let compiled = crate::test_support::cc(&[
                "-O0".as_ref(),
                "-o".as_ref(),
                binary.as_os_str(),
                source.as_os_str(),
            ]);
            if compiled.is_none() {
                let _ = std::fs::remove_dir_all(&dir);
                eprintln!("skip: no cc to build the signal fixture");
                return;
            }
            let spawned = crate::test_support::Spawned::new(&binary, &[]);
            std::thread::sleep(Duration::from_millis(300));
            let pid = spawned.pid();
            // SAFETY: kill(2) on a pid we spawned; the handler is installed by now.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGUSR1) }, 0);
            let stopped = Stopped::seize(pid).expect("seize while a signal is pending");
            stopped.release().expect("detach");
            std::thread::sleep(Duration::from_millis(100));
            let hits = std::fs::read_to_string(hits_path).unwrap_or_default();
            assert_eq!(hits, "1", "the SIGUSR1 handler ran exactly once");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// The interrupt wait must not mistake a signal-delivery stop for its own stop:
        /// SEIZE, a signal, then INTERRUPT — the first stop is the signal's, the wait
        /// delivers it on (the handler runs) and keeps waiting for PTRACE_EVENT_STOP.
        #[test]
        fn remote_wait_interrupted_delivers_a_signal_stop_and_keeps_waiting() {
            let dir =
                std::env::temp_dir().join(format!("kotama-remote-sigwait-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let source = dir.join("sig.c");
            let binary = dir.join("sig");
            std::fs::write(
                &source,
                r#"#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
static void h(int s) {
    (void)s;
    int fd = open("/tmp/kotama-remote-sigwait-hits", O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) { write(fd, "1", 1); close(fd); }
}
int main(void) { signal(SIGUSR1, h); for (;;) pause(); return 0; }
"#,
            )
            .expect("source");
            let hits_path = "/tmp/kotama-remote-sigwait-hits";
            let _ = std::fs::remove_file(hits_path);
            let compiled = crate::test_support::cc(&[
                "-O0".as_ref(),
                "-o".as_ref(),
                binary.as_os_str(),
                source.as_os_str(),
            ]);
            if compiled.is_none() {
                let _ = std::fs::remove_dir_all(&dir);
                eprintln!("skip: no cc to build the signal fixture");
                return;
            }
            let spawned = crate::test_support::Spawned::new(&binary, &[]);
            std::thread::sleep(Duration::from_millis(300));
            let pid = spawned.pid();
            // Seize first: once traced, a signal delivery stops the thread before the
            // handler runs — so the first stop the wait sees is the signal's, not ours.
            ptrace(libc::PTRACE_SEIZE, pid, 0, 0).expect("seize");
            // SAFETY: kill(2) on a pid we spawned.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGUSR1) }, 0);
            std::thread::sleep(Duration::from_millis(50));
            ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0).expect("interrupt");
            wait_interrupted(pid, Instant::now() + Duration::from_secs(5)).expect("interrupted");
            ptrace(libc::PTRACE_DETACH, pid, 0, 0).expect("detach");
            std::thread::sleep(Duration::from_millis(100));
            let hits = std::fs::read_to_string(hits_path).unwrap_or_default();
            assert_eq!(
                hits, "1",
                "the SIGUSR1 stop was delivered on, then the interrupt stop arrived"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A target that keeps cloning: every thread alive when seize returns is one we
        /// stopped — a single snapshot would miss the threads cloned during the sweep.
        #[test]
        fn remote_seize_catches_threads_cloned_during_the_sweep() {
            let dir =
                std::env::temp_dir().join(format!("kotama-remote-cloning-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let source = dir.join("clone.c");
            let binary = dir.join("clone");
            std::fs::write(
                &source,
                r#"#include <pthread.h>
#include <unistd.h>
static void *shortlived(void *p) { (void)p; usleep(400000); return 0; }
static void *cloner(void *p) {
    (void)p;
    pthread_t t;
    for (;;) { if (pthread_create(&t, 0, shortlived, 0) == 0) pthread_detach(t); usleep(2000); }
    return 0;
}
int main(void) {
    pthread_t t;
    for (int i = 0; i < 2; i++) pthread_create(&t, 0, cloner, 0);
    for (;;) pause();
    return 0;
}
"#,
            )
            .expect("source");
            let compiled = crate::test_support::cc(&[
                "-O0".as_ref(),
                "-pthread".as_ref(),
                "-o".as_ref(),
                binary.as_os_str(),
                source.as_os_str(),
            ]);
            if compiled.is_none() {
                let _ = std::fs::remove_dir_all(&dir);
                eprintln!("skip: no cc to build the cloning fixture");
                return;
            }
            let spawned = crate::test_support::Spawned::new(&binary, &[]);
            std::thread::sleep(Duration::from_millis(300));
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize a cloning target");
            let seized = stopped.threads();
            assert!(
                seized.len() >= 2,
                "the cloner and some children: {seized:?}"
            );
            // Every thread the kernel lists now must be one we hold.
            let live = thread_ids(pid).expect("task list after seize");
            for tid in &live {
                assert!(
                    seized.contains(tid),
                    "tid {tid} is alive but was not seized (seized {seized:?})"
                );
            }
            stopped.release().expect("detach");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A target that died while held: release still succeeds — a dead thread's ESRCH
        /// is not a detach failure.
        #[test]
        fn remote_release_after_the_target_died_is_ok() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize");
            // SAFETY: kill(2) on a pid we spawned.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
            // The child stays a zombie until Spawned reaps it; what matters is that the
            // thread is gone from the kernel's side, which SIGKILL settles in microseconds.
            std::thread::sleep(Duration::from_millis(200));
            stopped.release().expect("a dead target releases cleanly");
        }

        /// A zombie pid (exited, not yet reaped) has no live thread: seize answers at once
        /// instead of spinning on the one dead tid /proc still lists.
        #[test]
        fn remote_a_zombie_pid_is_refused_without_spinning() {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn a short-lived child");
            let pid = i32::try_from(child.id()).expect("pid fits");
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "the child is a zombie until we reap it"
            );
            let started = Instant::now();
            let err = match Stopped::seize(pid) {
                Err(err) => err,
                Ok(stopped) => {
                    let _ = stopped.release();
                    panic!("a zombie was seized");
                }
            };
            assert!(err.to_string().contains("no live thread"), "{err}");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "seize spun on a zombie"
            );
            let _ = child.wait();
        }

        /// A process whose leader is a zombie while a worker runs: the dead leader is
        /// skipped and the worker is seized — the sweep converges.
        #[test]
        fn remote_a_zombie_leader_with_a_live_worker_seizes_the_worker() {
            let dir =
                std::env::temp_dir().join(format!("kotama-remote-zleader-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let source = dir.join("zl.c");
            let binary = dir.join("zl");
            std::fs::write(
                &source,
                r#"#include <pthread.h>
#include <unistd.h>
static void *spin(void *p) { (void)p; for (;;) usleep(1000); return 0; }
int main(void) { pthread_t t; pthread_create(&t, 0, spin, 0); pthread_exit(0); return 0; }
"#,
            )
            .expect("source");
            let compiled = crate::test_support::cc(&[
                "-O0".as_ref(),
                "-pthread".as_ref(),
                "-o".as_ref(),
                binary.as_os_str(),
                source.as_os_str(),
            ]);
            if compiled.is_none() {
                let _ = std::fs::remove_dir_all(&dir);
                eprintln!("skip: no cc to build the zombie-leader fixture");
                return;
            }
            let spawned = crate::test_support::Spawned::new(&binary, &[]);
            std::thread::sleep(Duration::from_millis(300));
            let pid = spawned.pid();
            let started = Instant::now();
            let stopped = Stopped::seize(pid).expect("seize around the zombie leader");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "seize spun on the zombie leader"
            );
            let seized = stopped.threads();
            assert_eq!(seized.len(), 1, "only the worker is live: {seized:?}");
            assert_ne!(seized[0], pid, "the leader is a zombie");
            stopped.release().expect("detach");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A thread interrupted in user mode (a busy loop, not a syscall) keeps its red
        /// zone: the frame lands below the 128 bytes a leaf function owns.
        #[test]
        fn remote_frame_leaves_the_red_zone_of_a_user_mode_thread() {
            let layout = frame_layout(0x7fff_0000_5678);
            assert!(
                layout.stack_base + FRAME <= 0x7fff_0000_5678 - 128,
                "the frame must end at or below the red zone"
            );
            assert!(layout.stack_base.is_multiple_of(16));
        }

        /// A two-thread target: every thread is seized and stopped, and the call can run
        /// on either. The clone sweep and TRACECLONE keep threads created during seize.
        #[test]
        fn remote_seizes_every_thread_of_a_two_thread_target() {
            // Build the two-thread fixture the same way lib.rs does.
            let dir = std::env::temp_dir().join(format!("kotama-remote-mt-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let source = dir.join("mt.c");
            let binary = dir.join("mt");
            std::fs::write(
                &source,
                "#include <pthread.h>
#include <unistd.h>
static void *spin(void *p) { (void)p; for (;;) usleep(1000); return 0; }
int main(void) { pthread_t t; pthread_create(&t, 0, spin, 0); for (;;) usleep(1000); }
",
            )
            .expect("source");
            let compiled = crate::test_support::cc(&[
                "-O0".as_ref(),
                "-pthread".as_ref(),
                "-o".as_ref(),
                binary.as_os_str(),
                source.as_os_str(),
            ]);
            if compiled.is_none() {
                let _ = std::fs::remove_dir_all(&dir);
                eprintln!("skip: no cc to build the two-thread fixture");
                return;
            }
            let spawned = crate::test_support::Spawned::new(&binary, &[]);
            std::thread::sleep(Duration::from_millis(300));
            let pid = spawned.pid();
            let mut stopped = Stopped::seize(pid).expect("seize both threads");
            let tids = stopped.threads();
            assert_eq!(tids.len(), 2, "both threads seized: {tids:?}");
            assert!(tids.contains(&pid));
            let process = crate::TargetProcess::open(pid).expect("open");
            let getpid = crate::exports::remote_symbol(&process, "libc.so.6!getpid")
                .expect("resolve")
                .into_iter()
                .find(|s| !s.is_ifunc_resolver)
                .expect("non-ifunc")
                .address;
            // Call on the non-main thread: getpid is per process, the answer is the same.
            let worker = *tids.iter().find(|t| **t != pid).expect("a worker tid");
            let result = stopped
                .call(
                    worker,
                    getpid,
                    &CallFrame::default(),
                    Duration::from_secs(5),
                )
                .expect("call on the worker");
            assert_eq!(result.rax, pid as u64);
            stopped.release().expect("detach");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// The scratch bytes really land on the target's stack: getenv reads them.
        #[test]
        fn remote_scratch_bytes_are_readable_by_the_callee() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let mut stopped = Stopped::seize(pid).expect("seize");
            let process = crate::TargetProcess::open(pid).expect("open");
            let resolve = |name: &str| {
                crate::exports::remote_symbol(&process, &format!("libc.so.6!{name}"))
                    .expect("resolve")
                    .into_iter()
                    .find(|s| !s.is_ifunc_resolver)
                    .expect("non-ifunc")
                    .address
            };
            let getenv = resolve("getenv");
            let getpid = resolve("getpid");
            let mut frame = CallFrame::default();
            frame.scratch[..5].copy_from_slice(b"PATH\0");
            frame.scratch_len = 5;
            // A no-arg call first, to learn where the scratch area lands (getenv with
            // rdi = 0 would fault before we could read anything back).
            let probe = stopped
                .call(pid, getpid, &frame, Duration::from_secs(5))
                .expect("probe");
            frame.rdi = probe.scratch;
            let result = stopped
                .call(pid, getenv, &frame, Duration::from_secs(5))
                .expect("getenv on the scratch string");
            assert_ne!(result.rax, 0, "getenv read PATH from the scratch area");
            stopped.release().expect("detach");
        }

        /// `rip` / `resume_window` 对不在停住列表里的 tid 按名拒。
        ///
        /// mutate: M15 (an unknown tid is handed a rip).
        #[cfg(target_arch = "x86_64")]
        #[test]
        fn rip_refuses_an_unknown_tid() {
            let Some(child) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the nanosleeper probe");
                return;
            };
            let stopped = Stopped::seize(child.pid()).expect("seize");
            let error = stopped.rip(i32::MAX).expect_err("unknown tid");
            assert!(
                error.to_string().contains("not one of the stopped threads"),
                "{error}"
            );
            let error = stopped.resume_window(i32::MAX).expect_err("unknown tid");
            assert!(
                error.to_string().contains("not one of the stopped threads"),
                "{error}"
            );
            stopped.release().expect("release");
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
            let mut stopped = Stopped::seize(pid).expect("seize the sleeper");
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
            let mut stopped = Stopped::seize(pid).expect("seize the sleeper");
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

        /// Asking for the scratch address of a thread we did not stop is refused, not answered
        /// with another thread's frame layout.
        #[test]
        fn remote_scratch_address_refuses_a_thread_that_was_not_stopped() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let stopped = Stopped::seize(pid).expect("seize");
            let err = match stopped.scratch_address(i32::MAX) {
                Err(err) => err,
                Ok(address) => panic!("an unknown tid got scratch address {address:#x}"),
            };
            assert!(
                err.to_string().contains("not one of the stopped threads"),
                "{err}"
            );
            stopped.release().expect("release");
        }

        /// A scratch longer than the 256-byte frame is refused before any stack is written.
        #[test]
        fn remote_call_refuses_a_scratch_longer_than_the_frame() {
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let mut stopped = Stopped::seize(pid).expect("seize");
            let mut frame = CallFrame::default();
            frame.scratch_len = frame.scratch.len() + 1;
            let err = match stopped.call(pid, 1, &frame, Duration::from_secs(1)) {
                Err(err) => err,
                Ok(result) => panic!("an over-long scratch was accepted: {result:?}"),
            };
            assert!(err.to_string().contains("scratch_len"), "{err}");
            stopped.release().expect("release");
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod imp {
    use crate::HostError;

    /// 非 x86_64 平台上的占位类型。
    pub struct Stopped;

    impl Stopped {
        /// 非 x86_64 平台：恒返回 `Unsupported`。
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
