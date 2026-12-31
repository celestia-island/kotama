//! Linux 注入器（B 路线 B3，2026-12-31）：对已有 pid 停全线程 → 远程调 `dlopen`
//! 把载荷 `.so` 送进目标（载荷的 `.init_array` 回连）→ 接手回连流并握手。
//!
//! 边界照裁决：只对**显式 pid** 动作（没有自动扫描 / 批量）；只支持 64 位 x86_64 的
//! glibc-dynamic ELF 目标；`dlopen` 先找 `libc.so.6!dlopen`（glibc ≥ 2.34 合并进 libc），
//! 找不到再回退 `libdl.so.2!dlopen`（glibc < 2.34 且目标已映射 `libdl.so.2`，即链接过 `-ldl`
//! 时才可用），静态 / musl / 非 glibc / 未映射 libdl 的旧 glibc 目标按名拒；同 uid 门与
//! ptrace 权限在 [`remote::Stopped::seize`] 里（跨用户 /
//! Yama 被拒按名报，不提权不绕）。`payload` 必须是**绝对路径**（目标内 `dlopen` 按目标
//! 自己的 cwd 解析相对路径，宿主的校验与目标实际装入的文件便可能不是同一个；Windows 孪生
//! 同样拒相对路径）。路径经目标栈上的 scratch 区传入 `dlopen`（`CallFrame::scratch` 256 字节，
//! 含结尾 NUL）。
//!
//! 已知边界：`dlopen` 会拿目标自己的动态装载锁——若另一线程被停在装载锁 / 分配器锁里，
//! 远程 `dlopen` 会等到调用超时（`call` 的 deadline）后按名失败、目标线程随后被 detach 继续；
//! 此时该线程可能已持有 `_dl_load_lock` 或停在半装载态，目标后续 `dlopen` 可能卡死（外部无法
//! 安全解锁，只报错）。

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use kotama_image::{Arch, Container};
    use kotama_proto::Handshake;

    use crate::exports::remote_symbol;
    use crate::live_elf::live_main_elf;
    use crate::remote::{CallFrame, Stopped};
    use crate::uds::UnixSocketServer;
    use crate::wire;
    use crate::HostError;

    /// 路径最长字节数（含 NUL 不超过 `CallFrame::scratch` 的长度）。
    const MAX_PATH: usize = 255;
    /// `dlopen` 的解析与调用超时。
    const DLOPEN_TIMEOUT: Duration = Duration::from_secs(10);
    /// 载荷回连窗口（载荷侧 25ms×200 重试 = 5s；这里给 15s）。
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

    /// 注入成功的产物：回连流与握手（`.init_array` 起的载荷线程持有流）。
    pub struct Injected {
        /// 被注入的目标。
        pub pid: i32,
        /// 与目标内载荷的流。
        pub stream: UnixStream,
        /// 载荷的握手（能力以它为准）。
        pub handshake: Handshake,
    }

    /// 判目标主映像是不是 64 位 x86_64 ELF（B3 的边界）。
    ///
    /// mutate: M1 (a non-ELF64 x86_64 target passes the gate).
    fn is_supported_elf(arch: Arch, container: Container) -> bool {
        arch == Arch::X86_64 && container == Container::Elf64
    }

    /// 解析目标里的 `dlopen` 地址：先 `libc.so.6!dlopen`（glibc ≥ 2.34），再回退
    /// `libdl.so.2!dlopen`（glibc < 2.34 且目标已映射 libdl 时）；取第一个非 ifunc 实现。
    fn resolve_dlopen(process: &crate::TargetProcess) -> Result<u64, HostError> {
        let main = live_main_elf(process)?;
        if !is_supported_elf(main.arch, main.container) {
            return Err(HostError::Inject(format!(
                "injection needs a 64-bit x86_64 ELF target, got {:?} {:?} ({})",
                main.arch, main.container, main.path
            )));
        }
        let mut failures: Vec<String> = Vec::new();
        for spec in ["libc.so.6!dlopen", "libdl.so.2!dlopen"] {
            match remote_symbol(process, spec) {
                Ok(symbols) => {
                    if let Some(symbol) =
                        symbols.into_iter().find(|symbol| !symbol.is_ifunc_resolver)
                    {
                        return Ok(symbol.address);
                    }
                    failures.push(format!("{spec}: only an IFUNC resolver"));
                }
                Err(e) => failures.push(format!("{spec}: {e}")),
            }
        }
        Err(HostError::Inject(format!(
            "dlopen is not available ({}); static, non-glibc, or glibc < 2.34 without libdl mapped are not supported",
            failures.join("; ")
        )))
    }

    /// 把 `payload` 注入已有 pid：建回连监听 → 停全线程 → 远程 `dlopen(payload, RTLD_NOW)`
    /// → 放开线程 → 等载荷回连 → 握手。
    ///
    /// # Errors
    /// pid 非正 / 不是 64 位 x86_64 glibc 动态 ELF；载荷路径不是绝对路径 / 非 UTF-8 / 过长 /
    /// 不存在 / 不是普通文件；目标打不开或在 seize 窗口里被回收（boot_token 变）；回连 socket
    /// 已存在；ptrace 被拒；远程调用崩溃 / 线程退出；`dlopen` 超时或返回空；载荷不连接或握手失败。
    pub fn inject(payload: &Path, pid: i32) -> Result<Injected, HostError> {
        // mutate: M4 (a non-positive pid is accepted).
        if pid <= 0 {
            return Err(HostError::Inject(format!("pid must be positive: {pid}")));
        }
        // mutate: M6 (a relative payload path is passed to dlopen).
        if !payload.is_absolute() {
            return Err(HostError::Inject(format!(
                "payload {} must be an absolute path (dlopen resolves a relative path against the target's cwd)",
                payload.display()
            )));
        }
        let path = payload.to_str().ok_or_else(|| {
            HostError::Inject(format!(
                "payload path is not valid UTF-8: {}",
                payload.display()
            ))
        })?;
        let bytes = path.as_bytes();
        // mutate: M2 (an over-long payload path is passed to dlopen).
        if bytes.len() > MAX_PATH {
            return Err(HostError::Inject(format!(
                "payload path is {} bytes; the remote dlopen scratch holds at most {MAX_PATH}",
                bytes.len()
            )));
        }
        // mutate: M3 (a missing payload is accepted).
        if !payload.is_file() {
            return Err(HostError::Inject(format!(
                "payload {} is not a regular file",
                payload.display()
            )));
        }
        let process = crate::TargetProcess::open(pid)?;
        // 先不停机做一遍：明显不支持的目标按名拒绝，不去动它的线程。
        resolve_dlopen(&process)?;
        let mut stopped = Stopped::seize(pid)?;
        // 停住后复核：open 与 seize 之间目标可能 exec（start time、因而 boot token 都不变）
        // 或被同 uid 回收（boot token 变）——前者照当前映像重解析；后者按名拒，不把载荷
        // 装进一个不是用户点名 pid 的进程。
        let frozen = crate::TargetProcess::open(pid)?;
        if frozen.boot_token() != process.boot_token() {
            return Err(HostError::Inject(format!(
                "pid {pid} was recycled while seizing; refusing to inject a different process"
            )));
        }
        let dlopen = resolve_dlopen(&frozen)?;
        // 回连监听在冻结之后建：路径从冻结目标的 /proc/<pid>/environ 读，seize 前 exec 改了
        // XDG_RUNTIME_DIR 也不会错位；且必须在 dlopen 之前就绪。
        let mut server = UnixSocketServer::for_pid(pid)?;
        let tids = stopped.threads();
        let tid = if tids.contains(&pid) {
            pid
        } else {
            // 主线程已是僵尸但 worker 活着：在第一个活线程上执行。
            *tids
                .first()
                .ok_or_else(|| HostError::Inject("no stopped thread".into()))?
        };
        let scratch = stopped.scratch_address(tid)?;
        let mut scratch_bytes = [0u8; 256];
        scratch_bytes[..bytes.len()].copy_from_slice(bytes);
        scratch_bytes[bytes.len()] = 0;
        let frame = CallFrame {
            rdi: scratch,
            rsi: libc::RTLD_NOW as u64,
            scratch: scratch_bytes,
            scratch_len: bytes.len() + 1,
            ..CallFrame::default()
        };
        let result = stopped.call(tid, dlopen, &frame, DLOPEN_TIMEOUT)?;
        stopped.release()?;
        // mutate: M5 (a null dlopen result is taken as success).
        if result.rax == 0 {
            return Err(HostError::Inject(
                "dlopen returned null in the target (see the target's loader diagnostics)".into(),
            ));
        }
        let mut stream = server.accept_with_timeout(CONNECT_TIMEOUT)?;
        let handshake = wire::handshake(&mut stream)?;
        Ok(Injected {
            pid,
            stream,
            handshake,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn inject_only_a_64_bit_x86_64_elf_is_supported() {
            assert!(is_supported_elf(Arch::X86_64, Container::Elf64));
            assert!(!is_supported_elf(Arch::X86, Container::Elf32));
            assert!(!is_supported_elf(Arch::Other("aarch64"), Container::Elf64));
            assert!(!is_supported_elf(Arch::X86_64, Container::Elf32));
        }

        #[test]
        fn inject_refuses_a_non_positive_pid_and_a_missing_payload() {
            let missing = Path::new("/nonexistent/libkotama_payload.so");
            let err = match inject(missing, 0) {
                Err(err) => err,
                Ok(_) => panic!("pid 0 was accepted"),
            };
            assert!(err.to_string().contains("pid must be positive"), "{err}");
            let err = match inject(missing, 1) {
                Err(err) => err,
                Ok(_) => panic!("a missing payload was accepted"),
            };
            assert!(err.to_string().contains("not a regular file"), "{err}");
        }

        #[test]
        fn inject_enforces_the_255_byte_path_bound() {
            let at_bound = format!("/tmp/{}.so", "a".repeat(255 - 8));
            assert_eq!(at_bound.len(), 255);
            let err = match inject(Path::new(&at_bound), 1) {
                Err(err) => err,
                Ok(_) => panic!("a 255-byte payload path was rejected as too long"),
            };
            assert!(err.to_string().contains("not a regular file"), "{err}");
            let over = format!("/tmp/{}.so", "a".repeat(256 - 8));
            assert_eq!(over.len(), 256);
            let err = match inject(Path::new(&over), 1) {
                Err(err) => err,
                Ok(_) => panic!("an over-long payload path was accepted"),
            };
            assert!(err.to_string().contains("at most 255"), "{err}");
        }

        #[test]
        fn inject_refuses_a_relative_payload_path() {
            let err = match inject(Path::new("payload.so"), 1) {
                Err(err) => err,
                Ok(_) => panic!("a relative payload path was accepted"),
            };
            assert!(
                err.to_string().contains("must be an absolute path"),
                "{err}"
            );
        }

        #[test]
        fn inject_refuses_a_non_utf8_payload_path() {
            use std::os::unix::ffi::OsStrExt;
            let raw = std::ffi::OsStr::from_bytes(b"/tmp/\xff.so");
            let err = match inject(Path::new(raw), 1) {
                Err(err) => err,
                Ok(_) => panic!("a non-UTF-8 payload path was accepted"),
            };
            assert!(err.to_string().contains("not valid UTF-8"), "{err}");
        }

        #[test]
        fn inject_refuses_a_directory_as_payload() {
            let err = match inject(Path::new("/"), 1) {
                Err(err) => err,
                Ok(_) => panic!("a directory was accepted as a payload"),
            };
            assert!(err.to_string().contains("not a regular file"), "{err}");
        }

        /// 一个能打开的普通文件但不是可装载 DSO（`/bin/sh` 是 PIE 可执行文件）：
        /// `dlopen` 返回空，注入在放开目标后按名报出，目标仍活着。
        #[test]
        fn inject_reports_a_dlopen_null_without_a_loadable_payload() {
            let payload = Path::new("/bin/sh");
            if !payload.is_file() {
                eprintln!("skip: /bin/sh is missing");
                return;
            }
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let err = match inject(payload, pid) {
                Err(err) => err,
                Ok(_) => panic!("dlopen of /bin/sh did not fail"),
            };
            assert!(err.to_string().contains("dlopen returned null"), "{err}");
            assert!(target_is_alive(pid), "the target survives a failed dlopen");
        }

        /// 真跑 e2e（宿主机 + KOTAMA_LIVE_E2E=1 + KOTAMA_PAYLOAD_SO 指向已构建的 .so）：
        /// 对一个正在 nanosleep 的普通进程 dlopen 载荷 → 载荷回连 → 握手 → identify。
        #[test]
        fn live_e2e_inject_into_a_running_target() {
            if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
                eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
                return;
            }
            let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
                eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
                return;
            };
            let payload = std::fs::canonicalize(&payload)
                .unwrap_or_else(|_| std::path::PathBuf::from(payload));
            let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
                eprintln!("skip: no cc to build the target");
                return;
            };
            let pid = spawned.pid();
            let injected = inject(&payload, pid).expect("inject the payload");
            assert_eq!(injected.pid, pid);
            assert!(
                injected
                    .handshake
                    .supports(kotama_proto::Capability::Identify),
                "the payload should declare identify"
            );
            let mut stream = injected.stream;
            let reported = wire::identify(&mut stream, &injected.handshake).expect("identify");
            assert_eq!(reported, pid as u32, "the payload reports the target pid");
            drop(stream);
            assert!(target_is_alive(pid), "the injected target stays alive");
        }

        /// `/proc/<pid>/stat` 的状态位不是 Z（僵尸也还在 /proc 里，存在不等于活着）。
        fn target_is_alive(pid: i32) -> bool {
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                return false;
            };
            stat.rfind(')')
                .and_then(|close| stat[close + 1..].trim_start().chars().next())
                .is_some_and(|state| state != 'Z')
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use imp::Injected;

/// 把 `payload` 注入已有 pid——见模块文档。（Linux x86_64 实现；其余 Linux 架构返回 Unsupported。）
///
/// # Errors
/// 见 `imp::inject`。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inject(payload: &std::path::Path, pid: i32) -> Result<Injected, crate::HostError> {
    imp::inject(payload, pid)
}

/// 非 x86_64 Linux 上的占位返回值（`inject` 恒返回 Unsupported）。
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub struct Injected {
    /// 被注入的目标。
    pub pid: i32,
    /// 与目标内载荷的流。
    pub stream: std::os::unix::net::UnixStream,
    /// 载荷的握手。
    pub handshake: kotama_proto::Handshake,
}

/// 非 x86_64 的 Linux 桩。
///
/// # Errors
/// 恒为 `Unsupported`。
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub fn inject(_payload: &std::path::Path, _pid: i32) -> Result<Injected, crate::HostError> {
    Err(crate::HostError::Unsupported(
        "Linux injection is x86_64 only",
    ))
}
