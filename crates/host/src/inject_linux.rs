//! Linux 注入器（B 路线 B3，2026-12-31）：对已有 pid 停全线程 → 远程调 `libc.so.6!dlopen`
//! 把载荷 `.so` 送进目标（载荷的 `.init_array` 回连）→ 接手回连流并握手。
//!
//! 边界照裁决：只对**显式 pid** 动作（没有自动扫描 / 批量）；只支持 64 位 x86_64 的
//! glibc-dynamic ELF 目标（静态 / musl 没有 `libc.so.6!dlopen`，按名拒）；同 uid 门与
//! ptrace 权限在 [`remote::Stopped::seize`] 里（跨用户 / Yama 被拒按名报，不提权不绕）。
//! 路径经目标栈上的 scratch 区传入 `dlopen`（`CallFrame::scratch` 256 字节，含结尾 NUL）。
//!
//! 已知边界：`dlopen` 会拿目标自己的动态装载锁——若另一线程被停在装载锁 / malloc 锁里，
//! 远程 `dlopen` 会等到调用超时（`call` 的 deadline）后按名失败、目标线程随后被 detach 继续。

#![allow(unsafe_code)] // libc 常量。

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
    /// mutate: M1 (a non-ELF or non-x86_64 target passes the gate).
    fn is_supported_elf(arch: Arch, container: Container) -> bool {
        arch == Arch::X86_64 && container == Container::Elf64
    }

    /// 把 `payload` 注入已有 pid：建回连监听 → 停全线程 → 远程 `dlopen(payload, RTLD_NOW)`
    /// → 放开线程 → 等载荷回连 → 握手。
    ///
    /// # Errors
    /// pid 非正 / 不是 64 位 x86_64 glibc 动态 ELF；载荷路径不存在或过长；回连 socket
    /// 已存在；ptrace 被拒；`dlopen` 超时或返回空；载荷不连接或握手失败。
    pub fn inject(payload: &Path, pid: i32) -> Result<Injected, HostError> {
        if pid <= 0 {
            return Err(HostError::Inject(format!("pid must be positive: {pid}")));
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
        let main = live_main_elf(&process)?;
        if !is_supported_elf(main.arch, main.container) {
            return Err(HostError::Inject(format!(
                "injection needs a 64-bit x86_64 ELF target, got {:?} {:?} ({})",
                main.arch, main.container, main.path
            )));
        }
        let dlopen = remote_symbol(&process, "libc.so.6!dlopen")
            .map_err(|e| {
                HostError::Inject(format!(
                    "libc.so.6!dlopen is not available: {e} (static or non-glibc targets are not supported)"
                ))
            })?
            .into_iter()
            .find(|symbol| !symbol.is_ifunc_resolver)
            .ok_or_else(|| {
                HostError::Inject(
                    "libc.so.6!dlopen resolved only to an IFUNC resolver, not an implementation".into(),
                )
            })?;
        let mut server = UnixSocketServer::for_pid(pid)?;
        let mut stopped = Stopped::seize(pid)?;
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
        let result = stopped.call(tid, dlopen.address, &frame, DLOPEN_TIMEOUT)?;
        stopped.release()?;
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
        fn inject_refuses_a_payload_path_longer_than_the_scratch() {
            let long = format!("/tmp/{}.so", "a".repeat(260));
            let err = match inject(Path::new(&long), 1) {
                Err(err) => err,
                Ok(_) => panic!("an over-long payload path was accepted"),
            };
            assert!(err.to_string().contains("at most 255"), "{err}");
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
            assert!(
                std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "the injected target stays alive"
            );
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
