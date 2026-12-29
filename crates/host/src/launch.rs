//! own-launch 注入车道：宿主预监听 unix socket → `LD_PRELOAD` 拉起目标 → 载荷回连 →
//! 按协议握手并经**进程内**通道读内存。
//!
//! 这是 P2 注入矩阵的 Linux own-launch 项闭环：载荷是我们编译的 cdylib
//! （`kotama-payload`），`bootstrap` 只在 `.init_array` 登记，线程连回本监听器。
//! 只读方法集（Hello / ListModules / ReadMemory）；写方法随宿主 capability 门禁成对开放。

use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;

use kotama_proto::Capability;
use kotama_proto::Handshake;
use kotama_proto::Request;
use kotama_proto::Response;

use crate::wire;
use crate::HostError;

/// 一次 own-launch 会话的报告。
#[derive(Clone, Debug)]
pub struct LaunchReport {
    /// 目标 PID。
    pub pid: i32,
    /// 载荷上报的能力。
    pub capabilities: Vec<Capability>,
    /// 载荷枚举的模块数。
    pub module_count: usize,
    /// 主映像（命令里的那个文件）在载荷视角的基址。
    pub image_base: Option<u64>,
    /// 经载荷读回的主映像头 4 字节（ELF 应为 `7f 45 4c 46`）。
    pub image_magic: Option<Vec<u8>>,
}

/// 产物：目标子进程 + 会话流（调用方决定何时收尾）。
pub struct Launched {
    /// 目标子进程。
    pub child: Child,
    /// 与载荷的帧流。
    pub stream: UnixStream,
    /// 目标的 stdout，只有 [`launch_piped`] 给；[`launch`] 把它丢进 `/dev/null`。
    pub stdout: Option<std::process::ChildStdout>,
    /// socket 路径（Drop 清理）。
    socket: PathBuf,
}

impl Drop for Launched {
    fn drop(&mut self) {
        // The target goes with the handle: a test that panics mid-session would
        // otherwise leave a hookme looping on the box until something reaped it.
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// 以 `LD_PRELOAD=<payload>` 拉起 `command`，等载荷回连并完成握手。
///
/// 一次 `launch` 用的 socket 路径：进程 id + 调用序号。
///
/// 序号而不是随机数，是因为失败信息要能复算出同一个路径；进程 id 单独不够——
/// 同一测试二进制把测试跑成同进程的线程，只按 PID 命名会让两次并发 `launch`
/// 抢同一个文件（一个 `bind` 成功、另一个 `Address already in use`，或者 `accept`
/// 落到错的 listener 上）。
fn socket_path_for(serial: u64) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "kotama-launch-{}-{serial}.sock",
        std::process::id()
    ))
}

/// # Errors
/// socket 绑定 / 子进程拉起 / 握手超时或版本不匹配。
pub fn launch(payload: &str, command: &[String]) -> Result<Launched, HostError> {
    launch_with(payload, command, Stdio::null(), Stdio::null())
}

/// 同 [`launch`]，但目标的 stdout 接管为管道（[`Launched::stdout`]），给要看目标
/// 输出的 e2e 用。
///
/// # Errors
/// 同 [`launch`]。
pub fn launch_piped(payload: &str, command: &[String]) -> Result<Launched, HostError> {
    launch_with(payload, command, Stdio::piped(), Stdio::null())
}

/// 同 [`launch`]，但目标的 stdout / stderr **原样继承**给调用方的终端：给把目标
/// 当前台程序跑的调用方（`kotama live speed`）用——目标自己的输出不该被丢掉，
/// 也不该由宿主转发。[`Launched::stdout`] 为 `None`。
///
/// # Errors
/// 同 [`launch`]。
pub fn launch_inherit(payload: &str, command: &[String]) -> Result<Launched, HostError> {
    launch_with(payload, command, Stdio::inherit(), Stdio::inherit())
}

fn launch_with(
    payload: &str,
    command: &[String],
    stdout: Stdio,
    stderr: Stdio,
) -> Result<Launched, HostError> {
    // One socket per *call*, not per process: the test binary runs its tests as
    // threads of one process, so a PID-only name makes two concurrent launches race
    // for the same path — one binds, the other gets `Address already in use` or an
    // `accept` that lands on the wrong listener.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let socket = socket_path_for(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)
        .map_err(|e| HostError::Proc(format!("bind {}: {e}", socket.display())))?;

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .env("LD_PRELOAD", payload)
        .env("KOTAMA_PAYLOAD_SOCKET", &socket)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| {
            // No `Launched` exists yet to drop the socket: this branch owns it.
            let _ = std::fs::remove_file(&socket);
            HostError::Process(format!("spawn {:?}: {e}", command[0]))
        })?;
    let stdout = child.stdout.take();
    let _pid = child.id() as i32;

    // 接线窗口：载荷 25ms×200 重试连接，这里给 15s 上限。
    let (stream, _) = match accept_with_timeout(&listener, std::time::Duration::from_secs(15)) {
        Ok(accepted) => accepted,
        Err(e) => {
            // The target goes with the attempt: kill AND reap (a kill alone leaves a
            // zombie until this process exits), and the socket file goes too — no
            // `Launched` exists yet to drop it. A target that exits before the payload
            // thread connects lands here as well, which is why the error names the
            // connect window rather than the target.
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&socket);
            return Err(HostError::Proc(format!(
                "payload did not connect within 15s (a target that exits too quickly does the same): {e}"
            )));
        }
    };

    let mut launched = Launched {
        child,
        stream,
        stdout,
        socket,
    };
    // 握手：版本不匹配 = 拒绝（无回退）。
    let ack = wire::request(
        &mut launched.stream,
        &Request::Hello(Handshake {
            proto_version: kotama_proto::PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
        }),
    )?;
    match ack {
        Response::HelloAck(handshake) => {
            if handshake.proto_version != kotama_proto::PROTO_VERSION {
                let _ = launched.child.kill();
                return Err(HostError::Process(format!(
                    "payload proto {} != host {}",
                    handshake.proto_version,
                    kotama_proto::PROTO_VERSION
                )));
            }
        }
        Response::Error { code, message } => {
            let _ = launched.child.kill();
            return Err(HostError::Process(format!(
                "handshake rejected: {code} {message}"
            )));
        }
        other => {
            let _ = launched.child.kill();
            return Err(HostError::Process(format!(
                "unexpected handshake reply: {other:?}"
            )));
        }
    }
    Ok(launched)
}

/// 完成一次「模块枚举 + 主映像头读回」巡检并产出报告。
///
/// # Errors
/// 任一请求失败。
pub fn probe(launched: &mut Launched, command: &[String]) -> Result<LaunchReport, HostError> {
    let modules = match wire::request(&mut launched.stream, &Request::ListModules)? {
        Response::Modules(modules) => modules,
        Response::Error { code, message } => {
            return Err(HostError::Proc(format!("list_modules: {code} {message}")))
        }
        other => return Err(HostError::Proc(format!("unexpected reply: {other:?}"))),
    };
    let module_count = modules.len();
    let main_path = std::path::Path::new(&command[0])
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(&command[0]));
    let image_base = modules
        .iter()
        .find(|module| {
            std::path::Path::new(&module.path)
                .canonicalize()
                .map(|p| p == main_path)
                .unwrap_or(module.path == command[0])
        })
        .map(|module| module.base);

    let image_magic = image_base.and_then(|base| {
        match wire::request(
            &mut launched.stream,
            &Request::ReadMemory {
                address: base,
                length: 4,
            },
        ) {
            Ok(Response::Memory(bytes)) => Some(bytes),
            _ => None,
        }
    });

    // 能力从握手缓存在流里拿不到（无状态帧）——再要一次 Hello 不合适；报告里带载荷
    // 声明的静态能力集即可（与 payload 源一致）。
    Ok(LaunchReport {
        pid: launched.child.id() as i32,
        capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
        module_count,
        image_base,
        image_magic,
    })
}

fn accept_with_timeout(
    listener: &UnixListener,
    timeout: std::time::Duration,
) -> Result<(UnixStream, std::os::unix::net::SocketAddr), HostError> {
    listener
        .set_nonblocking(true)
        .map_err(|e| HostError::Proc(format!("listener nonblocking: {e}")))?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok(pair) => {
                let _ = listener.set_nonblocking(false);
                return Ok(pair);
            }
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(HostError::Proc("accept timeout".into()));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(err) => return Err(HostError::Proc(format!("accept: {err}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 同进程里的两次 `launch` 必须拿到两个不同路径——测试二进制把测试跑成线程，
    /// PID 相同。只按 PID 命名会让并发 `launch` 抢同一个 socket 文件。
    #[test]
    fn each_launch_call_gets_its_own_socket_path() {
        assert_ne!(socket_path_for(0), socket_path_for(1));
        assert_eq!(
            socket_path_for(7),
            socket_path_for(7),
            "deterministic per serial"
        );
    }

    /// 夹具定位：缺失时按 `KOTAMA_REQUIRE_FIXTURES` 决定跳过还是失败（与 `lib.rs` 的
    /// `fixture()` 同一约定）。
    fn fixture(rel: &str) -> Option<std::path::PathBuf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated")
            .join(rel);
        if path.exists() {
            Some(path)
        } else if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
            panic!(
                "required fixture missing: {}; run build_fixtures.py",
                path.display()
            );
        } else {
            None
        }
    }
    /// own-launch e2e（宿主机 + `KOTAMA_LIVE_E2E=1` + `KOTAMA_PAYLOAD_SO` 指向已构建的
    /// `libkotama_payload.so`）：LD_PRELOAD 注入 → 握手 → 载荷枚举模块 → 经**进程内**
    /// 通道读回主映像的 ELF 头。
    #[test]
    fn live_e2e_own_launch_payload_roundtrip() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        let Some(fixture) = fixture("x86_64-linux-gnu/-O2/spin") else {
            eprintln!("skip: fixture spin is not built (run build_fixtures.py)");
            return;
        };
        let command = vec![
            fixture
                .canonicalize()
                .unwrap_or(fixture)
                .to_string_lossy()
                .into_owned(),
            "8".into(),
        ];

        let mut launched = launch(&payload, &command).expect("launch with payload");
        let report = probe(&mut launched, &command).expect("probe");
        let _ = launched.child.kill();
        let _ = launched.child.wait();

        assert!(report.module_count > 0, "payload saw no modules");
        let base = report.image_base.expect("main image module found");
        let magic = report.image_magic.expect("read back image head");
        assert_eq!(
            &magic, b"\x7fELF",
            "in-process read must return the ELF head"
        );
        assert!(base > 0);
    }
    /// own-launch e2e：拉起目标 → 握手 → `AllocExec` 在**主映像**旁边拿一页，断言它落在
    /// rel32 内；另一条断言钉住 `near` 取的是目标映像而不是载荷自己。
    ///
    /// 后一条是必要的：距离断言只要求「分配页靠近 `near`」，把 `near` 退回
    /// `modules.first()` 的载荷基址，分配页照样落在它旁边、断言照样成立——
    /// 钉住 `near` 是目标映像的，只能是「两者相距甚远」这一条。
    #[test]
    fn live_e2e_alloc_exec_lands_within_rel32_of_the_main_image() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        // `LD_PRELOAD` resolves a relative path against the *child's* working
        // directory, which under `cargo test` is the crate directory — not the
        // workspace root the caller typed the path at. Absolute it here.
        let payload = std::fs::canonicalize(&payload)
            .unwrap_or_else(|err| panic!("KOTAMA_PAYLOAD_SO={payload}: {err}"))
            .to_string_lossy()
            .into_owned();
        // A probe built here is the target: it needs no fixture lane, and its main
        // image is a plain PIE whose base the payload reports like any other.
        let Some(probe) = crate::test_support::nanosleeper_path() else {
            eprintln!("skip: no cc to build the nanosleeper probe");
            return;
        };
        let probe = probe.to_string_lossy().into_owned();
        let command = vec![probe.clone()];
        let mut launched = launch(&payload, &command).expect("launch with payload");
        let handshake = wire::handshake(&mut launched.stream).expect("second handshake");
        // The main image, not the payload's own `.so`: `list_modules` is ordered by
        // path, and the payload is the first entry there. Matching the path is what
        // makes `near` a stand-in for a target function.
        let near = read_main_image_base(&mut launched.stream, &command[0])
            .expect("the payload reports the main image");
        let trampoline = wire::alloc_exec(&mut launched.stream, &handshake, 64, near)
            .expect("the payload allocates a trampoline page");
        let distance = trampoline.abs_diff(near);
        assert!(
            distance < 0x8000_0000,
            "trampoline must sit within rel32 of the target: {distance:#x}"
        );
        // `near` must be the target's image, not the payload's `.so`: the executable
        // loads low, the payload in the loader's high region, so the two are far
        // apart even though each is close to its own allocation.
        let payload_base = read_main_image_base(&mut launched.stream, &payload)
            .expect("the payload reports its own mapping");
        assert!(
            near.abs_diff(payload_base) > 0x4000_0000,
            "near must be the target image, not the payload: near={near:#x} payload={payload_base:#x}"
        );
        let _ = launched.child.kill();
        let _ = launched.child.wait();
    }

    /// The whole hook chain over the wire, on Linux: the payload resolves a
    /// declared body and allocates the trampoline page itself, the host plans the
    /// jump through a relay and writes it. The target's behaviour changes - the
    /// beat prints the pid - and uninstall restores it.
    ///
    /// The body installed is `libc`'s `getpid`, not the payload's own: it has the
    /// target's C ABI, where the payload's body is a Rust fn over a `HookSlot` and
    /// what that is called as is still an open decision. Resolving the declared
    /// body is still exercised, so the protocol link is not skipped - only not
    /// jumped into. The Windows e2e writes a stub by hand into memory the host
    /// allocated; here the payload allocates, which is the shape the protocol was
    /// drawn for and the only one on this platform.
    ///
    /// The target is compiled on the spot with `-rdynamic`, so the entry is found
    /// by name through the same resolver a real session uses, not by scanning.
    ///
    /// mutate: hook-not-installed (an `install_hook` that writes nothing leaves the
    /// beat at its own value; the assertion below reads the target's stdout).
    #[test]
    fn live_e2e_a_hook_installed_over_the_wire_changes_the_target() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        let payload = std::fs::canonicalize(&payload).expect("payload path");

        let dir = std::env::temp_dir().join(format!("kotama-hook-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let source = dir.join("hookme.c");
        let binary = dir.join("hookme");
        std::fs::write(
            &source,
            concat!(
                "#include <stdio.h>\n#include <unistd.h>\n",
                "__attribute__((noinline, used)) int beat(int i) { volatile int t = i & 3; return t + 1; }\n",
                "int main(void) { for (int i = 0;; i++) { ",
                "printf(\"hookme: %d\\n\", beat(i)); fflush(stdout); usleep(100000); } return 0; }\n",
            ),
        )
        .expect("write source");
        // Skip only when there is no compiler to skip to; see `test_support::cc`.
        if crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-rdynamic"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            eprintln!("skip: no cc to build the hook target");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        let mut launched = launch_piped(
            payload.to_str().expect("utf-8 payload path"),
            &[binary.to_str().expect("utf-8 binary path").to_string()],
        )
        .expect("launch");
        let mut reader = std::io::BufReader::new(launched.stdout.take().expect("piped stdout"));
        let first = wait_first_beat(&mut reader);
        assert!(
            first.contains("hookme:"),
            "the target prints its beat: {first}"
        );

        // The entry, by name, through the resolver a real session uses.
        let pid = launched.child.id() as i32;
        let process = crate::TargetProcess::open(pid).expect("open hookme");
        let beat = crate::exports::remote_symbol(&process, "hookme!beat")
            .expect("resolve beat")
            .into_iter()
            .next()
            .expect("beat is exported");
        let entry = beat.address;

        // The hook body's address, from the payload, and a trampoline page it
        // allocates itself near the entry.
        let handshake = wire::handshake(&mut launched.stream).expect("second handshake");
        assert!(
            handshake.supports(Capability::InstallHook),
            "the payload declares install-hook"
        );
        // The protocol link is exercised for what it is - the payload names a body
        // - but the body installed is `libc`'s `getpid`, resolved by name like any
        // other symbol. It has the target's C ABI (`int f(int)` here: the argument
        // is ignored, the return value replaces the beat's), where the payload's
        // own body is a Rust fn over a `HookSlot` and what it is called as is an
        // open decision. So this e2e proves the chain and the relay against a
        // live target without depending on that decision.
        let declared = wire::resolve_hook_body(&mut launched.stream, &handshake, "double-the-tick")
            .expect("the payload resolves its declared body");
        assert!(declared != 0, "a resolved body has an address");
        let hook_body = crate::exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let trampoline = wire::alloc_exec(&mut launched.stream, &handshake, 64, entry)
            .expect("alloc the trampoline page");

        // The payload is mapped TiB from the executable it was preloaded into,
        // so the body is out of rel32 reach and the plan routes through a relay.
        // That is the case this e2e exists for; a near hook would not exercise it.
        assert!(
            hook_body.abs_diff(entry) > 0x8000_0000,
            "the fixture must need a relay: {hook_body:#x} vs {entry:#x}"
        );
        let code = process.read_absolute(entry, 16).expect("read the entry");
        let install =
            kotama_scan::install::plan(&code, &[], entry, hook_body, trampoline).expect("plan");
        assert!(
            install.trampoline.bytes.len() > install.original.len() + 5,
            "the plan carries a relay, not just the way back"
        );

        let session = crate::control::Session::with_write(process).expect("with_write");
        session.install_hook(&install).expect("install");
        let process = session.process();
        let jumped = process
            .read_absolute(entry, 5)
            .expect("read the entry back");
        assert_eq!(jumped, install.jump.bytes, "the entry holds the jump");
        // Where the entry jump lands, decoded from the bytes read back out of the
        // target - not from where the plan meant to put the relay.
        let displacement = i32::from_le_bytes([jumped[1], jumped[2], jumped[3], jumped[4]]);
        let lands_at = entry
            .wrapping_add(5)
            .wrapping_add(displacement as i64 as u64);
        let relay_at = lands_at;
        let relay = process
            .read_absolute(relay_at, 14)
            .expect("read the relay back");
        assert_eq!(
            &relay[..6],
            &[0xff, 0x25, 0x00, 0x00, 0x00, 0x00],
            "jmp [rip+0] is where the entry was pointed"
        );
        assert_eq!(
            &relay[6..],
            &hook_body.to_le_bytes(),
            "the relay names the hook body"
        );
        // With the hook in, the beat *is* getpid: a line the target prints carries
        // the pid in place of 1..=4. That is behaviour changed by the install, read
        // from the target's own stdout - not inferred from bytes. Read until one
        // does: the pipe may still hold a beat from before the install landed,
        // and asserting on exactly the next line would fail on timing, not on the
        // hook. (The Windows e2e reads the same way, for the same reason.)
        let pid = launched.child.id();
        let hooked = wait_for_beat(&mut reader, |line| {
            line.trim_end() == format!("hookme: {pid}")
        });
        assert!(hooked, "no beat printed the pid within 5s of the install");

        session.uninstall_hook(&install).expect("uninstall");
        let restored = process
            .read_absolute(entry, 5)
            .expect("read the entry again");
        assert_eq!(
            restored,
            install.original[..5],
            "the entry is its own again"
        );

        // And the beat is its own again - read until a line is, for the same reason.
        let back_to_own = wait_for_beat(&mut reader, is_own_line);
        assert!(back_to_own, "no beat of its own within 5s of the uninstall");

        let _ = launched.child.kill();
        let _ = launched.child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn wait_first_beat(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> String {
        use std::io::BufRead as _;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read a beat");
            assert!(n > 0, "the target closed stdout before its first beat");
            if line.contains("hookme:") {
                return line;
            }
            assert!(std::time::Instant::now() < deadline, "no beat within 15s");
        }
    }

    /// Read lines until one satisfies `want`, or 5s pass. Lines that do not are
    /// drained, not asserted on: a beat from before an install or uninstall
    /// landed may still be in the pipe.
    fn wait_for_beat(
        reader: &mut std::io::BufReader<std::process::ChildStdout>,
        want: impl Fn(&str) -> bool,
    ) -> bool {
        use std::io::BufRead as _;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read a beat");
            assert!(n > 0, "the target closed stdout");
            if want(&line) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
        }
    }

    /// The beat's own line is `hookme: N` with N in 1..=4.
    fn is_own_line(line: &str) -> bool {
        line.trim_end()
            .strip_prefix("hookme: ")
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| (1..=4).contains(&n))
    }

    /// The base of the module whose path matches `wanted`, fed by the payload.
    fn read_main_image_base(
        stream: &mut std::os::unix::net::UnixStream,
        wanted: &str,
    ) -> Option<u64> {
        let Response::Modules(modules) = wire::request(stream, &Request::ListModules).ok()? else {
            return None;
        };
        let wanted = std::path::Path::new(wanted)
            .canonicalize()
            .unwrap_or_else(|_| std::path::PathBuf::from(wanted));
        modules
            .iter()
            .find(|module| {
                std::path::Path::new(&module.path)
                    .canonicalize()
                    .map(|path| path == wanted)
                    .unwrap_or(false)
            })
            .map(|module| module.base)
    }
}

/// wine 宿主下的 windows 载荷会话（TCP 回环）。
pub struct WineLaunched {
    /// wine 子进程。
    pub child: Child,
    /// 与载荷的帧流（宿主侧 TCP）。
    pub stream: std::net::TcpStream,
    /// 监听端口（诊断用）。
    pub port: u16,
}

/// 在 wine 下以 `KOTAMA_PAYLOAD_TCP` 拉起目标并通过 **LoadLibrary 预载**载荷 dll。
///
/// wine 没有 `LD_PRELOAD` 的等价物，但宿主可以运行一个极小的 loader 子进程
/// （`kotama-load`）→ dll 的 `DllMain` 起线程回连宿主 TCP。这样载荷代码**真的在
/// 目标进程里跑**，与 linux 侧 own-launch 语义对齐。
///
/// # Errors
/// 监听 / 子进程 / 握手失败。
pub fn launch_wine(
    wine: &str,
    loader: &str,
    payload: &str,
    target: &[String],
) -> Result<WineLaunched, HostError> {
    // 端口：让内核挑一个空闲口再监听。
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| HostError::Proc(format!("tcp bind: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| HostError::Proc(format!("local_addr: {e}")))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| HostError::Proc(format!("nonblocking: {e}")))?;

    let mut child = Command::new(wine)
        .arg(loader)
        .arg(payload)
        .arg("--")
        .args(target)
        .env("KOTAMA_PAYLOAD_TCP", port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| HostError::Process(format!("spawn {wine}: {e}")))?;

    let stream =
        accept_tcp_with_timeout(&listener, std::time::Duration::from_secs(20)).map_err(|e| {
            let _ = child.kill();
            HostError::Proc(format!("payload did not connect over tcp: {e}"))
        })?;
    stream
        .set_nonblocking(false)
        .map_err(|e| HostError::Proc(format!("tcp blocking: {e}")))?;

    let mut launched = WineLaunched {
        child,
        stream,
        port,
    };
    match wire::request(
        &mut launched.stream,
        &Request::Hello(Handshake {
            proto_version: kotama_proto::PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
        }),
    )? {
        Response::HelloAck(_) => Ok(launched),
        Response::Error { code, message } => {
            let _ = launched.child.kill();
            Err(HostError::Process(format!(
                "handshake rejected: {code} {message}"
            )))
        }
        other => {
            let _ = launched.child.kill();
            Err(HostError::Process(format!(
                "unexpected handshake: {other:?}"
            )))
        }
    }
}

/// 对 windows 载荷做一次模块枚举巡检。
///
/// # Errors
/// 请求失败。
pub fn probe_wine(launched: &mut WineLaunched) -> Result<LaunchReport, HostError> {
    let modules = match wire::request(&mut launched.stream, &Request::ListModules)? {
        Response::Modules(modules) => modules,
        Response::Error { code, message } => {
            return Err(HostError::Proc(format!("list_modules: {code} {message}")))
        }
        other => return Err(HostError::Proc(format!("unexpected reply: {other:?}"))),
    };
    Ok(LaunchReport {
        pid: launched.child.id() as i32,
        capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
        module_count: modules.len(),
        image_base: modules.first().map(|module| module.base),
        image_magic: None,
    })
}

fn accept_tcp_with_timeout(
    listener: &std::net::TcpListener,
    timeout: std::time::Duration,
) -> Result<std::net::TcpStream, HostError> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(HostError::Proc("tcp accept timeout".into()));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(err) => return Err(HostError::Proc(format!("accept: {err}"))),
        }
    }
}

#[cfg(test)]
mod wine_tests {
    use super::*;

    /// wine 下 windows 载荷的 own-launch e2e（`KOTAMA_WINE_E2E=1`）。
    ///
    /// 依赖：`KOTAMA_WINE`（wine64 loader）、`KOTAMA_WINE_LOADER`（kotama-load.exe）、
    /// `KOTAMA_WINE_PAYLOAD`（kotama_agent.dll）。三者由 `tools/build_windows_agent.py`
    /// 产出。
    #[test]
    fn live_e2e_wine_payload_speaks_protocol() {
        if std::env::var_os("KOTAMA_WINE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_WINE_E2E=1 to run the wine payload e2e");
            return;
        }
        let Ok(wine) = std::env::var("KOTAMA_WINE") else {
            eprintln!("skip: set KOTAMA_WINE");
            return;
        };
        let Ok(loader) = std::env::var("KOTAMA_WINE_LOADER") else {
            eprintln!("skip: set KOTAMA_WINE_LOADER");
            return;
        };
        let Ok(payload) = std::env::var("KOTAMA_WINE_PAYLOAD") else {
            eprintln!("skip: set KOTAMA_WINE_PAYLOAD");
            return;
        };
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-windows-gnu/-O2/spin.exe")
            .canonicalize()
            .expect("fixture");
        // wine 要 windows 风格路径。
        let win_path = format!("Z:{}", fixture.to_string_lossy().replace('/', "\\"));
        let target = vec![win_path, "10".to_string()];

        let mut launched = launch_wine(&wine, &loader, &payload, &target).expect("wine launch");
        let report = probe_wine(&mut launched).expect("probe");
        let _ = launched.child.kill();
        let _ = launched.child.wait();

        assert!(report.module_count >= 1, "payload reported no modules");
        assert!(report.image_base.unwrap_or(0) > 0, "module base");
    }
}
