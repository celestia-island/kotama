//! Linux 载荷回连的默认通道：按目标 pid 命名的 Unix socket 服务端（B 路线）。
//!
//! 对**已在跑**的 pid 注入时，目标无法再读环境变量，载荷改用自身 pid 推默认路径
//! （[`kotama_proto::payload_socket_path`]）。本模块是它的宿主端对称件：注入前先
//! [`UnixSocketServer::for_pid`] 建好监听，等目标内的载荷连回来：
//!
//! - 路径由同一公式推（`$XDG_RUNTIME_DIR/kotama-payload-<pid>.sock`，否则
//!   `/tmp/kotama-payload-<uid>-<pid>.sock`）；
//! - socket 建好即收紧到 `0600`（同 uid 才连得上；公共目录下再加一道 `SO_PEERCRED`）；
//! - accept 时核 `SO_PEERCRED`：**只收目标 pid、只收同 uid**——别的进程抢先连进来会被
//!   丢开而不是被当成目标；交出的流是阻塞的（监听在本模块里是轮询的）；
//! - 路径已存在时**拒绝**（不删别人的 socket）；drop 时按绑定时记下的 dev/ino 卸掉
//!   自己的 socket。
//!
//! 与 Windows 的 [`crate::pipe::NamedPipeServer::for_pid`] 同形：都先有服务端、再由
//! 目标内载荷回连、都只认目标 pid 的客户端。

#![allow(unsafe_code)] // SO_PEERCRED / getuid 是 C ABI；逐处 SAFETY 注。

use std::ffi::OsStr;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::HostError;

/// accept 轮询间隔（与窗口侧的 20 ms 同量级）。
const ACCEPT_POLL_MS: u64 = 20;

/// 对端凭据（`SO_PEERCRED`）：连进来的进程是谁。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerCreds {
    pid: i32,
    uid: u32,
}

/// Whether a connecting peer is the target we started the listener for.
///
/// mutate: M4 (the uid is not checked: another user's process passes) / M5 (the pid is not checked: any process of the same uid passes).
fn is_expected_peer(cred: PeerCreds, expected_uid: u32, expected_pid: i32) -> bool {
    cred.uid == expected_uid && cred.pid == expected_pid
}

fn own_uid() -> u32 {
    // SAFETY: getuid is always valid.
    unsafe { libc::getuid() }
}

/// 目标进程的环境块（`/proc/<pid>/environ`），同 uid 可读；读不到（无此 pid /
/// 非 dumpable / 跨 uid）返回 `None`。
fn target_environ(pid: i32) -> Option<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/environ")).ok()
}

/// 从 NUL 分隔的环境块里取 `XDG_RUNTIME_DIR`。
///
/// mutate: M12 (the variable name is not matched: a target's runtime dir is never seen).
fn runtime_dir_from_environ(data: &[u8]) -> Option<std::ffi::OsString> {
    for entry in data.split(|byte| *byte == 0) {
        if let Some(value) = entry.strip_prefix(b"XDG_RUNTIME_DIR=") {
            return Some(OsStringExt::from_vec(value.to_vec()));
        }
    }
    None
}

/// The kernel's record of the other end, or `None` when it will not say.
fn peer_creds(stream: &UnixStream) -> Option<PeerCreds> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd; cred is writable for len bytes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(PeerCreds {
        pid: cred.pid,
        uid: cred.uid,
    })
}

/// 为既有目标 pid 建的默认回连监听：只收该 pid 的客户端。
pub struct UnixSocketServer {
    listener: UnixListener,
    path: PathBuf,
    bound: (u64, u64),
    expected_pid: i32,
    expected_uid: u32,
}

impl UnixSocketServer {
    /// 按默认公式（`XDG_RUNTIME_DIR` / `/tmp` 回落）为目标 pid 建监听。
    ///
    /// # Errors
    /// pid 非正、路径已存在（另一个会话正在注入同一 pid，或残留了旧 socket），
    /// 或 bind / 收紧权限失败。
    pub fn for_pid(pid: i32) -> Result<Self, HostError> {
        // 同 uid 不保证同 env：目标可能由 cron / systemd-run / env -i 起。优先读
        // 目标自己的 /proc/<pid>/environ 取 XDG_RUNTIME_DIR（读不到时才退回宿主 env，
        // 那种情况下两端可能不同目录，见文档的 caveat）。
        let runtime = match target_environ(pid) {
            Some(data) => runtime_dir_from_environ(&data),
            None => std::env::var_os("XDG_RUNTIME_DIR"),
        };
        Self::for_pid_in(pid, runtime.as_deref())
    }

    /// 同 [`Self::for_pid`]，会话目录由调用方给（测试用独立目录，免得串到真实
    /// `XDG_RUNTIME_DIR`）。
    ///
    /// # Errors
    /// 同 [`Self::for_pid`]。
    pub fn for_pid_in(pid: i32, runtime_dir: Option<&OsStr>) -> Result<Self, HostError> {
        // mutate: M11 (a non-positive pid is accepted)
        if pid <= 0 {
            return Err(HostError::Proc(format!("pid must be positive: {pid}")));
        }
        let uid = own_uid();
        let path = kotama_proto::payload_socket_path(runtime_dir, pid as u32, uid);
        Self::bind(&path, pid, uid)
    }

    fn bind(path: &Path, expected_pid: i32, expected_uid: u32) -> Result<Self, HostError> {
        let listener = UnixListener::bind(path).map_err(|e| {
            HostError::Proc(format!(
                "bind {}: {e} (another session may be injecting this pid, or a stale socket remains)",
                path.display()
            ))
        })?;
        // mutate: M6 (the socket keeps the default permissions instead of 0600)
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(HostError::Proc(format!("chmod {}: {e}", path.display())));
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => meta,
            Ok(_) => {
                let _ = std::fs::remove_file(path);
                return Err(HostError::Proc(format!(
                    "{} is not a socket after bind",
                    path.display()
                )));
            }
            Err(e) => {
                let _ = std::fs::remove_file(path);
                return Err(HostError::Proc(format!("stat {}: {e}", path.display())));
            }
        };
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            bound: (meta.dev(), meta.ino()),
            expected_pid,
            expected_uid,
        })
    }

    /// 建监听的路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 等目标 pid 的载荷连回来；不在窗口内的连接（别的 pid / 别的 uid）被丢开，
    /// 继续等到超时。
    ///
    /// # Errors
    /// 窗口内没有合格的对端，或监听出了错。
    pub fn accept_with_timeout(&mut self, timeout: Duration) -> Result<UnixStream, HostError> {
        self.listener
            .set_nonblocking(true)
            .map_err(|e| HostError::Proc(format!("listener nonblocking: {e}")))?;
        let deadline = Instant::now() + timeout;
        let mut rejected = 0u32;
        let outcome = loop {
            if Instant::now() >= deadline {
                break Err(HostError::Proc(format!(
                    "accept timeout on {} (expected pid {} uid {}; rejected {} connection(s))",
                    self.path.display(),
                    self.expected_pid,
                    self.expected_uid,
                    rejected
                )));
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    // mutate: M7 (a connection from another pid or uid is accepted)
                    if peer_creds(&stream).is_some_and(|cred| {
                        is_expected_peer(cred, self.expected_uid, self.expected_pid)
                    }) {
                        let _ = stream.set_nonblocking(false);
                        break Ok(stream);
                    }
                    rejected += 1;
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(err) => {
                    break Err(HostError::Proc(format!(
                        "accept on {}: {err}",
                        self.path.display()
                    )));
                }
            }
        };
        let _ = self.listener.set_nonblocking(false);
        outcome
    }
}

impl Drop for UnixSocketServer {
    fn drop(&mut self) {
        // 只卸自己 bind 的那个 socket（dev/ino 对得上）；换过文件就不碰。
        // mutate: M10 (the dev/ino guard is dropped: a foreign file at the path is removed)
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if (meta.dev(), meta.ino()) == self.bound {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_runtime_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kotama-uds-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("runtime dir");
        dir
    }

    #[test]
    fn uds_server_binds_a_0600_socket_at_the_target_pid_path() {
        let dir = unique_runtime_dir("bind");
        let pid = std::process::id() as i32;
        let server = UnixSocketServer::for_pid_in(pid, Some(dir.as_os_str())).expect("bind");
        let path = server.path().to_path_buf();
        assert_eq!(path, dir.join(format!("kotama-payload-{pid}.sock")));
        let meta = std::fs::symlink_metadata(&path).expect("stat");
        assert!(meta.file_type().is_socket(), "must be a socket");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "only the owner may connect"
        );
        drop(server);
        assert!(!path.exists(), "drop removes its own socket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_accept_takes_the_expected_peer_and_rejects_anything_else() {
        assert!(is_expected_peer(PeerCreds { pid: 7, uid: 1000 }, 1000, 7));
        assert!(
            !is_expected_peer(PeerCreds { pid: 7, uid: 0 }, 1000, 7),
            "another uid is not the target"
        );
        assert!(
            !is_expected_peer(PeerCreds { pid: 8, uid: 1000 }, 1000, 7),
            "another pid is not the target"
        );
        let dir = unique_runtime_dir("accept");
        let pid = std::process::id() as i32;
        let mut server = UnixSocketServer::for_pid_in(pid, Some(dir.as_os_str())).expect("bind");
        let _client = UnixStream::connect(server.path()).expect("connect");
        let _accepted = server
            .accept_with_timeout(std::time::Duration::from_secs(1))
            .expect("the process itself is the expected peer");
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_a_connection_from_another_pid_is_dropped_and_accept_times_out() {
        let dir = unique_runtime_dir("wrong-pid");
        let own = std::process::id() as i32;
        let other = own + 1;
        let mut server = UnixSocketServer::for_pid_in(other, Some(dir.as_os_str())).expect("bind");
        let _client = UnixStream::connect(server.path()).expect("connect");
        let err = server
            .accept_with_timeout(std::time::Duration::from_millis(200))
            .expect_err("a connection of another pid must not be accepted");
        let text = err.to_string();
        assert!(text.contains("rejected 1 connection"), "{text}");
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_for_pid_refuses_a_path_someone_else_left_behind() {
        let dir = unique_runtime_dir("stale");
        let pid = std::process::id() as i32;
        let path = dir.join(format!("kotama-payload-{pid}.sock"));
        std::fs::write(&path, b"not ours").expect("write");
        assert!(UnixSocketServer::for_pid_in(pid, Some(dir.as_os_str())).is_err());
        assert!(path.exists(), "a foreign file at the path is never removed");
        assert!(UnixSocketServer::for_pid_in(0, Some(dir.as_os_str())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_runtime_dir_from_environ_names_the_runtime_dir() {
        let data = b"HOME=/home/x\0XDG_RUNTIME_DIR=/run/user/1000\0LANG=C\0";
        assert_eq!(
            runtime_dir_from_environ(data),
            Some(std::ffi::OsString::from("/run/user/1000"))
        );
        assert_eq!(runtime_dir_from_environ(b"HOME=/home/x\0"), None);
        assert_eq!(
            runtime_dir_from_environ(b"XDG_RUNTIME_DIR=\0"),
            Some(std::ffi::OsString::new())
        );
    }

    #[test]
    fn uds_drop_keeps_a_foreign_file_that_replaced_its_path() {
        let dir = unique_runtime_dir("drop-guard");
        let pid = std::process::id() as i32;
        let server = UnixSocketServer::for_pid_in(pid, Some(dir.as_os_str())).expect("bind");
        let path = server.path().to_path_buf();
        std::fs::remove_file(&path).expect("unlink socket");
        std::fs::write(&path, b"foreign").expect("write foreign");
        drop(server);
        assert_eq!(
            std::fs::read(&path).expect("foreign file remains"),
            b"foreign"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 真跑 e2e（宿主机 + `KOTAMA_LIVE_E2E=1` + `KOTAMA_PAYLOAD_SO` + 已构建的 `spin`
    /// 夹具）：子进程只拿 `LD_PRELOAD` 与 `XDG_RUNTIME_DIR`（**没有**
    /// `KOTAMA_PAYLOAD_SOCKET`），宿主在它起跑后按 pid 建默认监听——载荷必须自己
    /// 推路径连回来并完成握手。
    #[test]
    fn uds_live_e2e_payload_reconnects_to_its_default_pid_socket() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        let payload = std::fs::canonicalize(&payload).unwrap_or_else(|_| PathBuf::from(payload));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-linux-gnu/-O2/spin");
        if !fixture.exists() {
            if std::env::var_os("KOTAMA_REQUIRE_FIXTURES").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                panic!("required fixture missing: {}", fixture.display());
            }
            eprintln!("skip: fixture spin is not built (run build_fixtures.py)");
            return;
        }
        let dir = unique_runtime_dir("reconnect");
        let mut child = std::process::Command::new(&fixture)
            .arg("8")
            .env("LD_PRELOAD", &payload)
            .env("XDG_RUNTIME_DIR", &dir)
            .env_remove("KOTAMA_PAYLOAD_SOCKET")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn target");
        let pid = child.id() as i32;
        let mut server = UnixSocketServer::for_pid_in(pid, Some(dir.as_os_str())).expect("bind");
        let mut stream = server
            .accept_with_timeout(Duration::from_secs(5))
            .expect("payload connects to its default pid socket");
        let ack = crate::wire::request(
            &mut stream,
            &kotama_proto::Request::Hello(kotama_proto::Handshake {
                proto_version: kotama_proto::PROTO_VERSION,
                abi_version: kotama::ABI_VERSION,
                capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
            }),
        )
        .expect("handshake");
        assert!(
            matches!(ack, kotama_proto::Response::HelloAck(_)),
            "unexpected handshake reply: {ack:?}"
        );
        let _ = child.kill();
        let _ = child.wait();
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
