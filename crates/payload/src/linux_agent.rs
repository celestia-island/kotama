#![allow(unsafe_code)] // C ABI 边界；安全论据见各 SAFETY 注。

//! Linux 载荷注册与传输：`.init_array` + 裸 `pthread_create` + unix socket 回连。
//!
//! 回连路径两步：宿主任命的 `KOTAMA_PAYLOAD_SOCKET`（own-launch）优先；没有它时按自身
//! pid 推默认路径（[`kotama_proto::payload_socket_path`]，B 路线——对已在跑的 pid 注入时
//! 无法再给目标设环境变量）。公共目录的回落路径可能被同机别的用户抢先占住，所以连接建立后
//! 先核 `SO_PEERCRED`：服务端不是同 uid 就不服务，继续重试直到窗口结束。
//!
//! 安全论据见各 SAFETY 注；协议层在 crate 根（传输无关）。

use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// 接线窗口：25 ms × 200 次（5 s）。
const CONNECT_ATTEMPTS: u32 = 200;

/// 登记点：`.init_array` 在装载时调用（loader lock 内——只允许 pthread_create 这一件事）。
#[used]
#[link_section = ".init_array"]
static INIT: extern "C" fn() = bootstrap;

pub(crate) extern "C" fn bootstrap() {
    let mut thread = 0;
    // SAFETY: agent_entry is a C-compatible entry that takes no argument.
    unsafe {
        libc::pthread_create(
            &mut thread,
            std::ptr::null(),
            agent_entry,
            std::ptr::null_mut(),
        );
        libc::pthread_detach(thread);
    }
}

/// 回连路径：宿主命名了就用它（own-launch），没命名才按自身 pid 推默认路径。
///
/// mutate: M8 (the host-named socket is ignored in favour of the default path) / M13 (an empty named socket is honoured).
fn choose_reconnect_path(
    named: Option<&std::ffi::OsStr>,
    runtime_dir: Option<&std::ffi::OsStr>,
    pid: u32,
    uid: u32,
) -> PathBuf {
    match named {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => kotama_proto::payload_socket_path(runtime_dir, pid, uid),
    }
}

/// The path to connect to: the host's choice when it named one, else the
/// deterministic default for this pid.
fn reconnect_path() -> PathBuf {
    // SAFETY: getpid and getuid are always valid.
    let (pid, uid) = unsafe { (libc::getpid() as u32, libc::getuid()) };
    choose_reconnect_path(
        std::env::var_os("KOTAMA_PAYLOAD_SOCKET").as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        pid,
        uid,
    )
}

/// Whether a listening peer is trusted: it must run under our own uid.
///
/// mutate: M9 (a server of another uid is served).
fn same_user(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

/// The uid of the process behind the other end, or `None` when the kernel will not say.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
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
    (rc == 0).then_some(cred.uid)
}

/// pthread 入口：回到 Rust 世界（工作线程不再持有 loader lock）。
extern "C" fn agent_entry(_arg: *mut libc::c_void) -> *mut libc::c_void {
    let path = reconnect_path();
    // SAFETY: getuid is always valid.
    let own_uid = unsafe { libc::getuid() };
    for _ in 0..CONNECT_ATTEMPTS {
        if let Ok(stream) = UnixStream::connect(&path) {
            // A server of another uid means someone else holds the path: serve nothing.
            if peer_uid(&stream).is_some_and(|peer| same_user(peer, own_uid)) {
                super::serve(stream);
                return std::ptr::null_mut();
            }
            drop(stream);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    std::ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn uds_a_named_socket_wins_over_the_default_path() {
        let named = choose_reconnect_path(
            Some(std::ffi::OsStr::new("/run/user/1000/kotama-named.sock")),
            Some(std::ffi::OsStr::new("/run/user/1000")),
            4242,
            1000,
        );
        assert_eq!(
            named,
            PathBuf::from("/run/user/1000/kotama-named.sock"),
            "own-launch names the socket and it wins"
        );
        let default = choose_reconnect_path(
            None,
            Some(std::ffi::OsStr::new("/run/user/1000")),
            4242,
            1000,
        );
        assert_eq!(
            default,
            PathBuf::from("/run/user/1000/kotama-payload-4242.sock")
        );
        let had_none = choose_reconnect_path(None, None, 4242, 1000);
        assert_eq!(
            had_none,
            PathBuf::from("/tmp/kotama-payload-1000-4242.sock")
        );
        let empty = choose_reconnect_path(
            Some(std::ffi::OsStr::new("")),
            Some(std::ffi::OsStr::new("/run/user/1000")),
            4242,
            1000,
        );
        assert_eq!(
            empty,
            PathBuf::from("/run/user/1000/kotama-payload-4242.sock"),
            "an empty named socket falls back to the default path"
        );
    }

    #[test]
    fn uds_only_a_server_of_our_own_uid_is_served() {
        assert!(same_user(1000, 1000));
        assert!(!same_user(0, 1000), "root holding the path is refused");
        assert!(!same_user(1001, 1000));
    }

    #[test]
    fn uds_peer_uid_reads_the_listener_through_the_socket() {
        let path = std::env::temp_dir().join(format!("kotama-peer-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        let client = UnixStream::connect(&path).expect("connect");
        let (server_side, _) = listener.accept().expect("accept");
        // SAFETY: getuid is always valid.
        let own = unsafe { libc::getuid() };
        assert_eq!(peer_uid(&client), Some(own));
        assert_eq!(peer_uid(&server_side), Some(own));
        drop((listener, client, server_side));
        let _ = std::fs::remove_file(&path);
    }
}
