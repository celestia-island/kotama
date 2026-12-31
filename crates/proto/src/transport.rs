//! 载荷回连路径的契约（B 路线，2026-12-31）。
//!
//! own-launch 由宿主任命名 socket 路径并经 `KOTAMA_PAYLOAD_SOCKET` 交给目标；对**已经在跑**
//! 的 pid 注入时没有这个机会（ld.so 只在 exec 时读环境），所以载荷要能按自身 pid 推出一个
//! **确定**的路径，宿主在注入前用同一条公式建好监听：
//!
//! - `$XDG_RUNTIME_DIR/kotama-payload-<pid>.sock`——用户会话目录（0700，别的用户进不来）；
//! - `XDG_RUNTIME_DIR` 没设、为空或不是绝对路径时回落 `/tmp/kotama-payload-<uid>-<pid>.sock`：
//!   公共目录里这个路径可以被别的用户抢先占住，所以两端都核对 `SO_PEERCRED`——宿主只收
//!   目标 pid、载荷只认同 uid 的服务端（host `uds` 与 payload `linux_agent` 各守一半）。
//!
//! 纯函数：这里不读环境、不碰进程；调用方把 `XDG_RUNTIME_DIR` 与 pid / uid 喂进来。

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// 会话目录下的文件名：`kotama-payload-<pid>.sock`。
///
/// mutate: M1 (the pid is dropped from the name: every target would share one socket).
pub fn payload_socket_file(pid: u32) -> String {
    format!("kotama-payload-{pid}.sock")
}

/// 公共目录的回落路径：`/tmp/kotama-payload-<uid>-<pid>.sock`。
///
/// mutate: M2 (the uid is dropped from the fallback name).
pub fn payload_socket_fallback(pid: u32, uid: u32) -> PathBuf {
    PathBuf::from("/tmp").join(format!("kotama-payload-{uid}-{pid}.sock"))
}

/// 载荷的默认回连路径：会话目录在且是绝对路径就用它，否则回落公共目录。
///
/// mutate: M3 (a relative runtime dir is honoured instead of refused).
pub fn payload_socket_path(runtime_dir: Option<&OsStr>, pid: u32, uid: u32) -> PathBuf {
    match runtime_dir {
        Some(dir) if Path::new(dir).is_absolute() => {
            PathBuf::from(dir).join(payload_socket_file(pid))
        }
        _ => payload_socket_fallback(pid, uid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uds_a_runtime_dir_hosts_the_pid_named_socket() {
        let dir = std::env::temp_dir().join("uds-runtime-ctx");
        let path = payload_socket_path(Some(dir.as_os_str()), 4242, 1000);
        assert_eq!(path, dir.join("kotama-payload-4242.sock"));
        assert_ne!(
            payload_socket_file(4242),
            payload_socket_file(4243),
            "two targets never share a socket"
        );
    }

    #[test]
    fn uds_without_a_usable_runtime_dir_the_path_falls_back_with_the_uid() {
        for dir in [None, Some(OsStr::new("")), Some(OsStr::new("relative/dir"))] {
            let path = payload_socket_path(dir, 4242, 1000);
            assert_eq!(
                path,
                PathBuf::from("/tmp/kotama-payload-1000-4242.sock"),
                "{dir:?}"
            );
        }
        assert_ne!(
            payload_socket_fallback(4242, 1000),
            payload_socket_fallback(4242, 1001),
            "the fallback name carries the uid"
        );
    }
}
