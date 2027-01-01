//! Integration test for the `kotama-server` child binary: it starts, binds the
//! socket it was given, answers `kotama.health` on it, stops gracefully on Ctrl-C
//! and refuses bad arguments.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plana::jsonrpc::unix_transport::JsonRpcTransport;
use plana::jsonrpc::{Id, JsonRpcRequest, JsonRpcResponse};
use serde_json::{json, Value};

fn temporary_socket() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("kotama-server-bin-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("create the socket directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict the socket directory to 0o700");
    }
    dir.join("server.sock")
}

fn clean_up(socket: &Path) {
    let _ = std::fs::remove_file(socket);
    if let Some(parent) = socket.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

fn health(path: &Path) -> Option<Value> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(async move {
        let request = JsonRpcRequest {
            jsonrpc: plana::jsonrpc::JSONRPC_VERSION.to_string(),
            id: Some(Id::String("bin".to_string())),
            method: "kotama.health".to_string(),
            params: Some(json!({})),
        };
        let mut transport = tokio::time::timeout(
            Duration::from_millis(500),
            JsonRpcTransport::connect_local(path),
        )
        .await
        .ok()?
        .ok()?;
        transport
            .write_line(&serde_json::to_string(&request).expect("encode request"))
            .await
            .ok()?;
        let reply = tokio::time::timeout(Duration::from_millis(500), transport.read_line())
            .await
            .ok()?
            .ok()??;
        let response: JsonRpcResponse = serde_json::from_str(&reply).ok()?;
        response.result
    })
}

fn spawn_serving(binary: &str, socket: &Path) -> Child {
    Command::new(binary)
        .arg("--socket")
        .arg(socket)
        .env_remove("KOTAMA_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn kotama-server")
}

fn wait_for_health(child: &mut Child, socket: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("kotama-server exited before its socket was ready: {status}");
        }
        if let Some(result) = health(socket) {
            return result;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("kotama.health did not answer within 10 s");
}

#[test]
fn the_binary_refuses_bad_arguments_and_serves_health_on_its_socket() {
    let binary = env!("CARGO_BIN_EXE_kotama-server");

    let missing = Command::new(binary)
        .output()
        .expect("run without arguments");
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("--socket <path> is required"), "{stderr}");

    let socket = temporary_socket();
    let mut child = spawn_serving(binary, &socket);
    let answer = wait_for_health(&mut child, &socket);
    assert_eq!(answer, json!({"sessions": 0}));
    let _ = child.kill();
    let _ = child.wait();
    clean_up(&socket);
}

#[cfg(unix)]
#[test]
fn ctrl_c_stops_the_binary_and_removes_the_socket() {
    let binary = env!("CARGO_BIN_EXE_kotama-server");
    let socket = temporary_socket();
    let mut child = spawn_serving(binary, &socket);
    assert_eq!(wait_for_health(&mut child, &socket), json!({"sessions": 0}));
    let sent = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -INT {}", child.id()))
        .status()
        .expect("send SIGINT");
    assert!(sent.success(), "kill -INT succeeded");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("wait for kotama-server") {
            assert_eq!(
                status.code(),
                Some(0),
                "a handled Ctrl-C exits successfully"
            );
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("kotama-server did not exit after SIGINT");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(!socket.exists(), "a graceful stop removes its socket");
    clean_up(&socket);
}
