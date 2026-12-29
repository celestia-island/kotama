//! Integration test for the `kotama-server` child binary: it starts, binds the
//! socket it was given, answers `kotama.health` on it, and refuses bad arguments.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plana::jsonrpc::unix_transport::JsonRpcTransport;
use plana::jsonrpc::{Id, JsonRpcRequest, JsonRpcResponse};
use serde_json::{json, Value};

fn temporary_socket() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "kotama-server-bin-{}-{nanos}.sock",
        std::process::id()
    ))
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
    let _ = std::fs::remove_file(&socket);
    let mut child = Command::new(binary)
        .arg("--socket")
        .arg(&socket)
        .env_remove("KOTAMA_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn kotama-server");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut answer = None;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let _ = std::fs::remove_file(&socket);
            panic!("kotama-server exited before its socket was ready: {status}");
        }
        if let Some(result) = health(&socket) {
            answer = Some(result);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&socket);
    let answer = answer.expect("kotama.health answered on the child's socket");
    assert_eq!(answer, json!({"sessions": 0}));
}
