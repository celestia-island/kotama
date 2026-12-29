//! The link from the desktop shell to its `kotama-server` child.
//!
//! The shell spawns the sibling `kotama-server` binary with `--socket <path>` and
//! speaks plana's JSON-RPC envelope over that local socket. One connection per
//! request: the local face ends a connection on EOF, and a request/response is the
//! whole conversation a view needs. The frame types are plana's (`JsonRpcRequest`
//! / `JsonRpcResponse`); no envelope is written here.
//!
//! The child is started on first use and killed when the state drops. A failed
//! start is not cached: the next call tries again, so a missing sidecar binary is
//! a command error rather than a poison pill.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plana::jsonrpc::unix_transport::JsonRpcTransport;
use plana::jsonrpc::{Id, JsonRpcRequest, JsonRpcResponse};
use serde_json::Value;

/// How long one request may take before the view gets an error.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the child gets to bind its socket and answer the first health call.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one readiness probe waits on a half-started child.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// The client half: one local-socket JSON-RPC request per call.
#[derive(Debug, Clone)]
pub(crate) struct FaceClient {
    socket: PathBuf,
}

impl FaceClient {
    fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// Send one JSON-RPC request and return its `result` value.
    fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        self.request_with_timeout(method, params, REQUEST_TIMEOUT)
    }

    fn request_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let request = JsonRpcRequest {
            jsonrpc: plana::jsonrpc::JSONRPC_VERSION.to_string(),
            id: Some(Id::String("desktop".to_string())),
            method: method.to_string(),
            params: Some(params),
        };
        let line =
            serde_json::to_string(&request).map_err(|error| format!("encode request: {error}"))?;
        let socket = self.socket.clone();
        // A fresh current-thread runtime per request keeps this call usable from a
        // Tauri command handler and from a synchronous test alike, with no runtime
        // nesting and no shared reactor.
        let handle = std::thread::spawn(move || round_trip(&socket, &line, timeout));
        handle
            .join()
            .map_err(|_| "the server request thread panicked".to_string())?
    }
}

fn round_trip(socket: &Path, line: &str, timeout: Duration) -> Result<Value, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("server request runtime: {error}"))?;
    runtime.block_on(async move {
        let transport = tokio::time::timeout(timeout, JsonRpcTransport::connect_local(socket))
            .await
            .map_err(|_| format!("connecting to {} timed out", socket.display()))?
            .map_err(|error| format!("connect {}: {error}", socket.display()))?;
        let mut transport = transport;
        transport
            .write_line(line)
            .await
            .map_err(|error| format!("write request: {error}"))?;
        let reply = tokio::time::timeout(timeout, transport.read_line())
            .await
            .map_err(|_| "waiting for the server reply timed out".to_string())?
            .map_err(|error| format!("read reply: {error}"))?
            .ok_or_else(|| "the server closed the connection without a reply".to_string())?;
        let response: JsonRpcResponse = serde_json::from_str(&reply)
            .map_err(|error| format!("decode reply: {error} ({reply})"))?;
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(error.message),
            (Some(_), Some(_)) => Err("the reply carried both a result and an error".to_string()),
            (None, None) => Err("the reply carried neither a result nor an error".to_string()),
        }
    })
}

/// The server child plus the client bound to its socket.
pub(crate) struct ServerLink {
    child: Child,
    socket: PathBuf,
    client: FaceClient,
}

impl ServerLink {
    /// Start `binary` with `--socket <path>` and wait until it answers a health
    /// call on that socket.
    fn spawn(binary: &Path) -> Result<Self, String> {
        let socket = temporary_socket_path();
        let mut child = Command::new(binary)
            .arg("--socket")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("spawn {}: {error}", binary.display()))?;
        let client = FaceClient::new(socket.clone());
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            match client.request_with_timeout(
                "kotama.health",
                Value::Object(Default::default()),
                PROBE_TIMEOUT,
            ) {
                Ok(_) => {
                    return Ok(Self {
                        child,
                        socket,
                        client,
                    });
                }
                Err(error) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let _ = std::fs::remove_file(&socket);
                        return Err(format!(
                            "{} exited before its socket was ready ({status})",
                            binary.display()
                        ));
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = std::fs::remove_file(&socket);
                        return Err(format!(
                            "{} did not answer on {} within {}s: {error}",
                            binary.display(),
                            socket.display(),
                            READY_TIMEOUT.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }

    fn client(&self) -> &FaceClient {
        &self.client
    }
}

impl Drop for ServerLink {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// A socket path unique to this desktop process, its call and the clock.
fn temporary_socket_path() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "kotama-desktop-{}-{nanos}-{serial}.sock",
        std::process::id()
    ))
}

/// The sibling `kotama-server` built next to the shell binary.
fn server_binary() -> Result<PathBuf, String> {
    let executable =
        std::env::current_exe().map_err(|error| format!("current executable: {error}"))?;
    let directory = executable
        .parent()
        .ok_or_else(|| "the current executable has no directory".to_string())?;
    Ok(directory.join(format!("kotama-server{}", std::env::consts::EXE_SUFFIX)))
}

/// The shell's lazy server link: one child for the lifetime of the state.
#[derive(Default)]
pub(crate) struct ServerHost {
    link: Mutex<Option<ServerLink>>,
}

impl ServerHost {
    /// Ask the child's `kotama.health` and return its result.
    pub(crate) fn health(&self) -> Result<Value, String> {
        let mut guard = self
            .link
            .lock()
            .map_err(|_| "the server link lock is poisoned".to_string())?;
        if guard.is_none() {
            let binary = server_binary()?;
            *guard = Some(ServerLink::spawn(&binary)?);
        }
        let link = guard
            .as_ref()
            .ok_or_else(|| "the server link is missing".to_string())?;
        link.client()
            .request("kotama.health", Value::Object(Default::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plana::jsonrpc::unix_transport::JsonRpcServer;
    use serde_json::json;

    /// A one-connection local server that answers each accepted line with `reply`.
    fn mock_server(path: PathBuf, replies: Vec<Value>) -> std::thread::JoinHandle<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("mock runtime");
        let listener = runtime
            .block_on(async { JsonRpcServer::bind_local(&path) })
            .expect("bind mock socket");
        std::thread::spawn(move || {
            runtime.block_on(async move {
                for reply in replies {
                    let mut transport = listener.accept().await.expect("accept one connection");
                    let line = transport
                        .read_line()
                        .await
                        .expect("read request")
                        .expect("one line");
                    let request: JsonRpcRequest =
                        serde_json::from_str(&line).expect("request JSON");
                    let mut response = reply;
                    response["id"] = json!(request.id);
                    transport
                        .write_line(&response.to_string())
                        .await
                        .expect("write reply");
                }
            });
        })
    }

    fn socket_path(name: &str) -> PathBuf {
        let path = temporary_socket_path().with_file_name(format!(
            "kotama-desktop-test-{}-{name}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn a_request_returns_the_json_rpc_result() {
        let path = socket_path("ok");
        let server = mock_server(
            path.clone(),
            vec![json!({"jsonrpc": "2.0", "result": {"sessions": 0}})],
        );
        let client = FaceClient::new(path.clone());
        let result = client
            .request("kotama.health", json!({}))
            .expect("health answers");
        assert_eq!(result, json!({"sessions": 0}));
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_json_rpc_error_is_reported_as_its_message() {
        let path = socket_path("err");
        let server = mock_server(
            path.clone(),
            vec![
                json!({"jsonrpc": "2.0", "error": {"code": -32601, "message": "method not found"}}),
            ],
        );
        let client = FaceClient::new(path.clone());
        let error = client
            .request("kotama.nope", json!({}))
            .expect_err("an error reply is an error");
        assert!(error.contains("method not found"), "{error}");
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_socket_is_an_error_not_a_hang() {
        let path = socket_path("missing");
        let client = FaceClient::new(path);
        let started = Instant::now();
        let error = client
            .request("kotama.health", json!({}))
            .expect_err("no socket means no answer");
        assert!(error.contains("connect"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_missing_server_binary_names_the_path() {
        let error = ServerLink::spawn(Path::new("/definitely/not/kotama-server"))
            .err()
            .expect("a missing binary cannot spawn");
        assert!(error.contains("spawn"), "{error}");
        assert!(error.contains("kotama-server"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_server_that_exits_before_its_socket_is_ready_is_reported() {
        let error = ServerLink::spawn(Path::new("/bin/true"))
            .err()
            .expect("an early exit cannot serve");
        assert!(error.contains("/bin/true"), "{error}");
        assert!(error.contains("exited"), "{error}");
    }

    /// When the sibling server binary was built too (the workspace build does),
    /// the whole link runs: spawn, wait for health, request, drop and clean up.
    #[test]
    fn the_link_spawns_the_real_server_and_reads_health_when_it_is_built() {
        let executable = std::env::current_exe().expect("current executable");
        let Some(debug_dir) = executable.parent().and_then(Path::parent) else {
            return;
        };
        let binary = debug_dir.join(format!("kotama-server{}", std::env::consts::EXE_SUFFIX));
        if !binary.is_file() {
            return;
        }
        let link = ServerLink::spawn(&binary).expect("the server answers on its socket");
        let socket = link.socket.clone();
        let result = link
            .client()
            .request("kotama.health", json!({}))
            .expect("health answers");
        assert_eq!(result, json!({"sessions": 0}));
        drop(link);
        assert!(!socket.exists(), "the dropped link removes its socket");
    }

    #[test]
    fn the_sibling_server_path_is_named_next_to_the_shell() {
        let path = server_binary().expect("a sibling path");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(if cfg!(windows) {
                "kotama-server.exe"
            } else {
                "kotama-server"
            })
        );
        let executable = std::env::current_exe().expect("current executable");
        assert_eq!(path.parent(), executable.parent());
    }
}
