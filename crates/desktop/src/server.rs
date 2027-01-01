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
//! a command error rather than a poison pill. A child that died after it was ready
//! is dropped on the first failed request, so the next call spawns a fresh one.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plana::jsonrpc::unix_socket::{connect_interprocess_tokio, PeerIdentityExt};
use plana::jsonrpc::unix_transport::JsonRpcTransport;
use plana::jsonrpc::{Id, JsonRpcRequest, JsonRpcResponse};
use serde_json::Value;

/// How long one request may take, end to end, before the view gets an error.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a tool call may take: `scan_start` and `scan_next times=16` walk
/// the target's writable memory and a full scan is not a health check.
const TOOL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the child gets to bind its socket and answer the first health call.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one readiness probe waits on a half-started child.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// The client half: one local-socket JSON-RPC request per call, bound to the
/// server child it started: the peer's pid is read off every connection and
/// compared with the child's, so a socket planted at the same path by another
/// process is refused before a request is written (K6c).
#[derive(Debug, Clone)]
pub(crate) struct FaceClient {
    socket: PathBuf,
    expected_pid: Option<u32>,
}

impl FaceClient {
    fn new(socket: PathBuf, expected_pid: Option<u32>) -> Self {
        Self {
            socket,
            expected_pid,
        }
    }

    fn request_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = Id::String(format!(
            "desktop-{}",
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let request = JsonRpcRequest {
            jsonrpc: plana::jsonrpc::JSONRPC_VERSION.to_string(),
            id: Some(id.clone()),
            method: method.to_string(),
            params: Some(params),
        };
        let line =
            serde_json::to_string(&request).map_err(|error| format!("encode request: {error}"))?;
        let socket = self.socket.clone();
        let expected_pid = self.expected_pid;
        // A fresh current-thread runtime per request keeps this call usable from a
        // Tauri command handler and from a synchronous test alike, with no runtime
        // nesting and no shared reactor.
        let handle =
            std::thread::spawn(move || round_trip(&socket, &line, timeout, &id, expected_pid));
        handle
            .join()
            .map_err(|_| "the server request thread panicked".to_string())?
    }
}

fn round_trip(
    socket: &Path,
    line: &str,
    timeout: Duration,
    expected_id: &Id,
    expected_pid: Option<u32>,
) -> Result<Value, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("server request runtime: {error}"))?;
    runtime.block_on(async move {
        let deadline = tokio::time::Instant::now() + timeout;
        let stream = tokio::time::timeout_at(deadline, connect_interprocess_tokio(socket))
            .await
            .map_err(|_| format!("connecting to {} timed out", socket.display()))?
            .map_err(|error| format!("connect {}: {error}", socket.display()))?;
        let identity = stream
            .peer_identity()
            .map_err(|error| format!("peer identity on {}: {error}", socket.display()))?;
        // mutate: M17 (the server pid is not checked)
        if let (Some(wanted), Some(got)) = (expected_pid, identity.pid) {
            if got != wanted {
                return Err(format!(
                    "{} is served by pid {got}, not by the server child {wanted}",
                    socket.display()
                ));
            }
        }
        let mut transport = JsonRpcTransport::new(stream);
        tokio::time::timeout_at(deadline, transport.write_line(line))
            .await
            .map_err(|_| "writing the request timed out".to_string())?
            .map_err(|error| format!("write request: {error}"))?;
        let reply = tokio::time::timeout_at(deadline, transport.read_line())
            .await
            .map_err(|_| "waiting for the server reply timed out".to_string())?
            .map_err(|error| format!("read reply: {error}"))?
            .ok_or_else(|| "the server closed the connection without a reply".to_string())?;
        let response: JsonRpcResponse = serde_json::from_str(&reply)
            .map_err(|error| format!("decode reply: {error} ({reply})"))?;
        if response.jsonrpc != plana::jsonrpc::JSONRPC_VERSION {
            return Err(format!(
                "reply jsonrpc version {:?} is not {:?}",
                response.jsonrpc,
                plana::jsonrpc::JSONRPC_VERSION
            ));
        }
        if &response.id != expected_id {
            return Err(format!(
                "reply id {:?} does not match request id {:?}",
                response.id, expected_id
            ));
        }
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
    directory: PathBuf,
    client: FaceClient,
}

impl ServerLink {
    /// Start `binary` with `--socket <path>` and wait until it answers a health
    /// call on that socket.
    fn spawn(binary: &Path) -> Result<Self, String> {
        let directory = create_socket_directory()?;
        let socket = directory.join("server.sock");
        let mut child = match Command::new(binary)
            .arg("--socket")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                let _ = std::fs::remove_dir(&directory);
                return Err(format!("spawn {}: {error}", binary.display()));
            }
        };
        // mutate: M18 (the spawned client expects no particular pid)
        let client = FaceClient::new(socket.clone(), Some(child.id()));
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            match client.request_with_timeout(
                "kotama.health",
                Value::Object(Default::default()),
                PROBE_TIMEOUT,
            ) {
                Ok(_) => {
                    if let Err(error) = child_is_running(&mut child, binary) {
                        clean_up_socket(&socket, &directory);
                        return Err(error);
                    }
                    // Keep the stderr pipe open: the server logs its startup line
                    // after binding, which races with the first health answer. The
                    // pipe holds it (a line or two) until the child is dropped.
                    return Ok(Self {
                        child,
                        socket,
                        directory,
                        client,
                    });
                }
                Err(error) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let stderr = read_stderr(&mut child);
                        clean_up_socket(&socket, &directory);
                        return Err(exit_message(binary, status, &stderr));
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let stderr = read_stderr(&mut child);
                        clean_up_socket(&socket, &directory);
                        return Err(format!(
                            "{} did not answer on {} within {}s: {error}{}",
                            binary.display(),
                            socket.display(),
                            READY_TIMEOUT.as_secs(),
                            stderr_suffix(&stderr)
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
        clean_up_socket(&self.socket, &self.directory);
    }
}

/// Read what the dead child wrote to stderr before it exited.
fn read_stderr(child: &mut Child) -> String {
    let mut text = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut text);
    }
    text.trim().to_string()
}

/// Check the child is still running after it answered on its socket.
fn child_is_running(child: &mut Child, binary: &Path) -> Result<(), String> {
    match child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => {
            let stderr = read_stderr(child);
            Err(exit_message(binary, status, &stderr))
        }
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("waiting for {}: {error}", binary.display()))
        }
    }
}

fn exit_message(binary: &Path, status: ExitStatus, stderr: &str) -> String {
    format!(
        "{} exited before its socket was ready ({status}){}",
        binary.display(),
        stderr_suffix(stderr)
    )
}

fn stderr_suffix(stderr: &str) -> String {
    if stderr.is_empty() {
        String::new()
    } else {
        format!(": {stderr}")
    }
}

/// A directory unique to this desktop process, its call and the clock.
fn temporary_socket_directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "kotama-desktop-{}-{nanos}-{serial}",
        std::process::id()
    ))
}

/// Create the directory the child's socket lives in, private on Unix so another
/// user cannot bind the path first.
fn create_socket_directory() -> Result<PathBuf, String> {
    let directory = temporary_socket_directory();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&directory)
            .map_err(|error| format!("socket directory {}: {error}", directory.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&directory)
            .map_err(|error| format!("socket directory {}: {error}", directory.display()))?;
    }
    Ok(directory)
}

/// Remove the socket (a named pipe has no filesystem entry on Windows) and its
/// directory.
fn clean_up_socket(socket: &Path, directory: &Path) {
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(socket);
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
    }
    let _ = std::fs::remove_dir(directory);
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
#[derive(Clone, Default)]
pub(crate) struct ServerHost {
    link: Arc<Mutex<Option<ServerLink>>>,
}

impl ServerHost {
    /// Ask the child's `kotama.health` and return its result.
    pub(crate) fn health(&self) -> Result<Value, String> {
        self.health_with(server_binary)
    }

    fn health_with<I>(&self, locate: I) -> Result<Value, String>
    where
        I: Fn() -> Result<PathBuf, String>,
    {
        self.request_with(
            locate,
            "kotama.health",
            Value::Object(Default::default()),
            REQUEST_TIMEOUT,
        )
    }

    /// Call one `tools/call` tool and return the JSON carried in its text block.
    pub(crate) fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        self.call_tool_with(server_binary, name, arguments)
    }

    fn call_tool_with<I>(&self, locate: I, name: &str, arguments: Value) -> Result<Value, String>
    where
        I: Fn() -> Result<PathBuf, String>,
    {
        let raw = self.request_with(
            locate,
            "tools/call",
            serde_json::json!({ "name": name, "arguments": arguments }),
            TOOL_TIMEOUT,
        )?;
        unwrap_tool_result(name, &raw)
    }

    fn request_with<I>(
        &self,
        locate: I,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String>
    where
        I: Fn() -> Result<PathBuf, String>,
    {
        let mut guard = self
            .link
            .lock()
            .map_err(|_| "the server link lock is poisoned".to_string())?;
        if guard.is_none() {
            let binary = locate()?;
            *guard = Some(ServerLink::spawn(&binary)?);
        }
        let result = {
            let link = guard
                .as_ref()
                .ok_or_else(|| "the server link is missing".to_string())?;
            link.client().request_with_timeout(method, params, timeout)
        };
        if result.is_err() {
            let dead = guard
                .as_mut()
                .is_some_and(|link| matches!(link.child.try_wait(), Ok(Some(_)) | Err(_)));
            if dead {
                guard.take();
            }
        }
        result
    }
}

/// The protocol's `CallToolResult` carries the tool's JSON as one text block.
fn unwrap_tool_result(name: &str, result: &Value) -> Result<Value, String> {
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(text) = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|blocks| {
            blocks
                .iter()
                .find_map(|block| block.get("text").and_then(Value::as_str))
        })
    else {
        return Err(format!("{name}: the tool result has no text content"));
    };
    if is_error {
        let message = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|parsed| {
                parsed
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| text.to_string());
        return Err(message);
    }
    serde_json::from_str(text)
        .map_err(|error| format!("{name}: the tool result text is not JSON: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plana::jsonrpc::unix_transport::JsonRpcServer;
    use serde_json::json;

    /// A local server that answers each accepted line with one prepared reply.
    fn mock_server(path: PathBuf, replies: Vec<Value>) -> std::thread::JoinHandle<()> {
        mock_server_echo(path, replies, true)
    }

    /// As [`mock_server`], with `echo_id` letting a reply keep its own id.
    fn mock_server_echo(
        path: PathBuf,
        replies: Vec<Value>,
        echo_id: bool,
    ) -> std::thread::JoinHandle<()> {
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
                    if echo_id {
                        response["id"] = json!(request.id);
                    }
                    transport
                        .write_line(&response.to_string())
                        .await
                        .expect("write reply");
                }
            });
        })
    }

    fn socket_path(name: &str) -> PathBuf {
        let path = temporary_socket_directory().with_file_name(format!(
            "kotama-desktop-test-{}-{name}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// The `kotama-server` binary built into the same target directory, when the
    /// test runs under a target where it was built (the desktop gate builds it).
    fn built_server_binary() -> Option<PathBuf> {
        let executable = std::env::current_exe().ok()?;
        let name = format!("kotama-server{}", std::env::consts::EXE_SUFFIX);
        executable
            .ancestors()
            .filter(|ancestor| {
                matches!(
                    ancestor.file_name().and_then(|name| name.to_str()),
                    Some("debug") | Some("release")
                )
            })
            .map(|ancestor| ancestor.join(&name))
            .find(|candidate| candidate.is_file())
    }

    #[test]
    fn a_request_returns_the_json_rpc_result() {
        let path = socket_path("ok");
        let server = mock_server(
            path.clone(),
            vec![json!({"jsonrpc": "2.0", "result": {"sessions": 0}})],
        );
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let result = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect("health answers");
        assert_eq!(result, json!({"sessions": 0}));
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    /// 对端 pid 核验：监听方在本进程里，期望 pid 填别的数就在写请求之前被拒——
    /// 同路径被别的进程抢先占了时，桌面不会把请求写给它。监听方只数有没有收到
    /// 一行（EOF / 超时都算没有），所以它不会因为客户端提前关连接而 panic。
    #[test]
    fn a_client_refuses_a_socket_served_by_another_pid() {
        let path = socket_path("peer");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("listener runtime");
        let listener = runtime
            .block_on(async { JsonRpcServer::bind_local(&path) })
            .expect("bind the socket");
        let saw_line = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&saw_line);
        let server = std::thread::spawn(move || {
            runtime.block_on(async move {
                let mut transport = listener.accept().await.expect("accept one connection");
                if let Ok(Ok(Some(_))) =
                    tokio::time::timeout(Duration::from_millis(500), transport.read_line()).await
                {
                    seen.store(true, Ordering::SeqCst);
                }
            });
        });
        let client = FaceClient::new(path.clone(), Some(std::process::id() + 1));
        let error = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect_err("a socket served by another pid is refused");
        assert!(
            error.contains("is served by pid") && error.contains("not by the server child"),
            "{error}"
        );
        server.join().expect("listener joins");
        assert!(
            !saw_line.load(Ordering::SeqCst),
            "the refusal happened before any write"
        );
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
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let error = client
            .request_with_timeout("kotama.nope", json!({}), REQUEST_TIMEOUT)
            .expect_err("an error reply is an error");
        assert!(error.contains("method not found"), "{error}");
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_reply_with_both_result_and_error_or_neither_is_refused() {
        let path = socket_path("shape");
        let server = mock_server(
            path.clone(),
            vec![
                json!({"jsonrpc": "2.0", "result": {"sessions": 0}, "error": {"code": -1, "message": "bad"}}),
                json!({"jsonrpc": "2.0"}),
            ],
        );
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let both = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect_err("both cannot be accepted");
        assert!(both.contains("both a result and an error"), "{both}");
        let neither = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect_err("neither cannot be accepted");
        assert!(
            neither.contains("neither a result nor an error"),
            "{neither}"
        );
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_reply_with_another_json_rpc_version_or_id_is_refused() {
        let path = socket_path("version");
        let server = mock_server(
            path.clone(),
            vec![json!({"jsonrpc": "1.0", "result": {"sessions": 0}})],
        );
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let version = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect_err("a wrong version is refused");
        assert!(version.contains("version"), "{version}");
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);

        let path = socket_path("id");
        let server = mock_server_echo(
            path.clone(),
            vec![json!({"jsonrpc": "2.0", "id": "other", "result": {"sessions": 0}})],
            false,
        );
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let id = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect_err("a wrong id is refused");
        assert!(id.contains("does not match request id"), "{id}");
        server.join().expect("mock server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_socket_is_an_error_not_a_hang() {
        let path = socket_path("missing");
        let client = FaceClient::new(path, Some(std::process::id()));
        let started = Instant::now();
        let error = client
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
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

    #[cfg(unix)]
    #[test]
    fn an_early_exit_reports_the_childs_stderr() {
        let mut child = Command::new("sh")
            .args(["-c", "echo boom >&2; exit 3"])
            .stderr(Stdio::piped())
            .spawn()
            .expect("run a noisy child");
        let status = child.wait().expect("wait for the noisy child");
        let stderr = read_stderr(&mut child);
        let message = exit_message(Path::new("fake-server"), status, &stderr);
        assert!(message.contains("exited"), "{message}");
        assert!(message.contains("boom"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn an_early_exit_without_stderr_does_not_add_a_colon() {
        let mut child = Command::new("sh")
            .args(["-c", "exit 3"])
            .stderr(Stdio::piped())
            .spawn()
            .expect("run a silent child");
        let status = child.wait().expect("wait for the silent child");
        let stderr = read_stderr(&mut child);
        let message = exit_message(Path::new("fake-server"), status, &stderr);
        assert!(message.contains("exited"), "{message}");
        assert!(message.ends_with("(exit status: 3)"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn an_exited_child_is_not_running_and_a_live_one_is() {
        let mut exited = Command::new("sh")
            .args(["-c", "exit 7"])
            .stderr(Stdio::piped())
            .spawn()
            .expect("run a child that exits");
        let _ = exited.wait().expect("reap the exited child");
        let error = child_is_running(&mut exited, Path::new("fake-server"))
            .expect_err("an exited child is not running");
        assert!(error.contains("exited"), "{error}");

        let mut alive = Command::new("sh")
            .args(["-c", "sleep 5"])
            .spawn()
            .expect("run a live child");
        assert!(child_is_running(&mut alive, Path::new("fake-server")).is_ok());
        let _ = alive.kill();
        let _ = alive.wait();
    }

    /// 生产接线：ServerLink::spawn 交给客户端的 expected_pid 是子进程 pid 本身。
    /// 一个 python 假服务（绑 --socket 指到的路径、答 kotama.health）让这条接线
    /// 不必等真 kotama-server 二进制也能测：改成 None / 别的 pid 即红。
    #[cfg(unix)]
    #[test]
    fn the_spawned_link_expects_its_child_pid() {
        let fake_dir = temporary_socket_directory().with_file_name(format!(
            "kotama-desktop-fake-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&fake_dir);
        std::fs::create_dir(&fake_dir).expect("create the fake server directory");
        let script = fake_dir.join("fake_server.py");
        std::fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, socket, sys
path = sys.argv[sys.argv.index("--socket") + 1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(16)
while True:
    c, _ = s.accept()
    f = c.makefile("rwb")
    for line in f:
        try:
            req = json.loads(line)
        except Exception:
            break
        if "id" in req:
            f.write((json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"sessions": 0}}) + "\n").encode())
            f.flush()
    c.close()
"#,
        )
        .expect("write the fake server");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
                .expect("chmod the fake server");
        }
        let link = ServerLink::spawn(&script).expect("the fake server answers on its socket");
        let child_id = link.child.id();
        assert_eq!(
            link.client.expected_pid,
            Some(child_id),
            "the spawned client expects the child pid"
        );
        let answer = link
            .client()
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect("health answers");
        assert_eq!(answer, json!({"sessions": 0}));
        drop(link);
        let _ = std::fs::remove_dir_all(&fake_dir);
    }

    /// When the sibling server binary was built too, the whole link runs: spawn,
    /// wait for health, request, drop and clean up.
    #[test]
    fn the_link_spawns_the_real_server_and_reads_health_when_it_is_built() {
        let Some(binary) = built_server_binary() else {
            return;
        };
        println!("server link test: using {}", binary.display());
        let link = ServerLink::spawn(&binary).expect("the server answers on its socket");
        let socket = link.socket.clone();
        let directory = link.directory.clone();
        let child_id = link.child.id();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&directory)
                .expect("the socket directory exists")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "the socket directory is private");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = child_id;
        let result = link
            .client()
            .request_with_timeout("kotama.health", json!({}), REQUEST_TIMEOUT)
            .expect("health answers");
        assert_eq!(result, json!({"sessions": 0}));
        drop(link);
        assert!(!socket.exists(), "the dropped link removes its socket");
        assert!(
            !directory.exists(),
            "the dropped link removes its directory"
        );
        #[cfg(target_os = "linux")]
        {
            let proc_entry = format!("/proc/{child_id}");
            let deadline = Instant::now() + Duration::from_secs(2);
            while std::path::Path::new(&proc_entry).exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !std::path::Path::new(&proc_entry).exists(),
                "the dropped link kills and reaps the child"
            );
        }
    }

    /// A child that dies after it was ready is cleared on the next request, so
    /// the call after that starts a fresh child instead of failing forever.
    #[test]
    fn a_dead_child_is_replaced_on_the_next_call_when_the_server_is_built() {
        let Some(binary) = built_server_binary() else {
            return;
        };
        let host = ServerHost::default();
        let first = host
            .health_with(|| Ok(binary.clone()))
            .expect("the first child answers");
        assert_eq!(first, json!({"sessions": 0}));
        {
            let mut guard = host.link.lock().expect("link lock");
            let link = guard.as_mut().expect("a live child");
            let _ = link.child.kill();
            let _ = link.child.wait();
        }
        let failed = host
            .health_with(|| Ok(binary.clone()))
            .expect_err("the dead child cannot answer");
        assert!(failed.contains("connect"), "{failed}");
        assert!(
            host.link.lock().expect("link lock").is_none(),
            "the dead link is dropped, not cached"
        );
        let second = host
            .health_with(|| Ok(binary.clone()))
            .expect("the next call spawns a fresh child");
        assert_eq!(second, json!({"sessions": 0}));
    }

    #[test]
    fn a_missing_binary_is_not_cached_as_a_poison_pill() {
        let host = ServerHost::default();
        let error = host
            .health_with(|| Err("no server binary here".to_string()))
            .expect_err("a missing binary is an error");
        assert!(error.contains("no server binary here"), "{error}");
        assert!(host.link.lock().expect("link lock").is_none());
    }

    #[test]
    fn a_tool_result_unwraps_its_text_block() {
        let result = json!({
            "content": [{ "type": "text", "text": "{\"scan_id\":\"s-1\",\"hits\":[],\"count\":0,\"truncated\":false,\"unreadable_pages\":0}" }],
            "isError": false
        });
        let parsed = unwrap_tool_result("scan_start", &result).expect("unwraps");
        assert_eq!(parsed["scan_id"], "s-1");
        assert_eq!(parsed["hits"], json!([]));
    }

    #[test]
    fn a_tool_result_flagging_error_is_an_error() {
        let result = json!({
            "content": [{ "type": "text", "text": "{\"message\":\"scan failed\"}" }],
            "isError": true
        });
        let error = unwrap_tool_result("scan_start", &result).expect_err("isError is an error");
        assert_eq!(error, "scan failed");
        let plain = json!({
            "content": [{ "type": "text", "text": "plain failure" }],
            "isError": true
        });
        let error = unwrap_tool_result("scan_start", &plain).expect_err("isError is an error");
        assert_eq!(error, "plain failure");
    }

    #[test]
    fn a_tool_result_without_text_or_json_is_refused() {
        let missing = json!({ "content": [], "isError": false });
        let error = unwrap_tool_result("scan_start", &missing).expect_err("no text block");
        assert!(error.contains("no text content"), "{error}");
        let not_json =
            json!({ "content": [{ "type": "text", "text": "not json" }], "isError": false });
        let error = unwrap_tool_result("scan_start", &not_json).expect_err("text is JSON");
        assert!(error.contains("not JSON"), "{error}");
        let second = json!({
            "content": [{ "type": "image" }, { "type": "text", "text": "{\"ok\":true}" }],
            "isError": false
        });
        assert_eq!(
            unwrap_tool_result("scan_start", &second).expect("second block is text"),
            json!({ "ok": true })
        );
    }

    #[test]
    fn a_request_that_exceeds_its_deadline_is_an_error() {
        let path = socket_path("slow");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("mock runtime");
        let listener = runtime
            .block_on(async { JsonRpcServer::bind_local(&path) })
            .expect("bind slow socket");
        let server = std::thread::spawn(move || {
            runtime.block_on(async move {
                let mut transport = listener.accept().await.expect("accept one connection");
                let _ = transport.read_line().await;
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = transport.write_line("{\"jsonrpc\":\"2.0\"}").await;
            });
        });
        let client = FaceClient::new(path.clone(), Some(std::process::id()));
        let started = Instant::now();
        let error = client
            .request_with_timeout("kotama.health", json!({}), Duration::from_millis(100))
            .expect_err("the deadline passes");
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        server.join().expect("slow server joins");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn call_tool_with_reaches_the_real_server_when_it_is_built() {
        let Some(binary) = built_server_binary() else {
            return;
        };
        let host = ServerHost::default();
        let result = host
            .call_tool_with(
                || Ok(binary.clone()),
                "schema_get",
                json!({ "name": "kotama.hex/1" }),
            )
            .expect("schema_get answers");
        assert_eq!(result["schema"], "kotama.hex/1");
        assert_eq!(result["version"], "kotama.hex/1");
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
