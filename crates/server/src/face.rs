//! The local wire: newline-delimited JSON over plana's local socket.
//!
//! Every method here asks the registry and reports what it did. None of them
//! decides anything on its own — the registry is the one place that decides
//! "may this id do that", and the audit it keeps is the reason a refusal is
//! visible rather than silent.
//!
//! The envelope is plana's JSON-RPC 2.0 and the socket is plana's local
//! transport: a Unix-domain socket on Unix and a named pipe on Windows, through
//! `interprocess` (plana's hardened `bind_interprocess_tokio_with` /
//! `JsonRpcTransport::connect_local`). Nothing here binds a TCP address — the
//! HTTP face in [`crate::http`] is the network listener, and it routes through
//! the same `dispatch`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kotama_proto::Capability;
use kotama_registry::{Registry, Verdict};
use plana::jsonrpc::unix_socket::{
    bind_interprocess_tokio_with, BindOptions, PeerIdentity, PeerIdentityExt,
};
use plana::jsonrpc::unix_transport::{JsonRpcTransport, ListenerBackend};
use plana::jsonrpc::{Id, JsonRpcError, JsonRpcRequest, JsonRpcResponse};
use serde_json::{json, Value};

/// Every capability the wire accepts, with the name it travels under.
const CAPABILITIES: &[Capability] = Capability::ALL;

/// Why a face could not be started.
#[derive(Debug)]
pub enum ServeError {
    /// The local socket could not be bound.
    Socket(String),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(error) => write!(formatter, "socket: {error}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// A running local face.
#[derive(Debug)]
pub struct LocalServer {
    path: PathBuf,
    backend: ListenerBackend,
    stop: Arc<tokio::sync::Notify>,
    accept: Option<tokio::task::JoinHandle<()>>,
}

impl LocalServer {
    /// The socket path actually bound.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Which backend plana's listener runs on: the interprocess one (the
    /// constructor this face binds with), on both Unix and Windows.
    #[must_use]
    pub fn backend(&self) -> ListenerBackend {
        self.backend
    }

    /// Ask the accept loop to stop and wait for it.
    ///
    /// Dropping the handle stops it without waiting: the accept task is aborted
    /// (cancellation is cooperative, so the runtime needs a tick to apply it).
    /// Connection tasks are detached in either case: an open connection ends when
    /// its peer closes or the runtime drops.
    pub async fn shutdown(mut self) {
        self.stop.notify_one();
        if let Some(accept) = self.accept.take() {
            let _ = accept.await;
        }
    }
}

// mutate: M10 (dropping the server leaves the listener serving)
impl Drop for LocalServer {
    fn drop(&mut self) {
        self.stop.notify_one();
        if let Some(accept) = self.accept.take() {
            accept.abort();
        }
    }
}

/// Bind the local socket at `path` through plana's hardened interprocess
/// listener and answer JSON-RPC on it, line by line.
///
/// Must be called from inside a Tokio runtime: the accept loop is spawned as a
/// task.
///
/// The bind is plana's opt-in hardening (2027-01-01, K6c): on Unix the parent
/// directory is created 0o700 when missing and **refused when it already exists
/// wider than 0o700** (serve the socket from a directory of your own, not a
/// shared /tmp), the socket file lands 0o600 and nothing is chmodded after the
/// fact; a named pipe on Windows has no file mode or filesystem path to refuse.
/// A path that already exists is refused rather than unlinked - plana's binder
/// removes a stale socket itself, so the check runs first. Every accepted peer
/// must carry this process's uid where the platform reports one (Linux); a peer
/// that does not is dropped before it reads a line.
///
/// # Errors
/// [`ServeError::Socket`] when plana cannot create the listener (the directory
/// cannot be created, an existing path is in the way, the path is unusable, or
/// the platform refuses the bind).
// mutate: M11 (the listener uses the unhardened platform constructor)
pub async fn serve_local(registry: Arc<Registry>, path: &Path) -> Result<LocalServer, ServeError> {
    // plana re-exports only the sync accept trait; the tokio listener's own
    // trait is named here.
    use interprocess::local_socket::traits::tokio::Listener as _;
    // mutate: M126 (an existing path is handed to the binder, which unlinks it)
    refuse_existing_socket_path(path)?;
    // mutate: M125 (the socket is bound without the private-directory options)
    #[allow(clippy::needless_update)] // the Windows descriptor field is cfg-gated away here
    let options = BindOptions {
        unix_private: true,
        ..BindOptions::default()
    };
    let listener = bind_interprocess_tokio_with(path, options)
        .map_err(|error| ServeError::Socket(error.to_string()))?;
    // The socket file was just created by this process: its owner is the uid
    // every accepted peer must carry (read without libc - the face forbids
    // unsafe code and does not link the host crate).
    #[cfg(unix)]
    let own_euid = socket_owner_uid(path);
    #[cfg(not(unix))]
    let own_euid: Option<u32> = None;
    let stop = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&stop);
    let accept = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = signal.notified() => break,
                accepted = listener.accept() => {
                    let Ok(stream) = accepted else { break };
                    // The peer's uid is read off the accepted stream; a peer
                    // this process does not own is dropped before a line is read.
                    if !peer_allowed(stream.peer_identity().as_ref(), own_euid) {
                        continue;
                    }
                    let transport = JsonRpcTransport::new(stream);
                    let registry = Arc::clone(&registry);
                    // mutate: M6 (connections are served one after another)
                    tokio::spawn(async move {
                        let _ = serve_connection(registry, transport).await;
                    });
                }
            }
        }
    });
    Ok(LocalServer {
        path: path.to_path_buf(),
        backend: ListenerBackend::Interprocess,
        stop,
        accept: Some(accept),
    })
}

/// Read one line from a transport, as text.
///
/// plana's `read_line` reports a blank line and EOF both as `None`, so a blank
/// line ends a connection; a newline after a request is its terminator.
async fn next_line(transport: &mut JsonRpcTransport) -> Result<Option<String>, String> {
    transport.read_line().await.map_err(|e| e.to_string())
}

/// Refuse to bind over anything that already exists: plana's binder unlinks the
/// path unconditionally, and a mistyped path must not delete a regular file.
#[cfg(unix)]
fn refuse_existing_socket_path(path: &Path) -> Result<(), ServeError> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(ServeError::Socket(format!(
            "refusing to bind over the existing path {}; remove it first",
            path.display()
        )));
    }
    Ok(())
}

/// The owner of the bound socket file - this process's uid, read off the
/// filesystem rather than through libc (the face forbids unsafe code).
#[cfg(unix)]
fn socket_owner_uid(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|metadata| metadata.uid())
}

/// Whether an accepted peer may be served: the same uid as this process
/// wherever the platform reports one (Linux), any peer where it reports none
/// (Windows; a stream that cannot be asked).
fn peer_allowed(identity: Result<&PeerIdentity, &std::io::Error>, own_euid: Option<u32>) -> bool {
    match identity {
        // mutate: M124 (a peer with another uid is served)
        Ok(identity) => match (own_euid, identity.euid) {
            (Some(own), Some(euid)) => euid == own,
            _ => true,
        },
        Err(_) => true,
    }
}

/// Run one blocking handler call off the runtime workers.
async fn blocking<T, F>(work: F) -> Result<T, String>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| error.to_string())
}

/// Answer every line on one local connection until the peer closes it.
///
/// Each line goes through [`handle`] on the blocking pool, so a slow tool call
/// (a file read, `xref_query`) cannot hold the runtime worker that must keep
/// accepting connections and listening for Ctrl-C. plana's `read_line` reports a
/// blank line and EOF both as `None`, so a blank line ends this connection (the
/// stdio loop skips blank lines).
async fn serve_connection(
    registry: Arc<Registry>,
    mut transport: JsonRpcTransport,
) -> Result<(), String> {
    // mutate: M7 (a connection answers only its first line)
    while let Some(line) = next_line(&mut transport).await? {
        let registry = Arc::clone(&registry);
        let reply = blocking(move || handle(&registry, &line)).await?;
        if let Some(reply) = reply {
            transport
                .write_line(&reply)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Answer every line a reader yields until it ends, writing each reply as one
/// line - the stdio loop. Blank lines are skipped; a notification gets no reply.
/// The local socket connection has its own async loop ([`serve_connection`]);
/// it hands each line to the same [`handle`].
fn serve_lines(
    registry: &Registry,
    reader: impl BufRead,
    mut writer: impl Write,
) -> std::io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle(registry, &line) {
            writeln!(writer, "{reply}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Serve the face over the standard streams: one JSON-RPC request per line on
/// stdin, one reply per line on stdout, until stdin ends. This is the MCP
/// `stdio` transport's shape, and it binds no address, so no policy is asked.
///
/// Diagnostics never go to stdout - a line there would be read as a reply - so
/// the caller keeps stderr for itself.
///
/// # Errors
/// A read or write failure on either stream; EOF is `Ok`.
pub fn serve_stdio(registry: &Registry) -> std::io::Result<()> {
    serve_lines(
        registry,
        BufReader::new(std::io::stdin().lock()),
        std::io::stdout().lock(),
    )
}

/// One request line to zero or one JSON-RPC response, as text.
///
/// `None` is a notification: it is acted on, but nothing is written back. The
/// envelope is plana's: `JsonRpcRequest` in, `JsonRpcResponse` out, errors as
/// `JsonRpcError` with the standard codes, built with plana's own constructors.
///
/// Kept free of sockets so the dispatch itself can be tested without binding
/// anything: what a method answers is the part worth pinning.
pub(crate) fn handle(registry: &Registry, line: &str) -> Option<String> {
    // Parse to a generic Value first: plana's `Id` is an untagged enum, so a
    // request with an array or object id fails the whole `JsonRpcRequest` decode
    // and would be reported as a parse error — the wrong code. A line that is
    // not JSON at all is -32700; JSON that is not a valid request is -32600.
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return Some(reply_error(
                Id::Null,
                JsonRpcError::parse_error().with_data(json!({ "detail": error.to_string() })),
            ))
        }
    };
    let Some(error) = validate_request(&value) else {
        // The shape is right; plana can decode it from here.
        let request: JsonRpcRequest =
            serde_json::from_value(value).expect("a validated request decodes");
        return answer(registry, request);
    };
    // The id is echoed back when it is a valid one, even on an invalid request.
    let id = serde_json::from_value::<Id>(value.get("id").cloned().unwrap_or(Value::Null))
        .unwrap_or(Id::Null);
    Some(reply_error(id, error))
}

/// Is `value` a well-formed JSON-RPC 2.0 request? Returns the error if not.
///
/// `jsonrpc` must be exactly `"2.0"`, `method` a string, and `id` — if present —
/// a string or an integer. A batch (an array) is not served.
fn validate_request(value: &Value) -> Option<JsonRpcError> {
    if value.get("jsonrpc").and_then(Value::as_str) != Some(plana::jsonrpc::JSONRPC_VERSION) {
        return Some(JsonRpcError::invalid_request());
    }
    if value.get("method").and_then(Value::as_str).is_none() {
        return Some(JsonRpcError::invalid_request());
    }
    match value.get("id") {
        None | Some(Value::Null) => {}
        Some(Value::String(_)) => {}
        Some(Value::Number(number)) if number.is_i64() => {}
        Some(_) => return Some(JsonRpcError::invalid_request()),
    }
    None
}

/// A validated request to its response — or `None` for a notification.
fn answer(registry: &Registry, request: JsonRpcRequest) -> Option<String> {
    let is_notification = request.id.is_none();
    let id = request.id.unwrap_or(Id::Null);
    let Some(method) = request.method.strip_prefix(METHOD_PREFIX) else {
        // The MCP methods live beside the prefix under their protocol names - an
        // MCP client says `tools/list`, not `kotama.tools/list`. They run the same
        // two functions the HTTP face registers, so what they answer does not
        // depend on the transport. Any other name is unknown: nothing to act on,
        // so no audit entry - and for a notification, no reply.
        let params = request.params.clone().unwrap_or(Value::Null);
        let params = if params.is_null() { json!({}) } else { params };
        let mcp = match request.method.as_str() {
            crate::mcp_face::TOOLS_LIST => Some(crate::mcp_face::tools_list(registry, &params)),
            // mutate: M113 (tools/call on the line face is answered by tools_list)
            crate::mcp_call::TOOLS_CALL => Some(crate::mcp_call::tools_call(registry, &params)),
            // The handshake: `initialize` and `ping` need no session and no
            // target; `notifications/initialized` matches none of these arms and
            // falls through to the notification guard below (M14), as any notice does.
            crate::mcp_face::INITIALIZE => Some(Ok(crate::mcp_face::initialize())),
            crate::mcp_face::PING => Some(Ok(crate::mcp_face::ping())),
            _ => None,
        };
        if let Some(answer) = mcp {
            // mutate: M112 (an MCP notification is answered)
            if is_notification {
                return None;
            }
            return Some(match answer {
                Ok(result) => reply(id, result),
                Err(error) => reply_error(id, error),
            });
        }
        // mutate: M14 (an out-of-prefix notification is answered)
        if is_notification {
            return None;
        }
        return Some(reply_error(
            id,
            JsonRpcError::method_not_found(&request.method),
        ));
    };
    let params = request.params.unwrap_or(Value::Null);
    let (result, error) = dispatch(registry, method, &params);
    // A notification is acted on — the audit records the decision — but gets no reply.
    // mutate: M13 (a notification is answered)
    if is_notification {
        return None;
    }
    match (result, error) {
        (Some(result), _) => Some(reply(id, result)),
        (_, Some(error)) => Some(reply_error(id, error)),
        (None, None) => Some(reply_error(id, JsonRpcError::internal_error("no answer"))),
    }
}

/// Every method this face serves, under [`METHOD_PREFIX`].
pub(crate) const METHOD_PREFIX: &str = "kotama.";

/// The method names, without the prefix, in the order the face lists them.
///
/// Every arm added to `dispatch` below needs its name here: the HTTP face builds its
/// table from this list, so a route missing here is served over the line face and `-32601`
/// over HTTP. The reverse is not enforced - Rust has no reflectable arm table, so an
/// arm added to `dispatch` without a name here compiles and passes every test. The
/// test below pins this list exactly, in order, and nothing more.
pub(crate) const METHODS: &[&str] = &["health", "audit", "reference", "authorize"];

/// Route one method to its result or its error.
pub(crate) fn dispatch(
    registry: &Registry,
    method: &str,
    params: &Value,
) -> (Option<Value>, Option<JsonRpcError>) {
    match method {
        "health" => (Some(json!({ "sessions": registry.len() })), None),
        "audit" => (
            Some(json!({
                // mutate: M5 (the audit lists only allowed decisions)
                "entries": registry
                    .audit()
                    .into_iter()
                    .map(|entry| json!({
                        "session": entry.session,
                        "capability": entry.capability.as_str(),
                        "verdict": verdict_name(entry.verdict),
                    }))
                    .collect::<Vec<_>>(),
            })),
            None,
        ),
        "reference" => {
            let Some(session) = params.get("session").and_then(Value::as_str) else {
                return (
                    None,
                    Some(JsonRpcError::invalid_params("reference needs a session")),
                );
            };
            (
                Some(match registry.reference(session) {
                    Some(reference) => json!({
                        "id": reference.id,
                        "target": {
                            "pid": reference.target.pid(),
                            "boot_token": reference.target.boot_token(),
                        },
                        // mutate: M9 (the grant travels under a renamed variant)
                        "grant": reference.grant,
                    }),
                    None => Value::Null,
                }),
                None,
            )
        }
        "authorize" => {
            let Some(session) = params.get("session").and_then(Value::as_str) else {
                return (
                    None,
                    Some(JsonRpcError::invalid_params("authorize needs a session")),
                );
            };
            let Some(name) = params.get("capability").and_then(Value::as_str) else {
                return (
                    None,
                    Some(JsonRpcError::invalid_params("authorize needs a capability")),
                );
            };
            let Some(capability) = parse_capability(name) else {
                return (
                    None,
                    Some(JsonRpcError::invalid_params(&format!(
                        "unknown capability: {name}"
                    ))),
                );
            };
            // mutate: M1 (an unknown session is answered without an audit entry)
            let verdict = registry.authorize(session, capability);
            (Some(json!({ "verdict": verdict_name(verdict) })), None)
        }
        other => (
            None,
            Some(JsonRpcError::method_not_found(&format!(
                "{METHOD_PREFIX}{other}"
            ))),
        ),
    }
}

fn reply(id: Id, result: Value) -> String {
    serde_json::to_string(&JsonRpcResponse::success(id, result))
        .expect("a response always serialises")
}

fn reply_error(id: Id, error: JsonRpcError) -> String {
    serde_json::to_string(&JsonRpcResponse::error(id, error)).expect("a response always serialises")
}

// mutate: M4 (the verdict names are swapped)
fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allowed => "allowed",
        Verdict::Refused => "refused",
        Verdict::Unknown => "unknown",
    }
}

// mutate: M2 (an unknown capability falls back to a default)
fn parse_capability(name: &str) -> Option<Capability> {
    CAPABILITIES
        .iter()
        .copied()
        .find(|capability| capability.as_str() == name)
}
#[cfg(test)]
mod tests {
    use super::*;
    use kotama_host::control::Session;
    use kotama_proto::Grant;

    /// 每个测试自己的私有目录（0o700）里的套接字路径：进程 id + tag 分开并行
    /// 运行，建前先清掉上一次留下的目录。plana 的加固绑定拒绝宽于 0o700 的父
    /// 目录，所以测试不再把 socket 直接放在 /tmp 下。
    fn socket_path(tag: &str) -> std::path::PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent = std::env::temp_dir()
                .join(format!("kotama-local-socket-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&parent);
            std::fs::create_dir(&parent).expect("creates the private parent");
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
                .expect("chmods the parent");
            parent.join("kotama.sock")
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join(format!(
                "kotama-local-socket-{}-{tag}.sock",
                std::process::id()
            ))
        }
    }

    /// 连一个带超时的客户端：没有超时的话，一个「服务端不再应答」的变异会让
    /// 测试永远阻塞，而不是红。
    async fn connect(path: &std::path::Path) -> JsonRpcTransport {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            JsonRpcTransport::connect_local(path),
        )
        .await
        .expect("connects within 5 s")
        .expect("connects")
    }

    /// 发一行、读回一行、解成 `JsonRpcResponse`。
    async fn round_trip(transport: &mut JsonRpcTransport, line: &str) -> JsonRpcResponse {
        transport.write_line(line).await.expect("writes");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), transport.read_line())
            .await
            .expect("a reply within 5 s")
            .expect("reads")
            .expect("a reply line");
        serde_json::from_str(&reply).expect("reply is a JSON-RPC response")
    }

    /// 关掉服务端并清掉它留下的套接字文件。
    async fn cleanup(server: LocalServer, path: &std::path::Path) {
        server.shutdown().await;
        let _ = std::fs::remove_file(path);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }

    fn call(id: &str, method: &str, params: Value) -> String {
        serde_json::to_string(&JsonRpcRequest {
            jsonrpc: plana::jsonrpc::JSONRPC_VERSION.into(),
            id: Some(Id::String(id.into())),
            method: method.into(),
            params: Some(params),
        })
        .expect("encodes")
    }

    /// Run one line through `handle` and require a reply.
    fn parse(registry: &Registry, line: &str) -> JsonRpcResponse {
        let text = handle(registry, line).expect("a request gets a reply");
        serde_json::from_str(&text).expect("reply is a JSON-RPC response")
    }

    /// Run one line through `handle` and require silence.
    fn silence(registry: &Registry, line: &str) {
        assert!(
            handle(registry, line).is_none(),
            "a notification gets no reply"
        );
    }

    /// 未知会话的判定是 `unknown`，而它照样进审计——拒绝可见正是审计的用途。
    ///
    /// mutate: M1 (an unknown session is answered without an audit entry).
    #[test]
    fn an_unknown_session_is_answered_and_audited() {
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call(
                "r1",
                "kotama.authorize",
                json!({ "session": "ghost", "capability": "read-memory" }),
            ),
        );
        assert_eq!(reply.id, Id::String("r1".into()));
        assert_eq!(reply.result.unwrap()["verdict"], json!("unknown"));
        assert_eq!(registry.audit().len(), 1);
    }

    /// 能力名走线上名字；拼错的名字是 `invalid params`，而不是被当成某个默认能力。
    ///
    /// mutate: M2 (an unknown capability falls back to a default).
    #[test]
    fn a_capability_is_parsed_by_its_wire_name() {
        assert_eq!(
            parse_capability("read-memory"),
            Some(Capability::ReadMemory)
        );
        assert_eq!(parse_capability("ReadMemory"), None);
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call(
                "r2",
                "kotama.authorize",
                json!({ "session": "s", "capability": "readMemory" }),
            ),
        );
        let error = reply.error.expect("an unknown capability is an error");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("unknown capability"),
            "{}",
            error.message
        );
    }

    /// 不是 JSON-RPC 的行按规范回 `parse error`，id 为 null。
    #[test]
    fn a_line_that_is_not_jsonrpc_is_a_parse_error() {
        let registry = Registry::new();
        let reply = parse(&registry, "not json");
        assert_eq!(reply.id, Id::Null);
        assert_eq!(reply.error.expect("parse error").code, -32700);
    }

    /// 前缀外的方法是 `method not found`；`kotama.` 下不认识的也是。
    #[test]
    fn an_unknown_method_is_method_not_found() {
        let registry = Registry::new();
        for method in ["launch_missiles", "kotama.launch_missiles"] {
            let reply = parse(&registry, &call("r", method, Value::Null));
            assert_eq!(reply.error.expect("not found").code, -32601, "{method}");
        }
    }

    /// 缺参数是 `invalid params`，点名缺的是哪一个。
    #[test]
    fn a_missing_parameter_is_invalid_params() {
        let registry = Registry::new();
        let reply = parse(&registry, &call("r", "kotama.authorize", json!({})));
        let error = reply.error.expect("invalid params");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("session"), "{}", error.message);
    }

    /// 请求 id 原样回到响应里：数字与字符串两种都要认。
    #[test]
    fn the_request_id_comes_back_whatever_its_type() {
        let registry = Registry::new();
        for line in [
            r#"{"jsonrpc":"2.0","id":7,"method":"kotama.health"}"#,
            r#"{"jsonrpc":"2.0","id":"abc","method":"kotama.health"}"#,
        ] {
            let reply = parse(&registry, line);
            assert!(reply.result.is_some(), "{line}");
        }
        let reply = parse(
            &registry,
            r#"{"jsonrpc":"2.0","id":7,"method":"kotama.health"}"#,
        );
        assert_eq!(reply.id, Id::Number(7));
    }

    /// 活体往返：本地套接字上绑起来，问 health 再关掉。
    #[tokio::test]
    async fn the_face_answers_health_on_its_local_socket() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("health");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        let mut transport = connect(&path).await;
        let reply = round_trip(
            &mut transport,
            r#"{"jsonrpc":"2.0","id":"h1","method":"kotama.health"}"#,
        )
        .await;
        assert_eq!(reply.id, Id::String("h1".into()));
        assert_eq!(reply.result.unwrap()["sessions"], json!(0));
        cleanup(server, &path).await;
    }

    /// 本地套接字用 plana 的 interprocess 后端绑：Unix 走 UDS、Windows 走命名管道，
    /// 不是平台默认构造的那个通用本地套接字。
    ///
    /// mutate: M11 (the listener uses the unhardened platform constructor).
    #[tokio::test]
    async fn the_local_wire_listens_on_the_interprocess_backend() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("backend");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        assert_eq!(server.backend(), ListenerBackend::Interprocess);
        cleanup(server, &path).await;
    }

    /// 慢 handler 走 blocking 池：一个慢调用不能占住 runtime worker，另一个调用
    /// 不必等它（与 HTTP 面的 blocking 同一个理由：慢 tools/call 可达数百毫秒）。
    #[tokio::test]
    async fn a_slow_handler_runs_on_the_blocking_pool() {
        let started = std::time::Instant::now();
        let slow = tokio::spawn(async {
            blocking(|| {
                std::thread::sleep(std::time::Duration::from_millis(600));
            })
            .await
            .expect("the slow one finishes")
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        blocking(|| std::thread::sleep(std::time::Duration::from_millis(50)))
            .await
            .expect("the fast one finishes");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(400),
            "the fast call waited for the slow one: {:?}",
            started.elapsed()
        );
        slow.await.expect("the slow task finishes");
    }

    /// 已有文件不能被 plana 的绑定顺手删掉：路径存在就拒绝。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_refuses_an_existing_path_without_deleting_it() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("existing");
        std::fs::write(&path, b"keep").expect("writes the file");
        let error = serve_local(Arc::clone(&registry), &path)
            .await
            .expect_err("an existing path is refused");
        assert!(matches!(error, ServeError::Socket(_)), "{error}");
        assert_eq!(std::fs::read(&path).expect("still there"), b"keep");
        let _ = std::fs::remove_file(&path);
    }

    /// bind 失败时私有父目录原样留下：plana 的加固绑定不再 chmod 父目录（旧绑定会先
    /// 改到 0o777）。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_leaves_a_private_parent_alone_when_the_bind_fails() {
        use std::os::unix::fs::PermissionsExt;
        let registry = Arc::new(Registry::new());
        let parent = std::env::temp_dir().join(format!("kotama-local-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir(&parent).expect("creates the parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
            .expect("chmods the parent");
        let path = parent.join(format!("{}.sock", "a".repeat(120)));
        let error = serve_local(Arc::clone(&registry), &path)
            .await
            .expect_err("a path that long cannot bind");
        assert!(matches!(error, ServeError::Socket(_)), "{error}");
        assert_eq!(
            std::fs::metadata(&parent)
                .expect("parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// bind 失败且父目录是新建的：plana 的加固绑定建出的目录就是 0o700，失败后原样留下。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_restricts_a_new_parent_directory_when_the_bind_fails() {
        use std::os::unix::fs::PermissionsExt;
        let registry = Arc::new(Registry::new());
        let base =
            std::env::temp_dir().join(format!("kotama-local-newfail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).expect("creates the base");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
            .expect("chmods the base");
        let parent = base.join("nested");
        let path = parent.join(format!("{}.sock", "a".repeat(120)));
        let error = serve_local(Arc::clone(&registry), &path)
            .await
            .expect_err("a path that long cannot bind");
        assert!(matches!(error, ServeError::Socket(_)), "{error}");
        assert_eq!(
            std::fs::metadata(&parent)
                .expect("nested parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 私有父目录（0o700）照用，socket 由 plana 的加固绑定落在 0o600。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_keeps_a_private_parent_and_restricts_the_socket() {
        use std::os::unix::fs::PermissionsExt;
        let registry = Arc::new(Registry::new());
        let parent = std::env::temp_dir().join(format!("kotama-local-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir(&parent).expect("creates the parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
            .expect("chmods the parent");
        let path = parent.join("kotama.sock");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        assert_eq!(
            std::fs::metadata(&parent)
                .expect("parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("socket")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        cleanup(server, &path).await;
        let _ = std::fs::remove_dir(&parent);
    }

    /// 父目录由绑定新建时是 0o700，socket 0o600（全部由 plana 完成，本面不再 chmod）。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_restricts_a_parent_directory_it_created() {
        use std::os::unix::fs::PermissionsExt;
        let registry = Arc::new(Registry::new());
        let parent = std::env::temp_dir().join(format!("kotama-local-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        let path = parent.join("kotama.sock");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        assert_eq!(
            std::fs::metadata(&parent)
                .expect("parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("socket")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        cleanup(server, &path).await;
        let _ = std::fs::remove_dir(&parent);
    }

    /// 父目录已存在且宽于 0o700：plana 的加固绑定拒绝（不收紧别人共享的目录），目录
    /// 模式原样、不落 socket——要用自己的目录。
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_local_refuses_a_parent_wider_than_0700() {
        use std::os::unix::fs::PermissionsExt;
        let registry = Arc::new(Registry::new());
        let parent = std::env::temp_dir().join(format!("kotama-local-wide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir(&parent).expect("creates the parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
            .expect("widens the parent");
        let path = parent.join("kotama.sock");
        let error = serve_local(Arc::clone(&registry), &path)
            .await
            .expect_err("a parent wider than 0o700 is refused");
        assert!(matches!(error, ServeError::Socket(_)), "{error}");
        assert!(!path.exists(), "no socket is left behind");
        assert_eq!(
            std::fs::metadata(&parent)
                .expect("parent")
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "the shared directory is not narrowed"
        );
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// 同 uid 门：对端报本进程 uid 才放行；别的 uid 拒绝；平台报不出 uid（Windows、
    /// 问不出的流）放行。构造的 PeerIdentity 直接驱动判定——测试进程造不出别的 uid
    /// 的连接，判定本身必须单测。
    #[test]
    fn peer_allowed_serves_only_this_uid() {
        let same = PeerIdentity {
            pid: Some(4242),
            euid: Some(1000),
            egid: Some(1000),
        };
        let other = PeerIdentity {
            pid: Some(4243),
            euid: Some(1001),
            egid: Some(1000),
        };
        let unknown = PeerIdentity {
            pid: None,
            euid: None,
            egid: None,
        };
        assert!(
            peer_allowed(Ok(&same), Some(1000)),
            "the same uid is served"
        );
        assert!(
            !peer_allowed(Ok(&other), Some(1000)),
            "another uid is dropped before a line is read"
        );
        assert!(
            peer_allowed(Ok(&unknown), Some(1000)),
            "no reported uid is served"
        );
        assert!(peer_allowed(Ok(&other), None), "no gate on this platform");
        let failed = std::io::Error::other("no credentials");
        assert!(
            peer_allowed(Err(&failed), Some(1000)),
            "a stream that cannot be asked is served"
        );
    }

    /// 空行在 plana 的 read_line 里读成 None，连接因此关闭（旧 TCP face 跳过空行；
    /// 两边的空行处理不同已写进 next_line 文档）。
    #[tokio::test]
    async fn a_blank_line_ends_the_local_connection() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("blank");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        let mut transport = connect(&path).await;
        transport.write_line("").await.expect("writes a blank line");
        let line = tokio::time::timeout(std::time::Duration::from_secs(5), transport.read_line())
            .await
            .expect("ends within 5 s")
            .expect("reads");
        assert!(
            line.is_none(),
            "connection closed after the blank line: {line:?}"
        );
        cleanup(server, &path).await;
    }

    /// 三条判定各有各的线上名字：互换任意两臂会让调用方读到相反结论。
    ///
    /// mutate: M4 (the verdict names are swapped).
    #[test]
    fn every_verdict_has_its_own_wire_name() {
        assert_eq!(verdict_name(Verdict::Allowed), "allowed");
        assert_eq!(verdict_name(Verdict::Refused), "refused");
        assert_eq!(verdict_name(Verdict::Unknown), "unknown");
    }

    /// 审计返回**所有**判定，不只允许的——拒绝可见才是审计的意义。
    ///
    /// mutate: M5 (the audit lists only allowed decisions).
    #[test]
    fn the_audit_lists_decisions_whatever_the_verdict() {
        let registry = Registry::new();
        let _ = handle(
            &registry,
            &call(
                "a",
                "kotama.authorize",
                json!({ "session": "ghost", "capability": "read-memory" }),
            ),
        );
        let reply = parse(&registry, &call("b", "kotama.audit", Value::Null));
        let result = reply.result.expect("audit answers");
        let entries = result["entries"].as_array().expect("entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["verdict"], json!("unknown"));
    }

    /// 一个连接上可以连问多次：只答第一行会让壳的第二次调用挂住。
    ///
    /// mutate: M7 (a connection answers only its first line).
    #[tokio::test]
    async fn a_connection_answers_every_line() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("every");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        let mut transport = connect(&path).await;
        for id in ["1", "2"] {
            let reply = round_trip(
                &mut transport,
                &format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"kotama.health"}}"#),
            )
            .await;
            assert_eq!(reply.id, Id::String(id.into()));
        }
        drop(transport);
        cleanup(server, &path).await;
    }

    /// 两个连接互不阻塞：一条占用中的连接不能让下一条等。
    ///
    /// mutate: M6 (connections are served one after another).
    #[tokio::test]
    async fn two_connections_are_answered_independently() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("two");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        let first = connect(&path).await;
        let mut second = connect(&path).await;
        // Keep `first` open and unanswered while `second` is served.
        let reply = round_trip(
            &mut second,
            r#"{"jsonrpc":"2.0","id":"s","method":"kotama.health"}"#,
        )
        .await;
        assert!(
            reply.result.is_some(),
            "second is served while the first is idle"
        );
        drop(first);
        drop(second);
        cleanup(server, &path).await;
    }

    /// 关闭之后不再接受连接。
    #[tokio::test]
    async fn shutdown_stops_accepting() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("shutdown");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        server.shutdown().await;
        assert!(JsonRpcTransport::connect_local(&path).await.is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// 能力表的线上名字都能被自己解析回来，且表里没有重复。
    #[test]
    fn the_capability_table_round_trips_its_names() {
        for capability in CAPABILITIES {
            assert_eq!(parse_capability(capability.as_str()), Some(*capability));
        }
        let mut names: Vec<&str> = CAPABILITIES.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CAPABILITIES.len());
    }

    /// 丢弃句柄就停止接受连接——一个仍然在服务的监听器，是调用方以为已经关掉的
    /// 面。由 M10 钉住。
    #[tokio::test]
    async fn dropping_the_server_stops_accepting() {
        let registry = Arc::new(Registry::new());
        let path = socket_path("drop");
        let server = serve_local(Arc::clone(&registry), &path)
            .await
            .expect("binds the local socket");
        drop(server);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(JsonRpcTransport::connect_local(&path).await.is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// 一份授予过一遍 serde 再读回来还是同一份授予：serde 名与线上名字是同一套。
    ///
    /// 没有变异钉这条（M9 钉的是 `reference` 经 `handle` 的 grant 投影；这条只验 Grant 自身的 serde 往返）。
    #[test]
    fn a_grant_survives_the_wire_under_its_wire_names() {
        let grant = kotama_proto::Grant::read_only().with(Capability::Freeze);
        let wire = serde_json::to_value(&grant).expect("grant serialises");
        let names: Vec<String> = wire["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .map(|value| value.as_str().expect("name").to_string())
            .collect();
        for name in &names {
            assert!(
                parse_capability(name).is_some(),
                "{name} must be a name authorize takes"
            );
        }
        assert!(names.contains(&"freeze".to_string()));
        let back: kotama_proto::Grant = serde_json::from_value(wire).expect("grant reads back");
        assert_eq!(back, grant);
    }

    /// `close` 不在面上：它是唯一改 registry 状态的方法，却既不受 `Grant` 门、
    /// 也不留审计。会话生命周期归注册表的所有者，等有鉴权模型再加。
    ///
    /// 没有变异钉这条（加回 `close` 臂的变异可表达，但本片没放进 spec）。
    #[test]
    fn close_is_not_on_the_wire() {
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call("c", "kotama.close", json!({ "session": "s" })),
        );
        assert_eq!(reply.error.expect("not on the wire").code, -32601);
    }

    /// notification（无 id）被处理——审计留痕——但**不回包**；规范 MUST NOT reply。
    ///
    /// mutate: M13 (a notification is answered).
    #[test]
    fn a_notification_is_acted_on_but_not_answered() {
        let registry = Registry::new();
        silence(
            &registry,
            r#"{"jsonrpc":"2.0","method":"kotama.authorize","params":{"session":"ghost","capability":"read-memory"}}"#,
        );
        assert_eq!(registry.audit().len(), 1, "the decision was still recorded");
        // An explicit `id: null` is a notification too.
        silence(
            &registry,
            r#"{"jsonrpc":"2.0","id":null,"method":"kotama.health"}"#,
        );
        // Whatever the method: unknown, or outside the prefix — silence either way, and
        // nothing to act on, so no audit entry.
        silence(&registry, r#"{"jsonrpc":"2.0","method":"launch_missiles"}"#);
        silence(&registry, r#"{"jsonrpc":"2.0","method":"other.health"}"#);
        assert_eq!(
            registry.audit().len(),
            1,
            "unknown methods leave no audit entry"
        );
    }

    /// JSON 合法但不是合法请求的，回 `-32600 Invalid Request` 而不是 `-32700 Parse error`：
    /// 版本不是 2.0、缺 method、id 是数组/对象/浮点、batch。
    #[test]
    fn a_malformed_request_is_invalid_request_not_parse_error() {
        let registry = Registry::new();
        for line in [
            r#"{"jsonrpc":"1.0","method":"kotama.health"}"#,
            r#"{"method":"kotama.health"}"#,
            r#"{"jsonrpc":"2.0"}"#,
            r#"{"jsonrpc":"2.0","id":[1],"method":"kotama.health"}"#,
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"kotama.health"}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"kotama.health"}"#,
            r#"[{"jsonrpc":"2.0","id":1,"method":"kotama.health"}]"#,
            r#"{"jsonrpc":"2.0","id":9223372036854775808,"method":"kotama.health"}"#,
        ] {
            let reply = parse(&registry, line);
            assert_eq!(reply.error.expect("invalid").code, -32600, "{line}");
        }
    }

    /// 合法的 id 在 `Invalid Request` 的回包里也原样回：调用方靠它对上请求。
    #[test]
    fn an_invalid_request_echoes_a_valid_id() {
        let registry = Registry::new();
        let reply = parse(&registry, r#"{"jsonrpc":"2.0","id":"x","method":7}"#);
        assert_eq!(reply.id, Id::String("x".into()));
        assert_eq!(reply.error.expect("invalid").code, -32600);
    }

    /// 错误路径的 id 也回原值：五条错误测试里没有一条断言过它。
    #[test]
    fn an_error_response_echoes_the_request_id() {
        let registry = Registry::new();
        for line in [
            r#"{"jsonrpc":"2.0","id":42,"method":"kotama.nope"}"#,
            r#"{"jsonrpc":"2.0","id":42,"method":"kotama.authorize","params":{}}"#,
        ] {
            let reply = parse(&registry, line);
            assert!(reply.error.is_some(), "{line}");
            assert_eq!(reply.id, Id::Number(42), "{line}");
        }
    }

    /// 经 `handle` 走 `kotama.reference`：会话不存在回 null；这条臂此前零覆盖，
    /// 改坏它的变异根本没人看见。
    ///
    /// 没有变异钉这条（M9 钉的是有会话那条的 grant 投影）。
    #[test]
    fn reference_through_the_wire_answers_null_for_an_unknown_session() {
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call("ref", "kotama.reference", json!({ "session": "ghost" })),
        );
        assert_eq!(reply.id, Id::String("ref".into()));
        // serde reads a JSON `null` result as `None`; that is the wire form
        // for "no such session", distinct from an error object.
        assert!(reply.error.is_none(), "{:?}", reply.error);
        assert!(reply.result.is_none());
    }

    /// `authorize` 缺 `capability` 与缺 `session` 一样是 `-32602`，且点名缺的那个。
    #[test]
    fn authorize_without_a_capability_is_invalid_params() {
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call("a", "kotama.authorize", json!({ "session": "s" })),
        );
        let error = reply.error.expect("invalid params");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("capability"), "{}", error.message);
    }

    /// 响应的 `jsonrpc` 字段是 plana 的常量，不是这里手写的一个串。
    #[test]
    fn the_response_carries_planas_version_string() {
        let registry = Registry::new();
        let text = handle(
            &registry,
            r#"{"jsonrpc":"2.0","id":1,"method":"kotama.health"}"#,
        )
        .expect("reply");
        let value: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(value["jsonrpc"], json!(plana::jsonrpc::JSONRPC_VERSION));
    }

    /// 双前缀 `kotama.kotama.health` 不是任何方法：前缀只剥一次。
    #[test]
    fn a_double_prefix_is_not_a_method() {
        let registry = Registry::new();
        let reply = parse(&registry, &call("d", "kotama.kotama.health", Value::Null));
        assert_eq!(reply.error.expect("not found").code, -32601);
    }
    /// 经 `handle` 走 `kotama.reference` 的**有会话**路径：grant 在线上是 kebab 名字，
    /// 能原样喂回 `authorize`。这条臂此前只有 null 路径有测试，改坏 grant 投影的
    /// 变异没人看见。
    ///
    /// mutate: M9 (the grant is reported under a renamed variant).
    #[test]
    fn reference_through_the_wire_reports_the_grant_under_wire_names() {
        let process =
            kotama_host::TargetProcess::open(i32::try_from(std::process::id()).expect("pid fits"))
                .expect("open self");
        let registry = Registry::new();
        registry
            .register("self", Session::read_only(process), Grant::read_only())
            .expect("register");
        let reply = parse(
            &registry,
            &call("r", "kotama.reference", json!({ "session": "self" })),
        );
        let result = reply.result.expect("a registered session has a reference");
        let names = result["grant"]["capabilities"]
            .as_array()
            .expect("grant capabilities");
        assert!(names.iter().any(|n| n == "list-modules"), "{result}");
        assert!(names
            .iter()
            .all(|n| parse_capability(n.as_str().unwrap()).is_some()));
        assert_eq!(result["target"]["pid"], json!(std::process::id() as i64));
    }

    /// The stdio transport is its own loop over a pair of pipes (the local
    /// socket runs `serve_connection` over plana's transport and hands the same
    /// `handle` every line): every request line gets one reply line, a
    /// notification gets none, a blank line is skipped, and EOF ends the run
    /// cleanly. Nothing is bound.
    #[test]
    fn serve_lines_answers_each_request_and_skips_the_rest() {
        let registry = Registry::new();
        let first = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let notice = r#"{"jsonrpc":"2.0","method":"kotama.health"}"#;
        let second = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let input = format!("\n{first}\n{notice}\n{second}\n");
        let mut output: Vec<u8> = Vec::new();
        serve_lines(
            &registry,
            std::io::Cursor::new(input.as_bytes()),
            &mut output,
        )
        .expect("EOF is not an error");
        let lines: Vec<&str> = output
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(std::str::from_utf8)
            .map(|l| l.expect("utf-8"))
            .collect();
        assert_eq!(
            lines.len(),
            2,
            "two requests, one notification, one blank: {output:?}"
        );
        for (index, line) in lines.iter().enumerate() {
            let reply: JsonRpcResponse = serde_json::from_str(line).expect("a JSON-RPC reply");
            assert_eq!(reply.id, Id::Number((index as i64) + 1), "{line}");
            // `tools/list` with the bare `{}` lists the read-only tools; the
            // result says the request reached the MCP dispatch, not a generic
            // error, and the id above says which reply it was.
            let result = reply.result.expect("lists");
            let tools = result["tools"].as_array().expect("a list");
            assert!(
                tools.iter().any(|tool| tool["name"] == "session_open"),
                "{line}"
            );
        }
    }

    /// The MCP methods answer on the line face (stdio and the local socket both
    /// hand every line to `handle`) under their protocol names - the same two functions the HTTP
    /// face registers, so the transport does not decide what they say. An
    /// unknown name is still method-not-found, and an MCP notification, like
    /// every notification, gets no reply.
    #[test]
    fn the_mcp_methods_answer_on_the_line_face_by_name() {
        let registry = Registry::new();
        // `tools/list` with the protocol's bare `{}` lists the read-only tools -
        // which proves the request reached `tools_list` and not the
        // method-not-found branch, and that a stock client's opening sequence
        // gets an answer before it has a session.
        let reply = parse(&registry, &call("r", "tools/list", json!({})));
        let result = reply.result.expect("lists");
        let tools = result["tools"].as_array().expect("a list");
        assert!(
            tools.iter().any(|tool| tool["name"] == "session_open"),
            "{tools:?}"
        );
        // `tools/call` for an unknown tool is refused by name too.
        let reply = parse(
            &registry,
            &call("r", "tools/call", json!({"name": "frobnicate"})),
        );
        let error = reply.error.expect("refused");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(error.message.contains("frobnicate"), "{error:?}");
        // A name that is neither a kotama method nor an MCP one is not found.
        let reply = parse(&registry, &call("r", "launch_missiles", Value::Null));
        assert_eq!(reply.error.expect("not found").code, -32601);
        // An MCP notification is acted on but not answered.
        let line = r#"{"jsonrpc":"2.0","method":"tools/list","params":{}}"#;
        assert!(
            handle(&registry, line).is_none(),
            "a notification gets no reply"
        );
    }

    /// The handshake comes through on the line face too: `initialize` and
    /// `ping` answer, `notifications/initialized` is a notification and stays
    /// silent - which is what a stock MCP client sends first over stdio.
    #[test]
    fn the_handshake_answers_on_the_line_face() {
        let registry = Registry::new();
        let reply = parse(
            &registry,
            &call("r", "initialize", json!({"protocolVersion": "2025-03-26"})),
        );
        assert_eq!(
            reply.result.expect("answers")["protocolVersion"],
            "2025-03-26"
        );
        let reply = parse(&registry, &call("r", "ping", Value::Null));
        assert_eq!(reply.result.expect("answers"), json!({}));
        let notice = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(
            handle(&registry, notice).is_none(),
            "a notification gets no reply"
        );
    }
}
