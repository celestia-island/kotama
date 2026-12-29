//! The HTTP face: the local wire's methods plus the MCP ones, behind plana's
//! router.
//!
//! The line face (#241) speaks plana's envelope line by line over a socket; this
//! one mounts the same `dispatch` through plana's `RpcMethodMap` so the family's
//! HTTP surface - POST and WebSocket on one route - serves it. Beside those, and
//! here, the MCP methods - the `initialize` / `ping` handshake and `tools/list`
//! from [`crate::mcp_face`], `tools/call` from [`crate::mcp_call`] - are
//! registered under their protocol names beside the `kotama.` ones; the line face
//! (`face` - the stdio loop and the local socket both call its `handle`) routes
//! the same names to the same functions. No router is written here. The bind
//! policy is this HTTP listener's: loopback and private ranges by default, a
//! public address only when named; the local socket face binds no network address
//! and does not consult it.
//!
//! What differs from the line face is plana's router, not this crate: a malformed
//! body is an HTTP 400 rather than a `-32700` envelope, and a notification is
//! answered with `id: null` where the line face stays silent. Both are inherited
//! and are not papered over.

use std::net::SocketAddr;
use std::sync::Arc;

use plana::jsonrpc::{rpc_axum_router, JsonRpcError, RpcMethodMap};
use serde_json::{json, Value};

use kotama_registry::Registry;

use crate::face::{dispatch, METHOD_PREFIX};
use crate::policy::BindPolicy;

/// Build the method table the HTTP face serves.
///
/// Every `kotama.` method goes through the same `dispatch` the line face uses, so a
/// verdict is reached and audited identically whichever face asked. The MCP
/// methods are registered beside them under their protocol names - an MCP client
/// calls `tools/list`, not `kotama.tools/list`.
#[must_use]
pub fn method_map(registry: Arc<Registry>) -> RpcMethodMap {
    let mut map = RpcMethodMap::empty();
    let mcp = Arc::clone(&registry);
    map = map.method(crate::mcp_face::TOOLS_LIST, move |params| {
        let mcp = Arc::clone(&mcp);
        blocking(move || crate::mcp_face::tools_list(&mcp, &params))
    });
    let mcp = Arc::clone(&registry);
    map = map.method(crate::mcp_call::TOOLS_CALL, move |params| {
        let mcp = Arc::clone(&mcp);
        blocking(move || crate::mcp_call::tools_call(&mcp, &params))
    });
    // The handshake's two request methods. `notifications/initialized` is a
    // notification: plana's router answers it with `id: null` and -32601, where
    // the line face stays silent - see the test below.
    map = map.method(crate::mcp_face::INITIALIZE, |_params| async {
        Ok(crate::mcp_face::initialize())
    });
    map = map.method(crate::mcp_face::PING, |_params| async {
        Ok(crate::mcp_face::ping())
    });
    for method in crate::face::METHODS {
        let name = format!("{METHOD_PREFIX}{method}");
        let registry = Arc::clone(&registry);
        map = map.method(&name, move |params| {
            let registry = Arc::clone(&registry);
            blocking(move || {
                let params = match params {
                    Value::Null => json!({}),
                    other => other,
                };
                match dispatch(&registry, method, &params) {
                    (Some(result), _) => Ok(result),
                    (_, Some(error)) => Err(error),
                    (None, None) => Err(JsonRpcError::internal_error("no answer")),
                }
            })
        });
    }
    map
}

/// Run one synchronous handler on the blocking pool and await its answer.
///
/// The handlers here are synchronous and some run for eighty seconds on a
/// large image. Run inline on the runtime, such a handler holds its worker for
/// the whole run: on a current-thread runtime that is the only worker, and
/// every other connection - the plain 404s included - waits behind it (measured:
/// an 8 s `func_list` delayed a `kotama.health` on another connection by 7.6 s).
/// The connections are concurrent either way; axum spawns each one. Off the
/// runtime, the task yields at the first poll and the worker is free meanwhile.
/// A panicking or cancelled handler surfaces as an internal error, not as a
/// hung request.
async fn blocking<T, F>(work: F) -> Result<T, JsonRpcError>
where
    F: FnOnce() -> Result<T, JsonRpcError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| {
            let message = format!("handler did not finish: {error}");
            Err(JsonRpcError::internal_error(message.as_str()))
        })
}

/// The axum router: plana's, over [`method_map`].
pub fn router(registry: Arc<Registry>) -> axum::Router {
    rpc_axum_router(method_map(registry))
}

/// Bind the policy-checked address and serve the router on it until dropped.
///
/// # Errors
/// [`ServeError::Refused`] when the policy rejects the address,
/// [`ServeError::Io`] when the listener cannot bind.
pub async fn serve_http(
    registry: Arc<Registry>,
    requested: SocketAddr,
    policy: &BindPolicy,
) -> Result<HttpServer, ServeError> {
    let address = policy.resolve(requested).map_err(ServeError::Refused)?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(ServeError::Io)?;
    let address = listener.local_addr().map_err(ServeError::Io)?;
    let app = router(registry);
    let stop = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&stop);
    let handle = tokio::spawn(async move {
        // The result is dropped on purpose. axum's graceful serve returns
        // `Ok` on every path that ends it - accept errors are retried inside - so
        // what is left is a panic, and the handle is for joining on shutdown.
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                signal.notified().await;
            })
            .await;
    });
    Ok(HttpServer {
        address,
        stop,
        handle: Some(handle),
    })
}

/// A running HTTP face.
#[derive(Debug)]
pub struct HttpServer {
    address: SocketAddr,
    stop: Arc<tokio::sync::Notify>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HttpServer {
    /// The address actually bound.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Signals the listener and waits for the server task to finish.
    ///
    /// What that covers: the accept loop, and HTTP requests in flight - axum's
    /// graceful path counts their connection tasks, so this does not return while
    /// one is being served. What it does not cover: an upgraded WebSocket. axum
    /// hands that socket to `on_upgrade`'s own task, which the graceful path never
    /// counts, so this can return while a WebSocket is still live - and still
    /// answering every method this face serves, not merely open. A caller that
    /// needs every socket closed must track its own sessions and stop accepting
    /// first. Both halves are pinned by tests rather than left implicit.
    ///
    /// There is no internal ceiling: a bound would return while requests were
    /// still running, and the caller could not tell. A test that needs to avoid
    /// waiting wraps this in its own timeout instead of changing what it promises.
    pub async fn shutdown(mut self) {
        self.stop.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

/// Why the HTTP face could not start.
#[derive(Debug)]
pub enum ServeError {
    /// The policy refused the address before anything was bound.
    Refused(crate::policy::BindRefusal),
    /// The listener could not be bound.
    Io(std::io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "refused: {refusal}"),
            Self::Io(error) => write!(f, "bind: {error}"),
        }
    }
}

impl std::error::Error for ServeError {}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::face::handle;
    use crate::policy::BindPolicy;

    /// One raw HTTP POST, returning the parsed JSON body of the reply.
    /// Hand-rolled so the test needs no HTTP client dependency.
    async fn post(addr: SocketAddr, body: &str) -> Value {
        let (status, text) = post_raw(addr, body).await;
        assert!(status.contains("200"), "{status} {text}");
        serde_json::from_str(text.lines().last().unwrap_or("")).expect("json body")
    }

    /// One raw HTTP POST, returning (status line, whole body text).
    async fn post_raw(addr: SocketAddr, body: &str) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text.lines().next().unwrap_or("").to_string();
        (status, text)
    }

    /// Over the real route, inherited from plana's `handle_request`: a
    /// notification (no id) is answered with `id: null`, where the line face stays
    /// silent. (The method-as-id shape belongs to `RpcMethodMap::dispatch`, which
    /// the router never calls; an earlier version of this test pinned that helper
    /// and called it the HTTP face.) This goes over a socket, so it is the route
    /// that is pinned, not a helper beside it.
    #[tokio::test]
    async fn a_notification_is_answered_with_a_null_id_unlike_the_line_face() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let line = r#"{"jsonrpc":"2.0","method":"kotama.health"}"#;
        let json = post(server.local_addr(), line).await;
        assert_eq!(json["id"], Value::Null, "{json}");
        assert!(json.get("result").is_some(), "answered, not silenced");
        // The line face on the same line: silence.
        assert!(crate::face::handle(&registry, line).is_none());
        server.shutdown().await;
    }

    /// A malformed body is an HTTP 400, not a JSON-RPC envelope - inherited from
    /// the router's extractor. A batch is also a 400 here where the line face says
    /// `-32600`. Both are pinned so the table in the module doc cannot drift.
    #[tokio::test]
    async fn a_malformed_body_and_a_batch_are_http_400() {
        let server = serve_http(
            Arc::new(Registry::new()),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        // Three shapes, three different 400s - the router's extractor answers
        // none of them with a JSON-RPC envelope the line face would produce:
        // a body that is not JSON is `text/plain`, and a JSON value the request
        // type cannot decode (a batch, a missing field, a bad id) is a bare
        // `-32700` object with no `jsonrpc` and no echoed id.
        for (body, want) in [
            ("not json", "text/plain"),
            ("", "text/plain"),
            (
                r#"[{"jsonrpc":"2.0","id":1,"method":"kotama.health"}]"#,
                "-32700",
            ),
        ] {
            let (status, text) = post_raw(server.local_addr(), body).await;
            assert!(status.contains("400"), "{body:?}: {status} {text}");
            assert!(text.contains(want), "{body:?}: expected {want} in {text}");
        }
        server.shutdown().await;
    }

    /// The handshake's two methods are wired here as on the line face: both
    /// answer over a real socket, and each with the other method's shape - the
    /// wiring, not the function, is what this pins: dropping the ping route, or
    /// answering ping with initialize's shape, went green through every other test.
    ///
    /// MUT:http-ping-unwired (the ping route answers initialize's shape instead:
    /// this test must redden on the `{}` it expects)
    #[tokio::test]
    async fn the_handshake_is_wired_on_the_http_face() {
        let server = serve_http(
            Arc::new(Registry::new()),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let addr = server.local_addr();
        let init = post(
            addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        )
        .await;
        assert_eq!(
            init["result"]["protocolVersion"],
            crate::mcp_face::PROTOCOL_VERSION
        );
        assert!(
            init["result"]["capabilities"].get("tools").is_some(),
            "{init}"
        );
        let pong = post(addr, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#).await;
        assert_eq!(pong["result"], Value::Object(Default::default()), "{pong}");
        assert!(pong["result"].get("protocolVersion").is_none(), "{pong}");
        server.shutdown().await;
    }

    /// `notifications/initialized` on this face is what plana's router makes of
    /// any unregistered notification: a `-32601` envelope with `id: null`, not
    /// the line face's silence. The handshake does not change that, and the
    /// two faces are documented as differing here.
    #[tokio::test]
    async fn the_initialized_notice_is_a_null_id_error_on_this_face() {
        let server = serve_http(
            Arc::new(Registry::new()),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let reply = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert_eq!(reply["id"], Value::Null, "{reply}");
        assert_eq!(reply["error"]["code"], -32601, "{reply}");
        assert!(handle(
            &Registry::new(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());
        server.shutdown().await;
    }

    /// An error from `dispatch` reaches the client as a JSON-RPC error, not as
    /// a null result: `authorize` without a capability is `-32602` over HTTP.
    #[tokio::test]
    async fn an_invalid_params_error_travels_through_the_route() {
        let server = serve_http(
            Arc::new(Registry::new()),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let json = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","id":"e","method":"kotama.authorize","params":{"session":"s"}}"#,
        )
        .await;
        let error = json["error"].as_object().expect("an error object");
        assert_eq!(error["code"], json!(-32602), "{json}");
        assert_eq!(json["id"], json!("e"));
        server.shutdown().await;
    }

    /// Dropping the server stops it, and `shutdown` waits for it - on this face
    /// `shutdown` also drains in-flight HTTP requests.
    #[tokio::test]
    async fn dropping_stops_and_shutdown_waits() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let addr = server.local_addr();
        server.shutdown().await;
        // A blocking connect: on this runtime the task cannot be polled while it
        // blocks, so `is_err` means serve actually stopped before shutdown
        // returned - not that a subsequent await let it finish.
        assert!(std::net::TcpStream::connect(addr).is_err());

        let server = serve_http(registry, addr, &BindPolicy::lan_only())
            .await
            .expect("rebinds");
        let addr = server.local_addr();
        drop(server);
        // Dropping only signals; give the task a chance to observe it.
        for _ in 0..50 {
            if std::net::TcpStream::connect(addr).is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the listener still accepts after drop");
    }

    /// The HTTP table covers what the line face routes. `METHODS` is one source
    /// and `dispatch`'s `match` is another; this compares the table against the
    /// face itself, so a method dropped from the list fails here instead of only
    /// in review. The face is asked through `handle`, which never reads `METHODS`.
    #[tokio::test]
    async fn the_table_covers_every_method_the_line_face_routes() {
        // Exact, in order: a name added here that `dispatch` does not route, or a
        // route added to `dispatch` without a name here passes every test: Rust
        // has no reflectable arm table, so that direction is kept by the note on
        // `face::METHODS` and by review, not by an assertion.
        assert_eq!(
            crate::face::METHODS,
            &["health", "audit", "reference", "authorize"],
            "a route added to `dispatch` needs its name here"
        );
        let registry = Arc::new(Registry::new());
        let map = method_map(Arc::clone(&registry));
        let line = r#"{"jsonrpc":"2.0","id":1,"method":"kotama.HEALTH"}"#;
        for method in ["health", "audit", "reference", "authorize"] {
            let name = format!("kotama.{method}");
            // The line face knows it: anything but -32601.
            let answer =
                crate::face::handle(&registry, &line.replace("HEALTH", method)).expect("answered");
            let answer: Value = serde_json::from_str(&answer).expect("json");
            assert_ne!(
                answer["error"]["code"],
                json!(-32601),
                "{name}: the line face routes it"
            );
            // So must the HTTP table.
            let http = map.dispatch(Some(json!({})), &name).await;
            assert_ne!(
                http.error.as_ref().map(|e| e.code),
                Some(-32601),
                "{name}: the HTTP table must route it too"
            );
        }
    }

    /// A method outside the table is `-32601`, as on the line face.
    #[test]
    fn an_unknown_method_is_not_found() {
        let map = method_map(Arc::new(Registry::new()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let response = rt.block_on(map.dispatch(None, "kotama.launch_missiles"));
        let error = response.error.expect("not found");
        assert_eq!(error.code, -32601);
    }

    /// Over a real socket: the policy-checked address serves the router, and
    /// the registry is consulted - a decision lands in the audit.
    #[tokio::test]
    async fn the_router_serves_over_http_and_audits() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let json = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","id":7,"method":"kotama.authorize","params":{"session":"ghost","capability":"read-memory"}}"#,
        )
        .await;
        assert_eq!(json["id"], json!(7));
        assert_eq!(json["result"]["verdict"], json!("unknown"));
        assert_eq!(registry.audit().len(), 1, "the decision was audited");
        server.shutdown().await;
    }

    /// The policy gates the HTTP face before anything is bound.
    ///
    /// mutate: M3 (the bind happens before the policy is consulted).
    #[tokio::test]
    async fn a_public_address_is_refused_before_any_bind() {
        let error = serve_http(
            Arc::new(Registry::new()),
            "8.8.8.8:8080".parse().expect("public"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect_err("public address");
        assert!(matches!(error, ServeError::Refused(_)), "{error}");
    }
    /// What `shutdown` does and does not cover: an HTTP request in flight is
    /// waited for (axum's graceful path counts the connection task), but an
    /// upgraded WebSocket is not - the socket is handed to `on_upgrade`'s own
    /// task, which this server does not track. Pin the second half so the
    /// documented limit cannot silently become a claim.
    #[tokio::test]
    async fn shutdown_does_not_wait_for_an_upgraded_websocket() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let addr = server.local_addr();
        // Upgrade by hand: the handshake is a plain HTTP GET with the WS headers.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let request = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.expect("read");
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(
            head.contains("101"),
            "the handshake must upgrade, or this test asserts nothing: {head}"
        );
        // Wrapped in a timeout on purpose: a shutdown that *did* wait for the
        // upgraded socket would hang this test, not fail it, and the doc says
        // the test is where the bound belongs.
        let started = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_secs(5), server.shutdown())
            .await
            .expect("shutdown must not wait for an upgraded WebSocket");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "shutdown waited for the upgraded socket: it must not, and the doc says so"
        );
        // The other half of the same fact, asserted rather than assumed: after
        // shutdown returned, the upgraded socket still answers a real request.
        // A client frame must be masked (RFC 6455); an unmasked one is dropped
        // by the server and would prove nothing while looking like it did.
        let body = br#"{"jsonrpc":"2.0","id":"after","method":"kotama.health"}"#;
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = vec![0x81u8, 0x80 | body.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(body.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        stream
            .write_all(&frame)
            .await
            .expect("write after shutdown");
        // Read one server frame: two header bytes, then the payload. The socket
        // stays open, so read_to_end would wait for an EOF that never comes.
        let read_frame = async {
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).await?;
            let len = head[1] & 0x7f;
            let mut payload = vec![0u8; len as usize];
            stream.read_exact(&mut payload).await?;
            Ok::<Vec<u8>, std::io::Error>(payload)
        };
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), read_frame)
            .await
            .expect("the socket still answers")
            .expect("read");
        let text = String::from_utf8_lossy(&reply);
        assert!(
            text.contains(r#""id":"after""#),
            "the answer is to the request we sent: {text:?}"
        );
        drop(stream);
    }
    /// `tools/list` over the real route: the session's grant decides what comes
    /// back, and the method keeps its protocol name - no `kotama.` prefix.
    #[tokio::test]
    async fn the_mcp_list_is_served_over_the_face() {
        use kotama_host::control::Session;
        use kotama_proto::Grant;
        let registry = Arc::new(Registry::new());
        let process =
            kotama_host::TargetProcess::open(i32::try_from(std::process::id()).expect("pid fits"))
                .expect("open self");
        registry
            .register("ro", Session::read_only(process), Grant::read_only())
            .expect("register");
        // A second session whose grant names a write capability: the route must
        // tell the two apart. With only the read-only session, a list that ignored
        // the grant and returned the default set would pass every assertion here.
        let process =
            kotama_host::TargetProcess::open(i32::try_from(std::process::id()).expect("pid fits"))
                .expect("open self");
        registry
            .register(
                "rw",
                Session::read_only(process),
                Grant::read_only().with(kotama_proto::Capability::WriteMemory),
            )
            .expect("register");
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let json = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","id":"m","method":"tools/list","params":{"session":"ro"}}"#,
        )
        .await;
        let tools = json["result"]["tools"].as_array().expect("tools");
        assert!(!tools.is_empty(), "a read-only session still has tools");
        // The default set only: the write tools need a capability this grant lacks.
        assert!(
            tools.len() < kotama_mcp::tools().len(),
            "the grant trimmed the catalog"
        );
        // The direction that distinguishes the gate from the default set: the
        // same call for the session that was granted a write capability sees a
        // tool the read-only list does not.
        let rw = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","id":"m","method":"tools/list","params":{"session":"rw"}}"#,
        )
        .await;
        let rw_tools = rw["result"]["tools"].as_array().expect("tools");
        assert!(
            rw_tools.len() > tools.len(),
            "a grant naming a capability must see more: {} vs {}",
            rw_tools.len(),
            tools.len()
        );
        let has = |list: &[Value], name: &str| list.iter().any(|tool| tool["name"] == name);
        let extra: Vec<&str> = rw_tools
            .iter()
            .filter(|tool| !has(tools, tool["name"].as_str().unwrap_or("")))
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(!extra.is_empty(), "the extra tools must be visible by name");
        // An unknown session is a parameter error, not an empty list.
        let json = post(
            server.local_addr(),
            r#"{"jsonrpc":"2.0","id":"m","method":"tools/list","params":{"session":"ghost"}}"#,
        )
        .await;
        assert_eq!(json["error"]["code"], json!(-32602), "{json}");
        server.shutdown().await;
    }
    /// The first half of the doc, which no test had held: a request whose body
    /// is still arriving is waited for. Two checks, each ruling out one wrong
    /// server. With the body still short, shutdown has not returned - a server
    /// that stopped accepting but let the connection task run detached would
    /// return here. Then the last byte goes in and the reply comes back - a
    /// server that ignored the request would never answer. Either alone can be
    /// satisfied by a server that does not wait; together they cannot.
    #[tokio::test]
    async fn shutdown_waits_for_a_request_in_flight() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .expect("connect");
        let body = r#"{"jsonrpc":"2.0","id":"late","method":"kotama.health"}"#;
        let head = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // Everything but the last byte, so the server is mid-request.
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream
            .write_all(&body.as_bytes()[..body.len() - 1])
            .await
            .expect("write most");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Shut down on another task, then finish the request. If shutdown did
        // not wait, the socket would be gone before the last byte mattered.
        let shutting = tokio::spawn(server.shutdown());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Order, not just outcome: the body is still short, so a shutdown that
        // waits cannot have returned yet. A server that stopped accepting but
        // let the connection task run detached would answer the request below
        // *and* have returned here - the answer alone would not tell on it.
        assert!(
            !shutting.is_finished(),
            "shutdown returned while the request was still arriving"
        );
        stream
            .write_all(&body.as_bytes()[body.len() - 1..])
            .await
            .expect("write the last byte");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("read the reply");
        let text = String::from_utf8_lossy(&reply);
        assert!(
            text.contains(r#""id":"late""#),
            "the request that was in flight got its answer: {text:?}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), shutting)
            .await
            .expect("shutdown returns once the request is done")
            .expect("task joins");
    }
    /// `tools/call` over the real route, with the shape MCP clients send: the
    /// tool name and its arguments under `params`.
    #[tokio::test]
    async fn a_tool_is_called_over_the_face() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let pid = std::process::id();
        // Open a session on this very test process.
        let opened = post(
            server.local_addr(),
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"session_open","arguments":{{"kind":"pid","target":"{pid}"}}}}}}"#
            ),
        )
        .await;
        let text = opened["result"]["content"][0]["text"]
            .as_str()
            .expect("a text block");
        let opened: Value = serde_json::from_str(text).expect("the tool JSON");
        let id = opened["session_id"].as_str().expect("an id").to_string();
        assert_eq!(opened["target"]["pid"], json!(pid));
        // An unwired tool is refused by name, not answered.
        let refused = post(
            server.local_addr(),
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"module_overview","arguments":{{"session_id":"{id}","module_id":"x"}}}}}}"#
            ),
        )
        .await;
        assert_eq!(refused["error"]["code"], json!(-32602), "{refused}");
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("module_overview"),
            "{refused}"
        );
        // The session is real: it is in the registry.
        assert!(registry.reference(&id).is_some());
        // `close` stays off the wire: refused by name, and the session survives.
        let refused_close = post(
            server.local_addr(),
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"session_close","arguments":{{"session_id":"{id}"}}}}}}"#
            ),
        )
        .await;
        assert_eq!(
            refused_close["error"]["code"],
            json!(-32602),
            "{refused_close}"
        );
        assert!(registry.reference(&id).is_some(), "refused, so not closed");
        server.shutdown().await;
    }

    /// A handler's work runs on the blocking pool, not on the runtime: while one
    /// handler sleeps, another answers at once. Pinned because a handler that
    /// worked inline held the runtime's only worker (on the CLI's then
    /// current-thread runtime) for its whole run - measured: an 8 s `func_list`
    /// made a `kotama.health` on another connection wait 7.6 s. The connections
    /// themselves were always concurrent (axum spawns each one); the worker was
    /// the bottleneck.
    ///
    /// MUT:inline-handler (the handler run inline on the runtime instead of
    /// through `spawn_blocking`: the fast one waits for the slow one to reddens)
    #[tokio::test]
    async fn a_slow_handler_does_not_hold_up_another_connection() {
        // The clock starts before the slow one is even spawned: on this
        // test's current-thread runtime, a handler that ran its work inline
        // would hold the one worker for its whole sleep the moment the slow
        // task is first polled, and the fast one's wait would include it. The
        // 50 ms pause is what hands the runtime to the slow task first.
        let started = std::time::Instant::now();
        let slow = tokio::spawn(async {
            blocking(move || {
                std::thread::sleep(std::time::Duration::from_millis(600));
                Ok::<_, JsonRpcError>(())
            })
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        blocking(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok::<_, JsonRpcError>(())
        })
        .await
        .expect("the fast one finishes");
        // The fast one only sleeps 50 ms; it must not have queued behind the slow.
        assert!(
            started.elapsed() < std::time::Duration::from_millis(400),
            "the fast handler waited for the slow one: {:?}",
            started.elapsed()
        );
        slow.await.expect("the slow one finishes").expect("ok");
    }

    /// The transport serves connections concurrently: a request whose body
    /// arrives late on one connection - hyper is waiting for bytes, no handler
    /// is running - does not delay `kotama.health` on another. This pins the
    /// transport, not the handler offload (the test above does that).
    #[tokio::test]
    async fn health_on_a_second_connection_does_not_wait_for_a_slow_method() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");
        let addr = server.local_addr();
        let slow_addr = addr;
        let slow = tokio::spawn(async move {
            // `kotama.authorize` on an unknown session is refused fast; nothing
            // registered is slow by itself, so the slowness is the client's: a
            // body that arrives in two halves with a pause between them holds the
            // connection - and only that connection - for a while.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(slow_addr)
                .await
                .expect("connect");
            let head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n";
            stream.write_all(head.as_bytes()).await.expect("head");
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"kotama.health\"  ")
                .await
                .expect("body");
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.expect("read");
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let json = post(addr, r#"{"jsonrpc":"2.0","id":1,"method":"kotama.health"}"#).await;
        let waited = started.elapsed();
        assert_eq!(json["result"]["sessions"], 0, "{json}");
        assert!(
            waited < std::time::Duration::from_millis(400),
            "health waited for the other connection's body: {waited:?}"
        );
        slow.await.expect("the slow connection finishes");
        server.shutdown().await;
    }
}
