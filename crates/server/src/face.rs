//! The local wire: newline-delimited JSON over a socket the policy allows.
//!
//! Every method here asks the registry and reports what it said. None of them
//! decides anything on its own — the registry is the only place that answers
//! "may this id do that", and the audit it keeps is the reason a refusal is
//! visible rather than silent.
//!
//! This is not the HTTP face and not plana's JSON-RPC envelope yet; it is the
//! smallest wire that lets a shell ask the questions the registry answers.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use kotama_proto::Capability;
use kotama_registry::{Registry, Verdict};
use plana::jsonrpc::{Id, JsonRpcError, JsonRpcRequest, JsonRpcResponse};
use serde_json::{json, Value};

use crate::policy::{BindPolicy, BindRefusal};

/// Every capability the wire accepts, with the name it travels under.
const CAPABILITIES: &[Capability] = Capability::ALL;

/// Why a face could not be started.
#[derive(Debug)]
pub enum ServeError {
    /// The policy refused the address.
    Refused(BindRefusal),
    /// The listener could not bind.
    Io(std::io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(formatter, "refused: {refusal}"),
            Self::Io(error) => write!(formatter, "bind: {error}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// A running face.
#[derive(Debug)]
pub struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Server {
    /// The address actually bound (port 0 resolves to the kernel's choice).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Ask the accept loop to stop and wait for it.
    ///
    /// Dropping the handle does the same thing; this exists so a caller that wants
    /// the join to happen at a known point can say so.
    pub fn shutdown(self) {
        drop(self);
    }
}

// mutate: M10 (dropping the server leaves the listener serving)
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // mutate: M11 (drop stops the loop without waiting for it)
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

/// Start the face on `requested`, if the policy allows that address.
///
/// # Errors
/// [`ServeError::Refused`] when the policy rejects the address, or
/// [`ServeError::Io`] when the listener cannot bind.
pub fn serve(
    registry: Arc<Registry>,
    requested: SocketAddr,
    policy: &BindPolicy,
) -> Result<Server, ServeError> {
    // mutate: M3 (the bind happens before the policy is consulted)
    let address = policy.resolve(requested).map_err(ServeError::Refused)?;
    let listener = TcpListener::bind(address).map_err(ServeError::Io)?;
    let address = listener.local_addr().map_err(ServeError::Io)?;
    listener.set_nonblocking(true).map_err(ServeError::Io)?;

    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    let accept = std::thread::spawn(move || {
        while !signal.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    // mutate: M6 (connections are served one after another)
                    let registry = Arc::clone(&registry);
                    // One thread per connection: a client that holds its socket open
                    // must not keep the next one from being answered.
                    std::thread::spawn(move || {
                        let _ = serve_stream(&registry, stream);
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok(Server {
        address,
        stop,
        accept: Some(accept),
    })
}

/// Answer every line on one connection until the peer closes it.
fn serve_stream(registry: &Registry, stream: TcpStream) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    let mut writer = stream.try_clone()?;
    for line in BufReader::new(stream).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = handle(registry, &line);
        writeln!(writer, "{reply}")?;
        writer.flush()?;
    }
    Ok(())
}

/// One request line to one JSON-RPC response, as text.
///
/// The envelope is plana's: `JsonRpcRequest` in, `JsonRpcResponse` out, errors as
/// `JsonRpcError` with the standard codes. This face writes no envelope of its own.
///
/// Kept free of sockets so the dispatch itself can be tested without binding
/// anything: what a method answers is the part worth pinning.
fn handle(registry: &Registry, line: &str) -> String {
    // A line that is not a JSON-RPC message at all still owes the caller a
    // response with id null — the spec's one allowance for it.
    let request: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(request) => request,
        Err(error) => {
            return reply_error(
                Id::Null,
                JsonRpcError::parse_error().with_data(json!({ "detail": error.to_string() })),
            )
        }
    };
    let id = request.id.clone().unwrap_or(Id::Null);
    let Some(method) = request.method.strip_prefix(METHOD_PREFIX) else {
        return reply_error(id, JsonRpcError::method_not_found(&request.method));
    };
    let params = request.params.unwrap_or(Value::Null);
    let (result, error) = dispatch(registry, method, &params);
    match (result, error) {
        (Some(result), _) => reply(id, result),
        (_, Some(error)) => reply_error(id, error),
        (None, None) => reply_error(id, JsonRpcError::internal_error("no answer")),
    }
}

/// Every method this face serves, under [`METHOD_PREFIX`].
const METHOD_PREFIX: &str = "kotama.";

/// Route one method to its result or its error.
fn dispatch(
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
    let response = JsonRpcResponse {
        jsonrpc: JSONRPC_VERSION.into(),
        id,
        result: Some(result),
        error: None,
    };
    serde_json::to_string(&response).expect("a response always serialises")
}

fn reply_error(id: Id, error: JsonRpcError) -> String {
    let response = JsonRpcResponse {
        jsonrpc: JSONRPC_VERSION.into(),
        id,
        result: None,
        error: Some(error),
    };
    serde_json::to_string(&response).expect("a response always serialises")
}

const JSONRPC_VERSION: &str = "2.0";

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

    /// 连一个带读写超时的客户端：没有超时的话，一个「服务端不再应答」的变异会让
    /// 测试永远阻塞，而不是红。
    fn connect(address: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(address).expect("connects");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("write timeout");
        stream
    }

    /// 发一行、读回一行、解成 `JsonRpcResponse`。
    fn round_trip(stream: &mut TcpStream, line: &str) -> JsonRpcResponse {
        use std::io::{BufRead, BufReader, Write};
        writeln!(stream, "{line}").expect("writes");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut text = String::new();
        reader.read_line(&mut text).expect("reads a reply");
        serde_json::from_str(&text).expect("reply is a JSON-RPC response")
    }

    fn call(id: &str, method: &str, params: Value) -> String {
        serde_json::to_string(&JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.into(),
            id: Some(Id::String(id.into())),
            method: method.into(),
            params: Some(params),
        })
        .expect("encodes")
    }

    fn parse(text: &str) -> JsonRpcResponse {
        serde_json::from_str(text).expect("reply is a JSON-RPC response")
    }

    /// 未知会话的判定是 `unknown`，而它照样进审计——拒绝可见正是审计的用途。
    ///
    /// mutate: M1 (an unknown session is answered without an audit entry).
    #[test]
    fn an_unknown_session_is_answered_and_audited() {
        let registry = Registry::new();
        let reply = parse(&handle(
            &registry,
            &call(
                "r1",
                "kotama.authorize",
                json!({ "session": "ghost", "capability": "read-memory" }),
            ),
        ));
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
        let reply = parse(&handle(
            &registry,
            &call(
                "r2",
                "kotama.authorize",
                json!({ "session": "s", "capability": "readMemory" }),
            ),
        ));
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
        let reply = parse(&handle(&registry, "not json"));
        assert_eq!(reply.id, Id::Null);
        assert_eq!(reply.error.expect("parse error").code, -32700);
    }

    /// 前缀外的方法是 `method not found`；`kotama.` 下不认识的也是。
    #[test]
    fn an_unknown_method_is_method_not_found() {
        let registry = Registry::new();
        for method in ["launch_missiles", "kotama.launch_missiles"] {
            let reply = parse(&handle(&registry, &call("r", method, Value::Null)));
            assert_eq!(reply.error.expect("not found").code, -32601, "{method}");
        }
    }

    /// 缺参数是 `invalid params`，点名缺的是哪一个。
    #[test]
    fn a_missing_parameter_is_invalid_params() {
        let registry = Registry::new();
        let reply = parse(&handle(
            &registry,
            &call("r", "kotama.authorize", json!({})),
        ));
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
            let reply = parse(&handle(&registry, line));
            assert!(reply.result.is_some(), "{line}");
        }
        let reply = parse(&handle(
            &registry,
            r#"{"jsonrpc":"2.0","id":7,"method":"kotama.health"}"#,
        ));
        assert_eq!(reply.id, Id::Number(7));
    }

    /// 活体往返：策略放行的回环上绑起来，问 health 再关掉。
    #[test]
    fn the_face_answers_health_on_loopback() {
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let mut stream = connect(server.local_addr());
        let reply = round_trip(
            &mut stream,
            r#"{"jsonrpc":"2.0","id":"h1","method":"kotama.health"}"#,
        );
        assert_eq!(reply.id, Id::String("h1".into()));
        assert_eq!(reply.result.unwrap()["sessions"], json!(0));
        server.shutdown();
    }

    /// 策略拒绝时连监听器都不建：拒绝发生在 bind 之前。
    ///
    /// mutate: M3 (the bind happens before the policy is consulted).
    #[test]
    fn a_public_address_is_refused_before_any_bind() {
        let registry = Arc::new(Registry::new());
        let error = serve(
            registry,
            "8.8.8.8:8080".parse().expect("public"),
            &BindPolicy::lan_only(),
        )
        .expect_err("public address");
        assert!(matches!(error, ServeError::Refused(_)), "{error}");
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
        let reply = parse(&handle(&registry, &call("b", "kotama.audit", Value::Null)));
        let result = reply.result.expect("audit answers");
        let entries = result["entries"].as_array().expect("entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["verdict"], json!("unknown"));
    }

    /// 一个连接上可以连问多次：只答第一行会让壳的第二次调用挂住。
    ///
    /// mutate: M7 (a connection answers only its first line).
    #[test]
    fn a_connection_answers_every_line() {
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let mut stream = connect(server.local_addr());
        for id in ["1", "2"] {
            let reply = round_trip(
                &mut stream,
                &format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"kotama.health"}}"#),
            );
            assert_eq!(reply.id, Id::String(id.into()));
        }
        stream.shutdown(std::net::Shutdown::Both).ok();
        server.shutdown();
    }

    /// 两个连接互不阻塞：一条占用中的连接不能让下一条等。
    ///
    /// mutate: M6 (connections are served one after another).
    #[test]
    fn two_connections_are_answered_independently() {
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let address = server.local_addr();
        let first = connect(address);
        let mut second = connect(address);
        // Keep `first` open and unanswered while `second` is served.
        let reply = round_trip(
            &mut second,
            r#"{"jsonrpc":"2.0","id":"s","method":"kotama.health"}"#,
        );
        assert!(
            reply.result.is_some(),
            "second is served while the first is idle"
        );
        first.shutdown(std::net::Shutdown::Both).ok();
        second.shutdown(std::net::Shutdown::Both).ok();
        server.shutdown();
    }

    /// 关闭之后不再接受连接。
    ///
    /// mutate: M11 (drop stops the loop without waiting for it).
    #[test]
    fn shutdown_stops_accepting() {
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let address = server.local_addr();
        server.shutdown();
        assert!(TcpStream::connect(address).is_err());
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
    /// 面。由 M10 / M11 钉住。
    #[test]
    fn dropping_the_server_stops_accepting() {
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let address = server.local_addr();
        drop(server);
        assert!(TcpStream::connect(address).is_err());
    }

    /// 一份授予过一遍 serde 再读回来还是同一份授予：serde 名与线上名字是同一套。
    ///
    /// mutate: M9 (the grant travels under serde names the parser refuses).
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
        let reply = parse(&handle(
            &registry,
            &call("c", "kotama.close", json!({ "session": "s" })),
        ));
        assert_eq!(reply.error.expect("not on the wire").code, -32601);
    }
}
