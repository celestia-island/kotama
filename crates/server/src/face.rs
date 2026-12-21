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
use serde_json::{json, Value};

use crate::policy::{BindPolicy, BindRefusal};

/// Every capability the wire accepts, with the name it travels under.
const CAPABILITIES: &[Capability] = &[
    Capability::ListModules,
    Capability::ReadMemory,
    Capability::WriteMemory,
    Capability::Freeze,
    Capability::StackSnapshot,
    Capability::InstallHook,
    Capability::Inject,
    Capability::AllocExec,
];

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

// mutate: M8 (dropping the server leaves the listener serving)
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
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

/// One request line to one reply value.
///
/// Kept free of sockets so the dispatch itself can be tested without binding
/// anything: what a method answers is the part worth pinning.
fn handle(registry: &Registry, line: &str) -> Value {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => return failure(&format!("malformed request: {error}")),
    };
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return failure("request has no method");
    };
    match method {
        "health" => json!({ "ok": true, "result": { "sessions": registry.len() } }),
        "audit" => json!({
            "ok": true,
            "result": {
                "entries": registry
                    .audit()
                    .into_iter()
                    .map(|entry| json!({
                        "session": entry.session,
                        "capability": entry.capability.as_str(),
                        "verdict": verdict_name(entry.verdict),
                    }))
                    .collect::<Vec<_>>(),
            },
        }),
        "reference" => {
            let Some(session) = request.get("session").and_then(Value::as_str) else {
                return failure("reference needs a session");
            };
            match registry.reference(session) {
                Some(reference) => json!({
                    "ok": true,
                    "result": {
                        "id": reference.id,
                        "target": {
                            "pid": reference.target.pid(),
                            "boot_token": reference.target.boot_token(),
                        },
                        // Wire names, not serde names: a caller must be able to hand
                        // a granted capability straight back to `authorize`.
                        "grant": grant_names(&reference.grant),
                    },
                }),
                None => json!({ "ok": true, "result": Value::Null }),
            }
        }
        "authorize" => {
            let Some(session) = request.get("session").and_then(Value::as_str) else {
                return failure("authorize needs a session");
            };
            let Some(name) = request.get("capability").and_then(Value::as_str) else {
                return failure("authorize needs a capability");
            };
            let Some(capability) = parse_capability(name) else {
                return failure(&format!("unknown capability: {name}"));
            };
            // mutate: M1 (an unknown session is answered without an audit entry)
            let verdict = registry.authorize(session, capability);
            json!({ "ok": true, "result": { "verdict": verdict_name(verdict) } })
        }

        other => failure(&format!("unknown method: {other}")),
    }
}

fn failure(message: &str) -> Value {
    json!({ "ok": false, "error": message })
}

// mutate: M4 (the verdict names are swapped)
fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allowed => "allowed",
        Verdict::Refused => "refused",
        Verdict::Unknown => "unknown",
    }
}

/// The granted capabilities, in declaration order, under their wire names.
// mutate: M9 (the grant is reported as the whole list)
fn grant_names(grant: &kotama_proto::Grant) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .copied()
        .filter(|capability| grant.has(*capability))
        .map(|capability| capability.as_str())
        .collect()
}

/// Parse a capability by its wire name (`read-memory`, not `ReadMemory`).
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

    /// 未知会话的判定是 `unknown`，而它照样进审计——拒绝可见正是审计的用途。

    #[test]
    fn an_unknown_session_is_answered_and_audited() {
        let registry = Registry::new();
        let reply = handle(
            &registry,
            r#"{"method":"authorize","session":"ghost","capability":"read-memory"}"#,
        );
        assert_eq!(reply["ok"], json!(true));
        assert_eq!(reply["result"]["verdict"], json!("unknown"));
        assert_eq!(registry.audit().len(), 1);
    }

    /// 能力名走线上名字；拼错的名字被拒绝，而不是被当成某个默认能力。

    #[test]
    fn a_capability_is_parsed_by_its_wire_name() {
        assert_eq!(
            parse_capability("read-memory"),
            Some(Capability::ReadMemory)
        );
        assert_eq!(parse_capability("ReadMemory"), None);
        let registry = Registry::new();
        let reply = handle(
            &registry,
            r#"{"method":"authorize","session":"s","capability":"readMemory"}"#,
        );
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"]
            .as_str()
            .unwrap()
            .contains("unknown capability"));
    }

    /// 未知方法报错，不会被当成 health 之类的兜底。
    #[test]
    fn an_unknown_method_is_an_error() {
        let registry = Registry::new();
        let reply = handle(&registry, r#"{"method":"launch_missiles"}"#);
        assert_eq!(reply["ok"], json!(false));
    }

    /// 活体往返：策略放行的回环上绑起来，问 health 再关掉。
    #[test]
    fn the_face_answers_health_on_loopback() {
        use std::io::{BufRead, BufReader, Write};
        let registry = Arc::new(Registry::new());
        let server = serve(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .expect("binds loopback");
        let address = server.local_addr();
        let mut stream = connect(address);
        stream
            .write_all(b"{\"method\":\"health\"}\n")
            .expect("writes");
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .expect("reads a reply");
        let reply: Value = serde_json::from_str(&line).expect("reply is json");
        assert_eq!(reply["result"]["sessions"], json!(0));
        server.shutdown();
    }

    /// 策略拒绝时连监听器都不建：拒绝发生在 bind 之前。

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
            r#"{"method":"authorize","session":"ghost","capability":"read-memory"}"#,
        );
        let reply = handle(&registry, r#"{"method":"audit"}"#);
        let entries = reply["result"]["entries"].as_array().expect("entries");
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
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        for _ in 0..2 {
            writeln!(stream, r#"{{"method":"health"}}"#).expect("writes");
            let mut line = String::new();
            reader.read_line(&mut line).expect("reads a reply");
            let reply: Value = serde_json::from_str(&line).expect("reply is json");
            assert_eq!(reply["ok"], json!(true));
        }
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
        let mut first = connect(address);
        let mut second = connect(address);
        // Keep `first` open and unanswered while `second` is served.
        writeln!(second, r#"{{"method":"health"}}"#).expect("writes");
        let mut line = String::new();
        BufReader::new(second)
            .read_line(&mut line)
            .expect("second is served while the first is idle");
        assert!(line.contains("\"ok\":true"), "{line}");
        let _ = first.write_all(b"");
        first.shutdown(std::net::Shutdown::Both).ok();
        server.shutdown();
    }

    /// 关闭之后不再接受连接。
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
    /// 面。`shutdown()` 等价于丢弃，这里两条路径都验证。
    ///
    /// mutate: M8 (dropping the server leaves the listener serving).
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

    /// `reference` 里的 grant 用**线上名字**，能直接喂回 `authorize`；用 serde 名字
    /// 会让「读回引用再问一次」这类往返静默失败。
    ///
    /// mutate: M9 (the grant is reported under serde names).
    #[test]
    fn the_reference_reports_grants_under_wire_names() {
        let grant = kotama_proto::Grant::read_only().with(Capability::Freeze);
        let names = grant_names(&grant);
        assert!(names.contains(&"read-memory"));
        assert!(names.contains(&"freeze"));
        for name in &names {
            assert!(
                parse_capability(name).is_some(),
                "{name} must be a name authorize accepts"
            );
        }
        assert!(!names.contains(&"ReadMemory"), "serde names must not leak");
        assert!(
            !names.contains(&"inject"),
            "the grant must be reported, not the whole list"
        );
    }

    /// `close` 不在面上：它是唯一改 registry 状态的方法，却既不受 `Grant` 门、
    /// 也不留审计。会话生命周期归注册表的所有者，等有鉴权模型再加。
    ///
    /// mutate: M10 (close is served without a gate).
    #[test]
    fn close_is_not_on_the_wire() {
        let registry = Registry::new();
        let reply = handle(&registry, r#"{"method":"close","session":"s"}"#);
        assert_eq!(reply["ok"], json!(false));
        assert!(reply["error"].as_str().unwrap().contains("unknown method"));
    }
}
