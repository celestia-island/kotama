//! `kotama serve` 的集成测试：MCP 面经 stdio 的整条链——二进制、传输、分派、注册表。
//!
//! 子进程真跑：一行 JSON-RPC 进、一行回复出；EOF 退 0；诊断不进 stdout。

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn kotama() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kotama"))
}

fn text_of(reply: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(
        reply["result"]["content"][0]["text"]
            .as_str()
            .expect("a text block"),
    )
    .expect("the text block is JSON")
}

/// The default transport is stdio: a session opened through the face, the tools
/// it is granted, a tool called for real - and nothing on stdout but replies.
#[test]
fn serve_over_stdio_opens_a_session_lists_its_tools_and_calls_one() {
    let mut child = kotama()
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut rpc = |id: u64, method: &str, params: serde_json::Value| -> serde_json::Value {
        let line =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{line}").expect("writes");
        stdin.flush().expect("flushes");
        let mut reply = String::new();
        stdout.read_line(&mut reply).expect("reads a reply");
        serde_json::from_str(&reply).expect("a JSON-RPC reply")
    };
    let opened = rpc(
        1,
        "tools/call",
        serde_json::json!({"name": "session_open", "arguments": {"kind": "pid", "target": std::process::id().to_string()}}),
    );
    let session = text_of(&opened)["session_id"]
        .as_str()
        .expect("a session id")
        .to_string();
    let listed = rpc(2, "tools/list", serde_json::json!({"session": session}));
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool["name"].as_str().expect("a name"))
        .collect();
    assert!(names.contains(&"live_modules"), "{names:?}");
    assert!(
        !names.contains(&"write_apply") && !names.contains(&"live_stacks"),
        "a fresh session is read-only and holds no Trace: {names:?}"
    );
    let status = text_of(&rpc(
        3,
        "tools/call",
        serde_json::json!({"name": "session_status", "arguments": {"session_id": session}}),
    ));
    assert_eq!(status["session_id"], serde_json::json!(session));
    drop(stdin);
    let output = child.wait_with_output().expect("waits");
    assert!(
        output.status.success(),
        "EOF ends the run cleanly: {output:?}"
    );
}

/// Bad arguments are refused before anything is served, with exit code 2 and
/// nothing on stdout.
#[test]
fn serve_refuses_bad_arguments_by_name() {
    for (args, word) in [
        (vec!["--http"], "needs an address"),
        (vec!["--http", "nope"], "not host:port"),
        (vec!["--socket"], "needs a path"),
        (vec!["--socket", ""], "needs a path"),
        (vec!["--socket", "--stdio"], "needs a path"),
        (vec!["--tcp"], "unknown serve argument"),
    ] {
        let output = kotama().arg("serve").args(&args).output().expect("runs");
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            output.stdout.is_empty(),
            "{args:?}: stdout stays for replies"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(word), "{args:?}: {stderr}");
    }
}

/// `--help` is the usage line on stdout, exit 0 - the one thing stdout carries
/// besides replies.
#[test]
fn serve_help_is_the_usage() {
    let output = kotama().args(["serve", "-h"]).output().expect("runs");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("--stdio") && stdout.contains("--http") && stdout.contains("--socket"),
        "{stdout}"
    );
}

/// `--http` binds through the policy: a public address is refused before any
/// bind (exit 1, the reason on stderr); loopback serves - the serving line
/// names the port, a POST reaches the MCP dispatch, and SIGINT stops it with
/// exit 0 (sent for real with `kill -INT`, and the exit status asserted).
///
/// MUT:http-arm-uncovered (making `--http` set `Target::Stdio` makes it run stdio
/// instead, the serving line never comes, and the read reddens on its timeout)
#[test]
fn serve_http_refuses_a_public_address_and_serves_loopback() {
    let public = kotama()
        .args(["serve", "--http", "203.0.113.5:0"])
        .output()
        .expect("runs");
    assert_eq!(public.status.code(), Some(1), "{public:?}");
    assert!(public.stdout.is_empty(), "nothing is served: {public:?}");
    let stderr = String::from_utf8_lossy(&public.stderr);
    assert!(
        stderr.contains("refused") && stderr.contains("not a loopback or private address"),
        "{stderr}"
    );

    let mut child = kotama()
        .args(["serve", "--http", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    // The serving line is the readiness signal; stderr is a pipe, so it is read
    // on its own thread and the test fails rather than hangs if it is absent.
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if line.contains("serving MCP on ") {
                let _ = tx.send(line);
                break;
            }
        }
    });
    let serving = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the serving line within 20 s");
    let url = serving
        .split("serving MCP on ")
        .nth(1)
        .expect("the url follows the phrase")
        .trim()
        .to_string();
    assert!(url.starts_with("http://127.0.0.1:"), "{serving}");
    // A POST reaches the MCP dispatch: `initialize` is answered with the
    // protocol's own shape, which is the proof it was routed and not 404'd.
    let reply = post_jsonrpc(&url, "initialize");
    assert_eq!(reply["result"]["protocolVersion"], "2025-03-26", "{reply}");
    // SIGINT is the graceful path: the listener stops, requests in flight finish,
    // and the process exits 0. A SIGKILL would prove nothing about it.
    sigint(&child).expect("interrupts");
    let output = child.wait_with_output().expect("waits");
    assert!(
        output.status.success(),
        "SIGINT ends the run cleanly: {output:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout stays for stdio replies: {output:?}"
    );
}

/// `--socket` binds plana's local socket: the serving line names the path, a
/// JSON-RPC line reaches the same dispatch, and SIGINT stops it with exit 0.
#[test]
fn serve_socket_answers_health_and_sigint_stops_it() {
    let dir = std::env::temp_dir().join(format!("kotama-serve-socket-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("create the socket directory");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict the socket directory to 0o700");
    }
    let path = dir.join("kotama.sock");
    let mut child = kotama()
        .args(["serve", "--socket", path.to_str().expect("utf-8 temp path")])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if line.contains("serving MCP on ") {
                let _ = tx.send(line);
                break;
            }
        }
    });
    let serving = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the serving line within 20 s");
    assert!(serving.contains(&path.display().to_string()), "{serving}");
    let stream = std::os::unix::net::UnixStream::connect(&path).expect("connects");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("write timeout");
    let mut writer = stream.try_clone().expect("clone");
    writeln!(
        writer,
        "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"kotama.health\"}}"
    )
    .expect("writes");
    writer.flush().expect("flushes");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("reads a reply");
    let reply: serde_json::Value = serde_json::from_str(&line).expect("a JSON-RPC reply");
    assert_eq!(reply["id"], serde_json::json!(7), "{reply}");
    assert_eq!(reply["result"]["sessions"], serde_json::json!(0), "{reply}");
    sigint(&child).expect("interrupts");
    let output = child.wait_with_output().expect("waits");
    assert!(
        output.status.success(),
        "SIGINT ends the run cleanly: {output:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout stays for stdio replies: {output:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Send SIGINT to a child through the system's own `kill` command, so the
/// test needs no `unsafe` (the CLI crate has none, and the workspace lint
/// keeps it that way).
fn sigint(child: &std::process::Child) -> std::io::Result<()> {
    let status = std::process::Command::new("sh")
        .args(["-c", "kill -INT \"$1\"", "sh", &child.id().to_string()])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("kill -INT exited {status}")))
    }
}

/// An explicit `--stdio` is the same transport as the default: replies on
/// stdout, nothing else, exit 0 at EOF.
#[test]
fn serve_with_an_explicit_stdio_flag_serves_stdio() {
    let mut child = kotama()
        .args(["serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}"#
    )
    .expect("writes");
    stdin.flush().expect("flushes");
    let mut reply = String::new();
    stdout.read_line(&mut reply).expect("a reply");
    let reply: serde_json::Value = serde_json::from_str(&reply).expect("JSON-RPC");
    let names: Vec<&str> = reply["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool["name"].as_str().expect("a name"))
        .collect();
    assert!(names.contains(&"session_open"), "{names:?}");
    drop(stdin);
    assert!(child.wait_with_output().expect("waits").status.success());
}

/// A plain HTTP POST of one JSON-RPC line over a raw TCP stream, so the test
/// needs no HTTP client crate.
fn post_jsonrpc(url: &str, method: &str) -> serde_json::Value {
    use std::io::Write as _;
    let host_port = url.trim_start_matches("http://");
    let mut stream = std::net::TcpStream::connect(host_port).expect("connects");
    let body = match method {
        "initialize" => {
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#
        }
        _ => r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    };
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .expect("writes");
    let mut response = String::new();
    std::io::Read::read_to_string(&mut stream, &mut response).expect("reads");
    let (_, body) = response.split_once("\r\n\r\n").expect("a response");
    serde_json::from_str(body.trim()).expect("a JSON-RPC reply")
}

/// A stock MCP client's opening sequence over stdio: `initialize`, the
/// `notifications/initialized` notice, `tools/list` with the protocol's bare
/// `{}` (which must list tools, since the client has no session yet), and `ping`.
/// (The family's client sends `initialize` then `tools/list`; the notice and the
/// ping are the protocol's own and are pinned here while the sequence is up.)
/// Before the handshake, the two request methods were method-not-found and the
/// client could not get past line one; the notice was silent here before as well.
#[test]
fn serve_stdio_takes_the_mcp_handshake_and_lists_tools_without_a_session() {
    let mut child = kotama()
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    fn rpc(
        stdin: &mut std::process::ChildStdin,
        stdout: &mut impl BufRead,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let line =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{line}").expect("writes");
        stdin.flush().expect("flushes");
        let mut reply = String::new();
        stdout.read_line(&mut reply).expect("reads a reply");
        serde_json::from_str(&reply).expect("a JSON-RPC reply")
    }
    let init = rpc(
        &mut stdin,
        &mut stdout,
        1,
        "initialize",
        serde_json::json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test-client", "version": "0"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26", "{init}");
    assert_eq!(
        init["result"]["capabilities"],
        serde_json::json!({"tools": {}})
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "kotama");
    // The notice does not get a reply on the line face: prove it by sending a
    // ping right after and checking that the one line which comes back is the
    // ping's (MUT:M14 in face.rs - the guard that silences an out-of-prefix notice
    // reddens this when dropped).
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .expect("writes");
    stdin.flush().expect("flushes");
    let pong = rpc(&mut stdin, &mut stdout, 2, "ping", serde_json::json!({}));
    assert_eq!(pong["id"], 2, "the notice was not answered: {pong}");
    assert_eq!(pong["result"], serde_json::json!({}));
    let listed = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/list",
        serde_json::json!({}),
    );
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool["name"].as_str().expect("a name"))
        .collect();
    assert!(names.contains(&"session_open"), "{names:?}");
    assert!(
        !names.contains(&"write_apply") && !names.contains(&"live_stacks"),
        "the bare list is the read-only one: {names:?}"
    );
    drop(stdin);
    let output = child.wait_with_output().expect("waits");
    assert!(output.status.success(), "{output:?}");
}
#[test]
fn a_bad_parse_cache_value_stops_serve_before_serving() {
    let path =
        std::env::temp_dir().join(format!("kotama-serve-bad-cap-{}.toml", std::process::id()));
    std::fs::write(&path, "registry.parse_cache.bytes = \"lots\"\n").expect("writes the config");
    let outcome = kotama()
        .arg("serve")
        .env("KOTAMA_CONFIG", &path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("runs");
    let _ = std::fs::remove_file(&path);
    assert_eq!(outcome.status.code(), Some(1), "{outcome:?}");
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert!(stderr.contains("registry.parse_cache.bytes"), "{stderr}");
    assert!(stderr.contains("is not a byte count"), "{stderr}");
    assert!(outcome.stdout.is_empty(), "nothing is served");
}

#[test]
fn a_named_parse_cache_cap_serves_stdio_as_before() {
    let path = std::env::temp_dir().join(format!("kotama-serve-cap-{}.toml", std::process::id()));
    std::fs::write(&path, "registry.parse_cache.bytes = \"1MiB\"\n").expect("writes the config");
    let mut child = kotama()
        .arg("serve")
        .env("KOTAMA_CONFIG", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}"#
    )
    .expect("writes");
    stdin.flush().expect("flushes");
    let mut reply = String::new();
    stdout.read_line(&mut reply).expect("a reply");
    let reply: serde_json::Value = serde_json::from_str(&reply).expect("JSON-RPC");
    let names: Vec<&str> = reply["result"]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool["name"].as_str().expect("a name"))
        .collect();
    assert!(names.contains(&"session_open"), "{names:?}");
    drop(stdin);
    let status = child.wait().expect("waits");
    let _ = std::fs::remove_file(&path);
    assert!(status.success(), "{status:?}");
}
