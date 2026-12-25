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
        stdout.contains("--stdio") && stdout.contains("--http"),
        "{stdout}"
    );
}
