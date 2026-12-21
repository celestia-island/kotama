//! `tools/call` for the face: the session group, and an honest refusal for
//! everything else.
//!
//! Three tools are wired - `session_open`, `session_status`, `session_close` -
//! because they are the door: every other tool needs a session id first. The
//! other twenty are declared in the catalog and listed by `tools/list`; a call
//! to one of them is answered with an error that names it, not with a result
//! invented to look like success. A tool that answers without doing the work is
//! a claim with nothing behind it.
//!
//! What a session is opened with is fixed here: the target's pid, a read-only
//! grant. Opening with a write capability is not a parameter a caller gets to
//! pass - the grant is the registry's record, and widening it is not this
//! method's to do.

use plana::jsonrpc::JsonRpcError;
use serde_json::{json, Value};

use kotama_registry::Registry;

/// The MCP protocol method this face serves.
pub const TOOLS_CALL: &str = "tools/call";

/// Run one tool call for the session named in `params`.
///
/// # Errors
/// `-32602` for a malformed call, an unknown tool, or a session that does not
/// exist; `-32001` for a tool the face does not serve.
pub fn tools_call(registry: &Registry, params: &Value) -> Result<Value, JsonRpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(JsonRpcError::invalid_params("tools/call needs a tool name"));
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let session_id = || {
        arguments
            .get("session_id")
            .and_then(Value::as_str)
            .ok_or_else(|| JsonRpcError::invalid_params(&format!("{name} needs a session_id")))
    };
    match name {
        "session_open" => session_open(registry, &arguments),
        "session_status" => session_status(registry, session_id()?),
        "session_close" => session_close(registry, session_id()?),
        other if kotama_mcp::tools().iter().any(|tool| tool.name == other) => {
            Err(not_served(other))
        }
        other => Err(JsonRpcError::invalid_params(&format!(
            "unknown tool {other:?}"
        ))),
    }
}

fn session_open(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let kind = arguments.get("kind").and_then(Value::as_str);
    let target = arguments.get("target").and_then(Value::as_str);
    let (Some(kind), Some(target)) = (kind, target) else {
        return Err(JsonRpcError::invalid_params(
            "session_open needs kind and target",
        ));
    };
    // Only a live process by pid is opened here. A file or a snapshot needs the
    // static pipeline behind it, and that is a different tool's work.
    if kind != "pid" {
        return Err(not_served(&format!("session_open with kind {kind:?}")));
    }
    let Ok(pid) = target.parse::<i32>() else {
        return Err(JsonRpcError::invalid_params(&format!(
            "session_open: pid {target:?} is not a number"
        )));
    };
    // The registry opens the process: it is the crate that depends on the host,
    // and the grant is built there - a face does not widen what a caller may hold.
    let id = format!("s{}", pid);
    let reference = registry
        .open_read_only(&id, pid)
        .map_err(|error| JsonRpcError::invalid_params(&format!("session_open: {error}")))?;
    Ok(json!({
        "session_id": reference.id,
        "target": { "pid": reference.target.pid(), "boot_token": reference.target.boot_token() },
        "grant": grant_of(&reference),
    }))
}

/// The grant as the wire names it: what the registry holds for this session,
/// read from the record - not what this face would have granted.
fn grant_of(reference: &kotama_proto::SessionRef) -> Value {
    json!(reference
        .grant
        .capabilities()
        .iter()
        .map(|capability| capability.as_str())
        .collect::<Vec<_>>())
}

fn session_status(registry: &Registry, session_id: &str) -> Result<Value, JsonRpcError> {
    let Some(reference) = registry.reference(session_id) else {
        return Err(unknown_session(session_id));
    };
    Ok(json!({
        "session_id": reference.id,
        "target": { "pid": reference.target.pid(), "boot_token": reference.target.boot_token() },
        "grant": grant_of(&reference),
    }))
}

fn session_close(registry: &Registry, session_id: &str) -> Result<Value, JsonRpcError> {
    if registry.close(session_id) {
        Ok(json!({ "closed": session_id }))
    } else {
        Err(unknown_session(session_id))
    }
}

fn not_served(tool: &str) -> JsonRpcError {
    JsonRpcError {
        code: -32001,
        message: format!("{tool} is declared but not served by this face yet"),
        data: None,
    }
}

fn unknown_session(session_id: &str) -> JsonRpcError {
    JsonRpcError::invalid_params(&format!("unknown session {session_id:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotama_proto::Grant;

    fn self_pid() -> i32 {
        i32::try_from(std::process::id()).expect("pid fits")
    }

    #[test]
    fn a_call_without_a_name_is_invalid_params() {
        let registry = Registry::new();
        let error = tools_call(&registry, &json!({})).expect_err("no name");
        assert_eq!(error.code, -32602);
    }

    #[test]
    fn an_unknown_tool_is_named_in_the_error() {
        let registry = Registry::new();
        let error = tools_call(&registry, &json!({ "name": "frobnicate" })).expect_err("unknown");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("frobnicate"), "{error:?}");
    }

    /// Every tool the catalog lists but this face does not serve is refused by
    /// name - none of them answers with a result.
    #[test]
    fn every_unwired_tool_is_refused_by_name_not_answered() {
        let registry = Registry::new();
        let wired = ["session_open", "session_status", "session_close"];
        let refused = kotama_mcp::tools()
            .iter()
            .filter(|tool| !wired.contains(&tool.name))
            .map(|tool| tool.name)
            .collect::<Vec<_>>();
        assert!(
            refused.len() >= 20,
            "most of the catalog is not served: {refused:?}"
        );
        for name in refused {
            let error = tools_call(&registry, &json!({ "name": name, "arguments": {} }))
                .expect_err("not served");
            assert_eq!(error.code, -32001, "{name}: {error:?}");
            assert!(error.message.contains(name), "{name}: {error:?}");
        }
    }

    #[test]
    fn a_session_opens_statuses_and_closes() {
        let registry = Registry::new();
        let opened = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens");
        let id = opened["session_id"].as_str().expect("an id").to_string();
        assert_eq!(opened["target"]["pid"], json!(self_pid()));
        let status = tools_call(
            &registry,
            &json!({ "name": "session_status", "arguments": { "session_id": id } }),
        )
        .expect("status");
        assert_eq!(status["session_id"], json!(id));
        let closed = tools_call(
            &registry,
            &json!({ "name": "session_close", "arguments": { "session_id": id } }),
        )
        .expect("closes");
        assert_eq!(closed["closed"], json!(id));
        let after = tools_call(
            &registry,
            &json!({ "name": "session_status", "arguments": { "session_id": id } }),
        )
        .expect_err("gone");
        assert_eq!(after.code, -32602);
    }

    #[test]
    fn opening_with_a_write_capability_is_not_a_parameter() {
        let registry = Registry::new();
        let opened = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": {
                "kind": "pid", "target": self_pid().to_string(),
                "grant": { "capabilities": ["write-memory"] },
            } }),
        )
        .expect("opens");
        let id = opened["session_id"].as_str().expect("an id");
        let reference = registry.reference(id).expect("registered");
        // The grant is what this method built, not what the caller sent.
        assert!(!reference.grant.has(kotama_proto::Capability::WriteMemory));
    }

    #[test]
    fn a_file_target_is_refused_by_name() {
        let registry = Registry::new();
        let error = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "file", "target": "/bin/true" } }),
        )
        .expect_err("not served");
        assert_eq!(error.code, -32001);
        assert!(error.message.contains("file"), "{error:?}");
    }
    /// The grant reported is the one the registry holds, not a constant. A
    /// session registered through the public API with a write capability - which
    /// this face's own `session_open` never does - must be reported as holding it.
    #[test]
    fn a_wider_session_is_reported_as_what_it_was_granted() {
        use kotama_host::control::Session;
        use kotama_proto::Capability;
        let registry = Registry::new();
        let process = kotama_host::TargetProcess::open(self_pid()).expect("open self");
        registry
            .register(
                "wide",
                Session::read_only(process),
                Grant::read_only().with(Capability::WriteMemory),
            )
            .expect("register");
        let status = tools_call(
            &registry,
            &json!({ "name": "session_status", "arguments": { "session_id": "wide" } }),
        )
        .expect("status");
        let grant = status["grant"].as_array().expect("a list of capabilities");
        assert!(
            grant.contains(&json!("write-memory")),
            "the grant the registry holds, not a constant: {status}"
        );
        // And a read-only one names only the read-only set.
        let process = kotama_host::TargetProcess::open(self_pid()).expect("open self");
        registry
            .register("narrow", Session::read_only(process), Grant::read_only())
            .expect("register");
        let narrow = tools_call(
            &registry,
            &json!({ "name": "session_status", "arguments": { "session_id": "narrow" } }),
        )
        .expect("status");
        assert!(!narrow["grant"]
            .as_array()
            .unwrap()
            .contains(&json!("write-memory")));
    }
}
