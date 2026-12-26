//! The MCP handshake and listing, behind both faces.
//!
//! The handshake - `initialize` and `ping` - needs no session and no target: it
//! names the protocol revision, the one capability this face has (tools), and the
//! server. `notifications/initialized` is a notification: the line face leaves it
//! unanswered, and the HTTP face answers it the way plana's router answers any
//! unregistered notification - `-32601` with `id: null` - which the two faces'
//! docs say outright rather than paper over. A stock MCP client sends
//! `initialize` before its first `tools/list`; before this handshake was wired,
//! that first line was answered method-not-found.
//!
//! `crates/mcp` declares the tools and owns the gate - [`kotama_mcp::Tool::registered_for`]
//! answers "does this grant see this tool", and the grant comes from the
//! registry's record for the session, never from the caller. This module is the
//! transport half: one method, `tools/list`, which asks the registry what that
//! session was granted and returns the tools that grant reaches.
//!
//! The method keeps its protocol name (`tools/list`, no `kotama.` prefix): an MCP
//! client calls the name the protocol defines, not one this crate invents.
//!
//! **One parameter is kotama's own, not the protocol's**: `session`. MCP carries
//! no session on `tools/list` - the 2026-07 revision moved sessions off the
//! endpoint and made them ordinary tool arguments - so a stock client sends the
//! protocol's `{}`. That is answered with the **read-only grant's** list: the
//! static set bound to no target, so the client sees what it can open a session
//! for (`session_open` is in it) without the question widening anyone's grant. A
//! `session` narrows the list to that session's grant; an unknown one is
//! `-32602`, not an empty list. The protocol's own fields (`cursor`, `_meta`)
//! are tolerated beside it rather than rejected.

use plana::jsonrpc::JsonRpcError;
use serde_json::{json, Value};

use kotama_registry::Registry;

/// The MCP protocol method this face serves.
pub const TOOLS_LIST: &str = "tools/list";
/// The handshake's first method: a client sends it before anything else.
pub const INITIALIZE: &str = "initialize";
/// The handshake's liveness check; a stock client sends it between calls.
pub const PING: &str = "ping";
/// The protocol revision this face implements. The family's client and the
/// kotama bridge both speak this one; a client asking for another revision is
/// answered with it, which is the protocol's own fallback rule.
pub const PROTOCOL_VERSION: &str = "2025-03-26";
/// What this server calls itself in the handshake's `serverInfo`.
pub const SERVER_NAME: &str = "kotama";

/// `initialize`: the protocol revision, the one capability this face has
/// (tools), and the server's name and version. No session is involved - the
/// handshake is the transport's, not a target's.
#[must_use]
pub fn initialize() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
    })
}

/// `ping`: the protocol's liveness check, answered with an empty object.
#[must_use]
pub fn ping() -> Value {
    json!({})
}

/// `tools/list` for one session, or - with no `session` - the whole read-only
/// catalogue: what a read-only process session is shown, bound to no target. A
/// session's list is narrowed twice: by its grant, and by the kind of its
/// target (a file session is not shown the tools that need a process). With no
/// session there is no kind to narrow by, and the catalogue stays whole.
///
/// # Errors
/// `-32602` when `session` is unknown - an unknown session has no grant to
/// consult, and answering with an empty list would look like a session with no
/// tools rather than a session that does not exist.
pub fn tools_list(registry: &Registry, params: &Value) -> Result<Value, JsonRpcError> {
    // `_meta` and `cursor` are the protocol's and are ignored. `session` is
    // kotama's own: a stock client sends `{}` and has no session yet (it opens
    // one through `tools/call session_open`), so the protocol's shape is
    // answered with the read-only grant's tools - the static list, bound to no
    // target - and a session narrows it to that session's grant.
    // mutate: M114 (tools/list without a session is refused: a stock client sees no tools)
    // The kind narrows a session's list to the tools that serve it; with no
    // session there is no kind, and the list is the catalogue of what a
    // read-only session could be shown - either kind included.
    let mut target: Option<kotama_mcp::Target> = Some(kotama_mcp::Target::Process);
    let grant = match params.get("session").and_then(Value::as_str) {
        // No session: the static list, bound to no target of either kind.
        None => {
            target = None;
            kotama_proto::Grant::read_only()
        }
        Some(session) => {
            // A file session is listed by its own grant, from its own table -
            // and by its kind: the tools that need a process are not in its
            // list, so nothing it is shown refuses at call time for want of a
            // target.
            if let Some(file) = registry.file_reference(session) {
                target = Some(kotama_mcp::Target::File);
                file.grant
            } else {
                let Some(reference) = registry.reference(session) else {
                    return Err(JsonRpcError::invalid_params(&format!(
                        "tools/list: unknown session {session}"
                    )));
                };
                reference.grant
            }
        }
    };
    // The gate is `registered_for`, and the grant it is given is the registry's
    // record for this session. A caller cannot widen it: nothing here reads a
    // grant out of the request.
    // Serialised through `ToolSpec`, whose serde attributes are the one place
    // the wire field names live. A hand-built object here would be a second
    // source that could drift from the catalog's own shape.
    let tools: Vec<Value> = kotama_mcp::tools()
        .iter()
        .filter(|tool| {
            tool.registered_for(&grant) && target.is_none_or(|kind| tool.serves_target(kind))
        })
        .map(|tool| serde_json::to_value(tool.to_wire()).expect("ToolSpec serialises"))
        .collect();
    Ok(json!({ "tools": tools }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotama_host::control::Session;
    use kotama_proto::Grant;

    fn registry_with(grants: &[(&str, Grant)]) -> Registry {
        let registry = Registry::new();
        for (id, grant) in grants {
            let process = kotama_host::TargetProcess::open(
                i32::try_from(std::process::id()).expect("pid fits"),
            )
            .expect("open self");
            registry
                .register(*id, Session::read_only(process), grant.clone())
                .expect("register");
        }
        registry
    }

    /// A read-only session sees only the tools whose capability its grant names:
    /// the list is the grant's, not the catalog's.
    #[test]
    fn a_read_only_grant_sees_only_what_its_grant_calls() {
        let registry = registry_with(&[("ro", Grant::read_only())]);
        let listed = tools_list(&registry, &json!({ "session": "ro" })).expect("lists");
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name"))
            .collect();
        // What a read-only session sees: the tools its grant names. live_stacks /
        // live_trace need Trace, which a read-only grant does not hold - absent.
        let read_only = Grant::read_only();
        let callable: Vec<&str> = kotama_mcp::tools()
            .iter()
            .filter(|tool| tool.registered_for(&read_only))
            .map(|tool| tool.to_wire().name)
            .collect();
        assert_eq!(names, callable);
        assert!(names
            .iter()
            .all(|name| !matches!(*name, "live_stacks" | "live_trace")));
        // And it is a strict subset of the catalog: the gate did something.
        assert!(names.len() < kotama_mcp::tools().len());
    }

    /// A grant that names Trace sees live_stacks, which was absent from the
    /// read-only list above: stopping threads is granted, not assumed.
    #[test]
    fn a_tracing_grant_sees_live_stacks() {
        let registry = registry_with(&[(
            "tr",
            Grant::read_only().with(kotama_proto::Capability::Trace),
        )]);
        let listed = tools_list(&registry, &json!({ "session": "tr" })).expect("lists");
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name"))
            .collect();
        assert!(names.contains(&"live_stacks"), "{names:?}");
        assert!(names.contains(&"live_trace"), "{names:?}");
        assert!(
            !names.contains(&"write_apply"),
            "Trace is not write: {names:?}"
        );
    }

    /// A grant that names a write capability sees that tool; it was absent from
    /// the read-only list above.
    #[test]
    fn a_grant_that_names_a_capability_sees_that_tool() {
        let registry = registry_with(&[
            ("ro", Grant::read_only()),
            (
                "rw",
                Grant::read_only().with(kotama_proto::Capability::WriteMemory),
            ),
        ]);
        let ro = tools_list(&registry, &json!({ "session": "ro" })).expect("ro");
        let rw = tools_list(&registry, &json!({ "session": "rw" })).expect("rw");
        let has = |listed: &Value, name: &str| {
            listed["tools"]
                .as_array()
                .expect("tools")
                .iter()
                .any(|tool| tool["name"] == name)
        };
        let write_tool = kotama_mcp::tools()
            .into_iter()
            .find(|tool| !tool.registered_by_default())
            .map(|tool| tool.to_wire().name)
            .expect("a tool outside the default set");
        assert!(!has(&ro, write_tool), "read-only must not see {write_tool}");
        assert!(has(&rw, write_tool), "the grant naming it must");
    }

    /// A session the registry does not know is `-32602`: an empty list would be
    /// indistinguishable from a session with no tools. No session at all is the
    /// protocol's own shape - a stock client sends `{}` before it has opened one
    /// - and is answered with the read-only grant's list, which names no target.
    #[test]
    fn an_unknown_session_is_refused_and_no_session_is_the_read_only_list() {
        let registry = registry_with(&[("ro", Grant::read_only())]);
        let error = tools_list(&registry, &json!({ "session": "ghost" })).expect_err("refused");
        assert_eq!(error.code, -32602);
        let listed = tools_list(&registry, &json!({})).expect("the read-only list");
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|tool| tool["name"].as_str().expect("a name"))
            .collect();
        assert!(names.contains(&"session_open"), "{names:?}");
        assert!(names.contains(&"live_modules"), "{names:?}");
        assert!(
            !names.contains(&"write_apply") && !names.contains(&"live_stacks"),
            "no grant was widened by the question: {names:?}"
        );
        // The protocol's own fields beside the absent session change nothing.
        let with_meta = tools_list(&registry, &json!({ "cursor": null, "_meta": {} }))
            .expect("still the read-only list");
        assert_eq!(with_meta, listed);
    }

    /// The handshake answers what a stock client needs before `tools/list`: the
    /// protocol revision, the one capability this face has, the server's name.
    #[test]
    fn the_handshake_names_the_protocol_and_the_capability() {
        let init = initialize();
        // The literal, not the constant: a constant compared with itself says
        // nothing. This is the revision the family's client and the bridge speak.
        assert_eq!(init["protocolVersion"], "2025-03-26");
        assert_eq!(PROTOCOL_VERSION, "2025-03-26");
        assert_eq!(init["capabilities"], json!({ "tools": {} }));
        assert_eq!(init["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(ping(), json!({}));
    }

    /// The wire shape is the catalog's own: name, description and schema, with
    /// the schema's field spelled the way MCP spells it.
    #[test]
    fn the_listed_shape_carries_the_schema() {
        let registry = registry_with(&[("ro", Grant::read_only())]);
        let listed = tools_list(&registry, &json!({ "session": "ro" })).expect("lists");
        let first = &listed["tools"][0];
        assert!(first["name"].is_string());
        assert!(first["description"].is_string());
        assert!(first["inputSchema"].is_object(), "{first}");
    }

    /// The listed shape is the catalog's own golden: every tool `tools/list`
    /// returns is structurally equal to what `crates/mcp` ships in its snapshot
    /// (`Value` equality - keys and values, not byte layout). This
    /// is what stops the transport from inventing a field the catalog lacks, or
    /// dropping one it has.
    #[test]
    fn the_listed_shape_is_the_catalogs_golden() {
        let golden = include_str!("../../mcp/snapshots/tools-list.json");
        // The golden is a bare array; the method wraps its tools in an object.
        let by_name = |tools: &[Value]| -> std::collections::BTreeMap<String, Value> {
            tools
                .iter()
                .map(|tool| {
                    (
                        tool["name"].as_str().expect("name").to_string(),
                        tool.clone(),
                    )
                })
                .collect()
        };
        let golden: Vec<Value> = serde_json::from_str(golden).expect("golden parses");
        // Before folding by name: a duplicate would be hidden by the map, and the
        // catalog's own budget gate is the only thing that would say so.
        assert_eq!(
            golden.len(),
            kotama_mcp::tools().len(),
            "the golden lists the catalog exactly once each"
        );
        let golden = by_name(&golden);
        // A grant that reaches every tool, so the listed set is the whole catalog.
        let mut grant = Grant::read_only();
        for capability in kotama_proto::Capability::ALL {
            grant = grant.with(*capability);
        }
        let registry = registry_with(&[("all", grant)]);
        let listed = tools_list(&registry, &json!({ "session": "all" })).expect("lists");
        let listed = by_name(listed["tools"].as_array().expect("tools"));
        assert_eq!(listed.len(), golden.len(), "every catalog tool is listed");
        for (name, want) in &golden {
            assert_eq!(
                listed.get(name).unwrap_or_else(|| panic!("{name} missing")),
                want,
                "{name}: the listed shape must be the golden shape"
            );
        }
    }
}
