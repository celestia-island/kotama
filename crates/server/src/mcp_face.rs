//! The MCP listing, behind the HTTP face.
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
//! endpoint and made them ordinary tool arguments - and this crate has no
//! transport-level session header yet. So a stock client that sends the protocol's
//! `{}` (or `cursor`, or `_meta`) gets `-32602` here, not a list. That is a known
//! gap, not a mistake: the fix is a session header on the route, which arrives
//! with the transport that owns one. Until then the parameter is the only way to
//! say whose tools are being asked for, and the protocol's own fields are
//! tolerated beside it rather than rejected.

use plana::jsonrpc::JsonRpcError;
use serde_json::{json, Value};

use kotama_registry::Registry;

/// The MCP protocol method this face serves.
pub const TOOLS_LIST: &str = "tools/list";

/// `tools/list` for one session.
///
/// # Errors
/// `-32602` when `session` is missing or unknown - an unknown session has no
/// grant to consult, and answering with an empty list would look like a session
/// with no tools rather than a session that does not exist.
pub fn tools_list(registry: &Registry, params: &Value) -> Result<Value, JsonRpcError> {
    // `_meta` and `cursor` are the protocol's and are ignored; `session` is
    // kotama's and is required (see the module doc).
    let Some(session) = params.get("session").and_then(Value::as_str) else {
        return Err(JsonRpcError::invalid_params("tools/list needs a session"));
    };
    let Some(reference) = registry.reference(session) else {
        return Err(JsonRpcError::invalid_params(&format!(
            "tools/list: unknown session {session}"
        )));
    };
    // The gate is `registered_for`, and the grant it is given is the registry's
    // record for this session. A caller cannot widen it: nothing here reads a
    // grant out of the request.
    // Serialised through `ToolSpec`, whose serde attributes are the one place
    // the wire field names live. A hand-built object here would be a second
    // source that could drift from the catalog's own shape.
    let tools: Vec<Value> = kotama_mcp::tools()
        .iter()
        .filter(|tool| tool.registered_for(&reference.grant))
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

    /// A read-only session sees only the tools that need no capability: the
    /// list is the grant's, not the catalog's.
    #[test]
    fn a_read_only_grant_sees_only_the_default_tools() {
        let registry = registry_with(&[("ro", Grant::read_only())]);
        let listed = tools_list(&registry, &json!({ "session": "ro" })).expect("lists");
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name"))
            .collect();
        // What a read-only session sees: listed by default AND callable with
        // its grant. live_stacks / live_trace are listed but need Trace, so a
        // read-only session does not see them here.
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

    /// No session is `-32602`, and so is a session the registry does not know:
    /// an empty list would be indistinguishable from a session with no tools.
    #[test]
    fn a_missing_or_unknown_session_is_invalid_params() {
        let registry = registry_with(&[("ro", Grant::read_only())]);
        for params in [json!({}), json!({ "session": "ghost" })] {
            let error = tools_list(&registry, &params).expect_err("refused");
            assert_eq!(error.code, -32602, "{params}");
        }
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
