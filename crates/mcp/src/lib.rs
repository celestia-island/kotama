//! The MCP tool surface: what an agent may call, and what it costs in schema.
//!
//! The design ruling (2026-12-19) set three budgets for this face, and they are
//! here as facts the build checks rather than notes in a document:
//!
//! - **fewer than 24 tools** — coarse and parameterised (`kind` enums spelled out
//!   in the description) instead of one tool per provider × grammar family, which
//!   is how the reference tool face grew past 150;
//! - **zero `pattern` regex** — a 2026-11-15 incident had 56 of 286 tool
//!   schemas carrying a `pattern`, and a mobile-cloud edge rated the cumulative
//!   body until the gateway returned 400. Enumerations go in the description;
//!   a regex goes nowhere;
//! - **a total byte ceiling** on the tool list, so the face cannot creep back
//!   toward the ~798 KB that broke the gateway.
//!
//! Write-class tools (`WriteMemory` / `Freeze`) are **declared but not
//! registered by default**: they only reach a `tools/list` once the session's
//! grant names the capability. `Inject` is not on this face at all, and
//! `InstallHook` is the payload's declaration, asked by the handshake rather
//! than granted to a session. The read-only set is the default state the red
//! lines require.
//!
//! Nothing here speaks a protocol. The stdio and HTTP transports go on top;
//! they serialise this catalog and hand the calls to the registry.

#![forbid(unsafe_code)]

use kotama_proto::Capability;
use serde::{Deserialize, Serialize};

/// How many tools the face may declare at most. The ruling says **fewer than
/// 24**; this is that exclusive bound, so the check is `>=`, not `>`. A
/// ceiling, not a target.
pub const MAX_TOOLS: usize = 24;

/// How many bytes the whole `tools/list` body may take, serialised.
///
/// About eight times under the incident's ~798 KB. It is reachable — a
/// catalog of 22 tools with 4 KiB schemas and 400-character descriptions
/// weighs ~102 KiB — and the shipped list weighs 8 KiB, so there is room to
/// grow and still trip it. A catalog that does fails to build instead of
/// failing a gateway at runtime.
pub const MAX_TOTAL_BYTES: usize = 96 * 1024;

/// How many bytes one tool's `inputSchema` may take.
pub const MAX_SCHEMA_BYTES: usize = 4 * 1024;

/// How many characters one tool's description may run. Long enough to list the
/// `kind` values an agent needs; short enough that 22 of them fit the ceiling.
pub const MAX_DESCRIPTION_CHARS: usize = 400;

/// Which group a tool belongs to — the only grouping the face has.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Group {
    /// Opening, inspecting and closing a session.
    Session,
    /// Facts from a static image: functions, xrefs, bytes.
    StaticFacts,
    /// Reading a live process: modules, memory, stacks, trace hits.
    LiveReadOnly,
    /// Value scans and pointer chains.
    Scan,
    /// Changing the target: writes, freezes, hooks. Declared, not registered by default.
    Mutation,
    /// Contracts and evidence — so schemas need not be inlined into every tool.
    Contract,
}

/// Which kind of session a tool can be called on. The capability account
/// says what a session may do to its target; this says whether there is a
/// target of the kind the tool needs at all - a file session has no process
/// to read memory from or scan, however its grant reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// Either kind: the session tools, the contracts, and the static facts,
    /// which read a file or a live image alike.
    Any,
    /// A live process: memory, stacks, scans, hooks, writes.
    Process,
    /// A file on disk: a session that has no process. No tool is bound to
    /// this kind alone today; it names the kind a file session is, so the
    /// tools bound to a process are not shown to it.
    File,
}

/// One declared tool — the catalog's own record. Not what goes on the wire:
/// see [`Tool::to_wire`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tool {
    /// The kind of session this tool serves; `Target::Any` unless set otherwise.
    pub target: Target,
    /// The name an agent calls. Stable; snake_case.
    pub name: &'static str,
    /// Which group it belongs to.
    pub group: Group,
    /// The capability a session must hold for this tool to be registered.
    /// `None` for tools that need no capability beyond being a session.
    pub capability: Option<Capability>,
    /// What it does, short. For parameterised tools this is where the `kind`
    /// values are listed — enumerations belong in prose, never in a `pattern`.
    pub description: &'static str,
    /// Does this tool execute a change on the target (a write, a freeze, a
    /// hook)? A label for the catalogue's accounting; no transport reads it
    /// (what a session sees is `registered_for`). Stopping threads to observe
    /// them (`live_stacks`, `live_trace`) changes nothing, so they are `false`
    /// - and a session is shown them only when its grant names `Trace`.
    pub changes_target: bool,
    /// The JSON Schema of the arguments, as the JSON an MCP client expects.
    /// Assembled by [`Tool::new`] from the properties so the shape stays one
    /// source.
    pub schema: serde_json::Value,
}

impl Tool {
    /// A tool whose arguments are an object with the given properties.
    #[must_use]
    pub fn new(
        name: &'static str,
        group: Group,
        capability: Option<Capability>,
        description: &'static str,
        properties: serde_json::Value,
        required: &[&str],
        changes_target: bool,
    ) -> Self {
        let schema = serde_json::json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        });
        Self {
            name,
            group,
            target: Target::Any,
            capability,
            description,
            changes_target,
            schema,
        }
    }

    /// This tool, bound to one kind of session - the tools that need a process
    /// say so; everything else serves either kind.
    #[must_use]
    pub fn on_target(mut self, target: Target) -> Self {
        self.target = target;
        self
    }

    /// The MCP tool object as a client reads it from `tools/list`: `name`,
    /// `description`, `inputSchema` — and nothing else. `group` and `capability`
    /// are this crate's routing, not the protocol's, and a client that saw them
    /// would be reading an invented schema.
    #[must_use]
    pub fn to_wire(&self) -> ToolSpec {
        // mutate: M7 (record on the wire: ship `group` and `capability` too)
        ToolSpec {
            name: self.name,
            description: self.description,
            input_schema: self.schema.clone(),
        }
    }

    /// Is this tool in the `tools/list` a session with this grant sees?
    ///
    /// This is the gate the transport consults, and the only one it does: a
    /// tool reaches a list only when the grant names its capability - and the
    /// grant is the registry's record, never a reference the caller handed
    /// back. So a read-only session does not see `live_stacks` either: listed
    /// or not is decided by the grant, not by [`Self::registered_by_default`].
    #[must_use]
    pub fn registered_for(&self, grant: &kotama_proto::Grant) -> bool {
        // mutate: M13 (registered_for ignores the grant)
        self.capability
            .is_none_or(|capability| grant.has(capability))
    }

    /// Does this tool serve a session whose target is this kind? The list and
    /// the call both ask, so a tool is never listed for a session that cannot
    /// call it: a file session is not shown the process tools, and a process
    /// session is not shown a file-only tool. `Target::Any` as
    /// the kind asks the weaker question - is this tool bound to no kind - and
    /// is what a list without a session uses.
    #[must_use]
    pub fn serves_target(&self, kind: Target) -> bool {
        // mutate: M123 (a file session is listed the process tools)
        self.target == Target::Any || self.target == kind
    }

    /// Does this tool execute no change on the target? A static label, used
    /// for the catalogue's own accounting - NOT by any transport: what a
    /// session sees is [`Self::registered_for`]. The three that execute a
    /// change are `false`; `live_stacks` / `live_trace` are `true` (stopping
    /// a thread to look at it changes nothing) even though a session needs
    /// `Trace` to be shown them.
    #[must_use]
    pub fn registered_by_default(&self) -> bool {
        // mutate: M6 (every tool registered by default)
        !self.changes_target
    }
}

/// The wire shape of one tool, exactly as MCP's `tools/list` carries it.
///
/// Serialise-only: the name and description are `'static`, so a deserialised
/// value could not exist. Deriving `Deserialize` would have been an impl that
/// cannot be called.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ToolSpec {
    /// The name an agent calls.
    pub name: &'static str,
    /// What it does.
    pub description: &'static str,
    /// The arguments schema. Serialised as `inputSchema` — the field name MCP
    /// clients read.
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

mod catalog;

/// Check `arguments` against a tool's schema before it reaches the handler.
///
/// The catalogue's schemas are a fixed subset - `type` (string / integer /
/// array / boolean), `enum`, `minimum` / `maximum`, `items`, `minItems` / `maxItems`,
/// `required`, and `additionalProperties: false` - so this is that subset and nothing more: no
/// pattern, no reference. A test pins that the catalogue uses no keyword this
/// does not implement. A handler that reads an optional argument
/// with `and_then(Value::as_str)` would otherwise take a wrong-typed value
/// as absent and answer a question nobody asked; the door refuses it by name
/// instead. Semantics stay with the handler: this checks shape, not meaning.
///
/// Returns the first violation as a message, or `None` when the shape fits.
#[must_use]
pub fn check_arguments(tool: &Tool, arguments: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    let name = tool.name;
    // The schema's root is an object; anything else is refused before the
    // handler can read it as no arguments at all.
    // mutate: M62 (the root is not checked to be an object)
    let Some(object) = arguments.as_object() else {
        return Some(format!(
            "{name}: arguments are an object, not {}",
            kind(arguments)
        ));
    };
    let schema = &tool.schema;
    let properties = schema.get("properties").and_then(Value::as_object)?;
    // A key the schema does not declare: the schema says additionalProperties
    // is false, so this is a refusal and not a silent drop.
    if let Some(unknown) = object.keys().find(|key| !properties.contains_key(*key)) {
        return Some(format!(
            "{name}: {unknown:?} is not an argument of this tool"
        ));
    }
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        if let Some(missing) = required
            .iter()
            .filter_map(Value::as_str)
            .find(|key| !object.contains_key(*key))
        {
            return Some(format!("{name} needs {missing}"));
        }
    }
    for (key, value) in object {
        let property = &properties[key];
        let expected = property.get("type").and_then(Value::as_str).unwrap_or("");
        let fits = match expected {
            "string" => value.is_string(),
            // mutate: M60 (an integer above i64::MAX is refused)
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "array" => value.is_array(),
            // mutate: M22 (a boolean is not checked: `write: "yes"` reads as absent)
            "boolean" => value.is_boolean(),
            _ => true,
        };
        if !fits {
            return Some(format!(
                "{name}: {key} is a {expected}, not {}",
                kind(value)
            ));
        }
        if let Some(choices) = property.get("enum").and_then(Value::as_array) {
            if !choices.contains(value) {
                return Some(format!("{name}: {key} is one of {choices:?}"));
            }
        }
        if let Some(minimum) = property.get("minimum").and_then(Value::as_i64) {
            if let Some(number) = value
                .as_i64()
                .map(i128::from)
                .or_else(|| value.as_u64().map(i128::from))
            {
                if number < i128::from(minimum) {
                    return Some(format!("{name}: {key} is at least {minimum}"));
                }
            }
        }
        // mutate: M61 (maximum is not enforced)
        if let Some(maximum) = property.get("maximum").and_then(Value::as_i64) {
            if let Some(number) = value
                .as_i64()
                .map(i128::from)
                .or_else(|| value.as_u64().map(i128::from))
            {
                if number > i128::from(maximum) {
                    return Some(format!("{name}: {key} is at most {maximum}"));
                }
            }
        }
        if let Some(items) = value.as_array() {
            let count = items.len();
            if let Some(min) = property.get("minItems").and_then(Value::as_u64) {
                if u64::try_from(count).ok().is_some_and(|n| n < min) {
                    return Some(format!("{name}: {key} has at least {min} items"));
                }
            }
            if let Some(max) = property.get("maxItems").and_then(Value::as_u64) {
                if u64::try_from(count).ok().is_some_and(|n| n > max) {
                    return Some(format!("{name}: {key} has at most {max} items"));
                }
            }
            if let Some(item_type) = property
                .get("items")
                .and_then(|items| items.get("type"))
                .and_then(Value::as_str)
            {
                if let Some(bad) = items.iter().position(|item| match item_type {
                    "string" => !item.is_string(),
                    "integer" => !item.is_i64() && !item.is_u64(),
                    _ => false,
                }) {
                    return Some(format!(
                        "{name}: {key}[{bad}] is a {item_type}, not {}",
                        kind(&items[bad])
                    ));
                }
            }
        }
    }
    None
}

fn kind(value: &serde_json::Value) -> &'static str {
    use serde_json::Value;
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

pub use budget::wire_tools;
pub use catalog::tools;
mod budget;
pub use budget::{check, check_catalog, BudgetError, BudgetReport};

#[cfg(test)]
mod tests;
