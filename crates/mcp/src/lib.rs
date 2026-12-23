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
/// catalog of 23 tools with 4 KiB schemas and 400-character descriptions
/// weighs ~102 KiB — and the shipped list weighs 8 KiB, so there is room to
/// grow and still trip it. A catalog that does fails to build instead of
/// failing a gateway at runtime.
pub const MAX_TOTAL_BYTES: usize = 96 * 1024;

/// How many bytes one tool's `inputSchema` may take.
pub const MAX_SCHEMA_BYTES: usize = 4 * 1024;

/// How many characters one tool's description may run. Long enough to list the
/// `kind` values an agent needs; short enough that 23 of them fit the ceiling.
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

/// One declared tool — the catalog's own record. Not what goes on the wire:
/// see [`Tool::to_wire`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tool {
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
            capability,
            description,
            changes_target,
            schema,
        }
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
pub use budget::wire_tools;
pub use catalog::tools;
mod budget;
pub use budget::{check, check_catalog, BudgetError, BudgetReport};

#[cfg(test)]
mod tests;
