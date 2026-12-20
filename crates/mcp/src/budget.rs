//! The budget: the three limits the tool face must stay under.
//!
//! The 2026-11-15 incident (`_ledger/ports-and-domains.md`) was a gateway
//! returning 400 because 56 of 286 tool schemas carried a `pattern` regex and
//! the cumulative body tripped an edge filter. Nothing here can repair that at
//! runtime; the only place to stop it is before the catalog ships. So the
//! catalog is checked as data, and a test fails the build when it drifts.

use super::{
    tools, Tool, ToolSpec, MAX_DESCRIPTION_CHARS, MAX_SCHEMA_BYTES, MAX_TOOLS, MAX_TOTAL_BYTES,
};
use std::fmt;

/// What went over, and by how much.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BudgetError {
    /// More tools than the ceiling.
    TooManyTools {
        /// How many were declared.
        count: usize,
        /// The ceiling.
        max: usize,
    },
    /// The serialised `tools/list` body is over the ceiling.
    TooManyBytes {
        /// How many bytes it weighed.
        bytes: usize,
        /// The ceiling.
        max: usize,
    },
    /// One tool's `inputSchema` is over the per-tool ceiling.
    SchemaTooLarge {
        /// The tool.
        tool: String,
        /// How many bytes its schema weighed.
        bytes: usize,
        /// The ceiling.
        max: usize,
    },
    /// One tool's description is over the character ceiling.
    DescriptionTooLong {
        /// The tool.
        tool: String,
        /// How many characters it ran.
        chars: usize,
        /// The ceiling.
        max: usize,
    },
    /// A `pattern` regex somewhere in a schema. The incident's exact cause.
    PatternRegex {
        /// The tool.
        tool: String,
    },
    /// Two tools with the same name.
    DuplicateName {
        /// The name.
        name: String,
    },
    /// An empty name or description.
    EmptyField {
        /// The tool.
        tool: String,
    },
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyTools { count, max } => {
                write!(f, "{count} tools declared, ceiling is {max}")
            }
            Self::TooManyBytes { bytes, max } => {
                write!(f, "tools/list is {bytes} bytes, ceiling is {max}")
            }
            Self::SchemaTooLarge { tool, bytes, max } => {
                write!(f, "{tool}'s inputSchema is {bytes} bytes, ceiling is {max}")
            }
            Self::DescriptionTooLong { tool, chars, max } => {
                write!(f, "{tool}'s description is {chars} chars, ceiling is {max}")
            }
            Self::PatternRegex { tool } => write!(f, "{tool}'s schema carries a `pattern` regex"),
            Self::DuplicateName { name } => write!(f, "two tools named {name}"),
            Self::EmptyField { tool } => write!(f, "{tool} has an empty name or description"),
        }
    }
}

impl std::error::Error for BudgetError {}

/// What the check found, for a report.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BudgetReport {
    /// How many tools are declared.
    pub tools: usize,
    /// How many are in the default `tools/list` (read-only).
    pub registered_by_default: usize,
    /// How many bytes the default list takes, serialised.
    pub default_bytes: usize,
    /// How many bytes the whole catalog takes.
    pub total_bytes: usize,
}

/// Check the catalog against every budget. `Ok` carries the report.
///
/// # Errors
/// The first budget the catalog breaks — one at a time, so the message names
/// the thing to fix.
pub fn check() -> Result<BudgetReport, BudgetError> {
    // mutate: M1 (check skips the shipped catalog)
    check_catalog(tools())
}

/// Check a given catalog — the shipped one, or one a test broke on purpose.
pub fn check_catalog(all: Vec<Tool>) -> Result<BudgetReport, BudgetError> {
    // mutate: M2 (tool ceiling removed)
    if all.len() > MAX_TOOLS {
        return Err(BudgetError::TooManyTools {
            count: all.len(),
            max: MAX_TOOLS,
        });
    }

    let mut names = std::collections::HashSet::new();
    for tool in &all {
        if tool.name.is_empty() || tool.description.is_empty() {
            return Err(BudgetError::EmptyField {
                tool: tool.name.to_string(),
            });
        }
        // mutate: M3 (duplicate names allowed)
        if !names.insert(tool.name) {
            return Err(BudgetError::DuplicateName {
                name: tool.name.to_string(),
            });
        }
        // mutate: M4 (description ceiling removed)
        if tool.description.chars().count() > MAX_DESCRIPTION_CHARS {
            return Err(BudgetError::DescriptionTooLong {
                tool: tool.name.to_string(),
                chars: tool.description.chars().count(),
                max: MAX_DESCRIPTION_CHARS,
            });
        }
        let schema_bytes = tool.schema.to_string().len();
        if schema_bytes > MAX_SCHEMA_BYTES {
            return Err(BudgetError::SchemaTooLarge {
                tool: tool.name.to_string(),
                bytes: schema_bytes,
                max: MAX_SCHEMA_BYTES,
            });
        }
        // mutate: M5 (pattern regex allowed)
        if has_pattern(&tool.schema) {
            return Err(BudgetError::PatternRegex {
                tool: tool.name.to_string(),
            });
        }
    }

    // Weigh what goes on the wire, not the catalog's own records: the two differ
    // (the record carries `group` and `capability`; the wire carries neither), and
    // a budget measured on the wrong shape protects nothing.
    let wire: Vec<ToolSpec> = all.iter().map(Tool::to_wire).collect();
    let default_bytes = wire_tools(&all, true).map_or(0, |v| v.len());
    // mutate: M8 (weigh only the default list) / M9 (report hard-codes its byte counts)
    let total_bytes = serde_json::to_vec(&wire).map_or(0, |v| v.len());
    if total_bytes > MAX_TOTAL_BYTES {
        return Err(BudgetError::TooManyBytes {
            bytes: total_bytes,
            max: MAX_TOTAL_BYTES,
        });
    }

    Ok(BudgetReport {
        tools: all.len(),
        registered_by_default: all.iter().filter(|t| t.registered_by_default()).count(),
        default_bytes,
        total_bytes,
    })
}

/// The `tools/list` body a client would receive, serialised. `default_only`
/// picks the list a fresh session sees.
///
/// # Errors
/// Serialisation of `ToolSpec` cannot fail in practice; the `Result` is serde's.
pub fn wire_tools(all: &[Tool], default_only: bool) -> Result<Vec<u8>, serde_json::Error> {
    let wire: Vec<ToolSpec> = all
        .iter()
        .filter(|t| !default_only || t.registered_by_default())
        .map(Tool::to_wire)
        .collect();
    serde_json::to_vec(&wire)
}

/// Does this JSON contain a `pattern` key anywhere, at any depth?
// mutate: M10 (shallow pattern search: arrays are not walked)
pub(crate) fn has_pattern(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(key, child)| key == "pattern" || has_pattern(child)),
        serde_json::Value::Array(items) => items.iter().any(has_pattern),
        _ => false,
    }
}

#[allow(dead_code)]
fn _assert_tool_is_used(_: &Tool) {}
