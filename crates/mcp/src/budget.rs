//! The budget: the three limits the tool face must stay under.
//!
//! A 2026-11-15 incident was a gateway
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
    /// A regex keyword or a reference somewhere in a schema. The incident's
    /// exact cause, and a reference is refused for the same reason: both end
    /// with the client validating against something this crate never checked.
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
            Self::PatternRegex { tool } => {
                write!(f, "{tool}'s schema carries a regex keyword or a reference")
            }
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
    /// How many tools execute no change on the target (the static label;
    /// not what any transport lists - see `default_bytes`).
    pub registered_by_default: usize,
    /// How many bytes the list a fresh read-only session is shown takes,
    /// serialised - what `tools/list` answers with `Grant::read_only()`.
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
    if all.len() >= MAX_TOOLS {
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
        // mutate: M14 (per-schema byte ceiling removed)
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
    // mutate: M15 (total byte ceiling removed)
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
    let read_only = kotama_proto::Grant::read_only();
    let wire: Vec<ToolSpec> = all
        .iter()
        .filter(|t| !default_only || t.registered_for(&read_only))
        .map(Tool::to_wire)
        .collect();
    serde_json::to_vec(&wire)
}

/// Does this schema carry a regex, or a reference that could bring one in?
///
/// Two things are refused, and both are about what a *client* will end up
/// validating against — not about what this crate happens to spell:
///
/// - **regex keywords**: `pattern` on a string, and `patternProperties`, which
///   is a whole map of them with no key named `pattern` at all. Both are
///   checked by position — a *property named* `pattern` is an argument, not a
///   regex, and must not be refused;
/// - **references**: `$ref`, `$dynamicRef`, `$recursiveRef`. A schema that
///   points elsewhere makes every ceiling here a ceiling on the shell only;
///   the client resolves the rest. This catalog has no need of them.
///
/// The walker has two states and keeps them apart. In [`Where::Schema`] the
/// keys are keywords. In [`Where::NameToSchemaMap`] — under any of JSON
/// Schema's six name → schema maps, `properties`, `$defs`, `definitions`,
/// `patternProperties`, `dependentSchemas`, `dependencies` — the keys are
/// *names* and are never read as keywords, and **every value is walked as a
/// schema whatever its name is**. That last clause is the point: a property
/// called `properties` is a property, not a map, and its value is a schema
/// that must be checked.
pub(crate) fn has_pattern(value: &serde_json::Value) -> bool {
    walk(value, Where::Schema)
}

/// Where in a schema the walker is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Where {
    /// Keys are keywords.
    Schema,
    /// Keys are names (one of the six name → schema maps); values are
    /// schemas, whatever the names say.
    NameToSchemaMap,
}

// mutate: M12 (references allowed) / M18 (additionalProperties as a refusal)
const REFUSES: [&str; 5] = [
    "pattern",
    "patternProperties",
    "$ref",
    "$dynamicRef",
    "$recursiveRef",
];

fn walk(value: &serde_json::Value, where_: Where) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            if where_ == Where::Schema {
                // mutate: M17 (all keys must refuse)
                if object.keys().any(|key| REFUSES.contains(&key.as_str())) {
                    return true;
                }
            }
            object
                .iter()
                .any(|(key, child)| walk_child(key, child, where_))
        }
        // mutate: M10 (shallow pattern search: arrays are not walked)
        serde_json::Value::Array(items) => items.iter().any(|item| walk(item, Where::Schema)),
        _ => false,
    }
}

/// How to walk `key: child` found at `where_`.
fn walk_child(key: &str, child: &serde_json::Value, where_: Where) -> bool {
    // In a map, the keys are names. Every value is a schema — even under a
    // name that happens to spell a keyword. That is the escape this closes: a
    // property called `properties` is a property, and its value is a schema.
    if where_ == Where::NameToSchemaMap {
        // mutate: M16 (a map's values walked as maps again)
        return walk(child, Where::Schema);
    }
    // In a schema, these keys hold data, not subschemas.
    // mutate: M11 (data positions walked as schemas) / M20 (additionalProperties not walked)
    if matches!(
        key,
        "enum" | "const" | "default" | "examples" | "dependentRequired"
    ) {
        return false;
    }
    // And these open a name → schema map.
    let child_where = match key {
        // mutate: M19 (map keywords narrowed to the first four)
        "properties" | "$defs" | "definitions" | "patternProperties" | "dependentSchemas"
        | "dependencies" => Where::NameToSchemaMap,
        _ => Where::Schema,
    };
    walk(child, child_where)
}
