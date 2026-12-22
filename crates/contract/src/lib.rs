//! The `kotama.cfg/1` wire contract: one Rust definition, and the TypeScript
//! generated from it.
//!
//! These DTOs were moved here from `crates/cli/src/cfg.rs` so that the CLI's
//! emitter and the frontend's `.ts` come from the same structs. `docs/kotama.cfg.md`
//! remains the semantic home (fields, enum meanings, ordering); [`cfg`] carries
//! the shape and this crate writes the TypeScript.
//!
//! Why the addresses are `String` and not `bigint`: on the wire they are JSON
//! strings in lower-case `0x%x` (`docs/kotama.cfg.md`), because a 64-bit
//! address does not fit a JavaScript number. A `bigint` annotation would be a
//! lie at the transport boundary: `JSON.parse` never yields one, and
//! `serde_json` would write a `u64` as a JSON number.
//!
//! `#[serde(skip_serializing_if = "Option::is_none")]` becomes an optional
//! TypeScript property (`?:`), so an absent field and a `null` field mean what
//! serde means.

#![forbid(unsafe_code)]

pub mod cfg;
pub mod functions;

// A dropped re-export here fails the build: the tests import these names from
// the crate root. That is the check, and it needs no mutant.
pub use cfg::{
    BoundsJson, CfgJson, EdgeJson, FunctionMetaJson, HoleJson, LayoutJson, ModuleJson, NodeJson,
    PageJson, SymbolJson, TableSlotJson, TerminatorJson,
};
pub use functions::{FunctionRowJson, FunctionsJson};

use std::path::Path;
use ts_rs::TS;

/// Where the committed bindings live.
#[must_use]
pub fn default_out_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("bindings")
}

/// Export the whole `kotama.cfg/1` closure to `out_dir`.
///
/// The one function both the generator (`examples/regen.rs`) and the drift
/// test call, so they cannot disagree about the config.
///
/// # Errors
/// Whatever `ts-rs` or the filesystem reports.
pub fn export_bindings(out_dir: &Path) -> Result<(), ts_rs::ExportError> {
    std::fs::create_dir_all(out_dir)?;
    let config = ts_rs::Config::default().with_out_dir(out_dir);
    CfgJson::export_all(&config)?;
    FunctionsJson::export_all(&config)
}

#[cfg(test)]
mod tests;
