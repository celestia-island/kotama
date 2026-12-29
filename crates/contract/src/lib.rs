//! The `kotama.cfg/1`, `kotama.functions/1`, `kotama.pseudo/1`, `kotama.hex/1` and
//! `kotama.scan/1` wire contracts: one Rust definition each, and the TypeScript
//! generated from them.
//!
//! These DTOs were moved here from `crates/cli/src/cfg.rs` so that the CLI's
//! emitter and the frontend's `.ts` come from the same structs. The semantic
//! homes are `docs/kotama.cfg.md`, `docs/kotama.functions.md`, `docs/kotama.pseudo.md`,
//! `docs/kotama.hex.md` and `docs/kotama.scan.md` (fields, enum meanings, ordering);
//! [`cfg`], [`functions`], [`pseudo`], [`hex`] and [`scan`] carry the shape and this
//! crate writes the TypeScript.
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
pub mod hex;
pub mod pseudo;
pub mod scan;

// A dropped re-export here fails the build: the tests import these names from
// the crate root. That is the check, and it needs no mutant.
pub use cfg::{
    BoundsJson, CfgJson, EdgeJson, FunctionMetaJson, HoleJson, LayoutJson, ModuleJson, NodeJson,
    PageJson, SymbolJson, TableSlotJson, TerminatorJson,
};
pub use functions::{FunctionRowJson, FunctionsJson};
pub use hex::{HexJson, SegmentJson};
pub use pseudo::PseudoJson;
pub use scan::ScanJson;

use std::path::Path;
use ts_rs::TS;

/// Every top-level field name across the wire contracts - the pool `fields` names
/// from. A name missing here shows up as a missing field in the tests, so the
/// pool cannot silently fall behind the DTOs.
pub const CONTRACT_FIELD_NAMES: &[&str] = &[
    "schema",
    "module",
    "function",
    "page",
    "nodes",
    "edges",
    "symbols",
    "layout",
    "incomplete",
    "count",
    "functions",
    "uri",
    "text",
    "rva",
    "len",
    "bytes",
    "segment",
    "scan_id",
    "hits",
    "truncated",
    "unreadable_pages",
];
/// The contracts `schema_get` can answer for, by wire name.
pub const CONTRACT_NAMES: &[&str] = &[
    "kotama.cfg/1",
    "kotama.functions/1",
    "kotama.pseudo/1",
    "kotama.hex/1",
    "kotama.scan/1",
];

/// What `schema_get` answers for one contract: its JSON Schema, the version
/// string the documents carry, and the top-level field names - so an agent can
/// see the shape without the schema being inlined into every tool.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContractSchema {
    /// The wire name, `kotama.<kind>/<version>`.
    pub name: &'static str,
    /// The `schema` string the documents of this contract carry.
    pub version: &'static str,
    /// Top-level field names, in the schema map's key order (sorted).
    pub fields: Vec<&'static str>,
    /// The JSON Schema (draft 2020-12) of the top-level document.
    pub schema: serde_json::Value,
}

/// The JSON Schema of one wire contract, derived from the same DTO that emits
/// the documents and the TypeScript - one source, nothing written by hand.
///
/// `name` is the wire name (`kotama.cfg/1`); an unknown one is `None`, and the
/// caller says so by name rather than answering with an empty schema.
///
/// The generator describes what the **serializer writes** (`Contract::Serialize`):
/// these DTOs only derive `Serialize`, and schemars' default contract is the
/// deserializer's - under it `required` comes out the wrong way round (a field
/// the wire omits when false is called required; one that is always present is
/// called optional).
///
/// # Errors
/// Never today: the schema is derived at compile time. The `Result` is here so
/// a contract that needs a generator later does not change this signature.
pub fn schema_of(name: &str) -> Result<Option<ContractSchema>, serde_json::Error> {
    // mutate: M8 (two contracts answer with each other's schema)
    // The wire name and the version string are one static literal each, so the
    // answer does not borrow the caller's `name`.
    // mutate: M10 (the schema generated under the deserializer contract: required flips)
    let settings = schemars::generate::SchemaSettings::draft2020_12()
        .with(|s| s.contract = schemars::generate::Contract::Serialize);
    let generator = settings.into_generator();
    let (version, schema): (&'static str, serde_json::Value) = match name {
        "kotama.cfg/1" => (
            "kotama.cfg/1",
            serde_json::to_value(generator.into_root_schema_for::<CfgJson>())?,
        ),
        "kotama.functions/1" => (
            "kotama.functions/1",
            serde_json::to_value(generator.into_root_schema_for::<FunctionsJson>())?,
        ),
        "kotama.pseudo/1" => (
            "kotama.pseudo/1",
            serde_json::to_value(generator.into_root_schema_for::<PseudoJson>())?,
        ),
        "kotama.hex/1" => (
            "kotama.hex/1",
            serde_json::to_value(generator.into_root_schema_for::<HexJson>())?,
        ),
        "kotama.scan/1" => (
            "kotama.scan/1",
            serde_json::to_value(generator.into_root_schema_for::<ScanJson>())?,
        ),
        _ => return Ok(None),
    };
    // The field list is read off the derived schema, never written beside it:
    // a second list is a second place to drift. Its order is the map's key
    // order (sorted), not the declaration order.
    // mutate: M9 (the list stops following the schema)
    let fields: Vec<&'static str> = schema["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| CONTRACT_FIELD_NAMES.iter().copied().find(|f| f == key))
        .collect();
    // mutate: M11 (the schema closes the object: forward compatibility is the documents' rule)
    Ok(Some(ContractSchema {
        name: version,
        version,
        fields,
        schema,
    }))
}

/// Where the committed bindings live.
#[must_use]
pub fn default_out_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("bindings")
}

/// Export the `kotama.cfg/1`, `kotama.functions/1`, `kotama.pseudo/1`,
/// `kotama.hex/1` and `kotama.scan/1` closures
/// to `out_dir`.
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
    FunctionsJson::export_all(&config)?;
    PseudoJson::export_all(&config)?;
    HexJson::export_all(&config)?;
    ScanJson::export_all(&config)
}

#[cfg(test)]
mod tests;
