//! Deterministic, auditable DLL forwarding-mirror generation.
//!
//! This crate only plans and renders artifacts. It never changes the input DLL,
//! guesses function ABIs, or claims to install hooks.

pub mod hook_plan;
pub mod sdk_presets;

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use kotama_image::pe_export::{PeExport, PeExportTable, PeExportTarget, PeForwardTarget};

/// Errors produced while planning or rendering a mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyError(pub String);

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProxyError {}

/// Mirror module names. The backing DLL is a user-managed renamed original.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MirrorOptions {
    /// Output mirror DLL basename, normally mirror.dll.
    pub library: String,
    /// Backing original DLL basename used by forwarders.
    pub backing: String,
}

/// Explicit override selection. Exact names and ordinals only; regex logging is
/// a separate stage so a typo cannot silently broaden a write surface.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct OverrideSelection {
    /// Exact public names to override.
    pub names: Vec<String>,
    /// Exact public ordinals to override.
    pub ordinals: Vec<u16>,
    /// Names excluded from the selection; deny wins over include.
    pub exclude_names: Vec<String>,
    /// Ordinals excluded from the selection; deny wins over include.
    pub exclude_ordinals: Vec<u16>,
}

impl OverrideSelection {
    /// True when no include selector was supplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.ordinals.is_empty()
    }
}

/// One resolved override decision.
#[derive(Clone, Serialize)]
pub struct OverrideRecord {
    /// Public ordinal of the overridden export group.
    pub ordinal: u16,
    /// Every public name mapped to the override symbol.
    pub names: Vec<String>,
    /// Generated C symbol the user-supplied hooks file must define.
    pub symbol: String,
}

/// Resolved override plan. Every export not in this map keeps forwarding.
#[derive(Clone, Default)]
pub struct OverridePlan {
    symbols: BTreeMap<u16, String>,
    records: Vec<OverrideRecord>,
}

impl OverridePlan {
    /// Overridden ordinals mapped to their generated C symbol.
    #[must_use]
    pub fn symbols(&self) -> &BTreeMap<u16, String> {
        &self.symbols
    }

    /// Audit records in ordinal order.
    #[must_use]
    pub fn records(&self) -> &[OverrideRecord] {
        &self.records
    }

    /// Number of overridden export groups.
    #[must_use]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// True when nothing is overridden.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }
}

fn name_text(bytes: &[u8]) -> Result<String, ProxyError> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| ProxyError("export selection requires a UTF-8 export name".to_string()))
}

/// Explicit entry-log selection. Exact names/ordinals plus regular expressions;
/// every include can be narrowed by a deny list that always wins.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct LogSelection {
    /// Log every export before filtering.
    pub all: bool,
    /// Exact public names to log.
    pub names: Vec<String>,
    /// Exact public ordinals to log.
    pub ordinals: Vec<u16>,
    /// Regular expressions matched against public names.
    pub patterns: Vec<String>,
    /// Names excluded from logging.
    pub exclude_names: Vec<String>,
    /// Ordinals excluded from logging.
    pub exclude_ordinals: Vec<u16>,
    /// Regular expressions excluded from logging.
    pub exclude_patterns: Vec<String>,
}

impl LogSelection {
    /// True when nothing selects exports (an empty deny list is not a selection).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.all && self.names.is_empty() && self.ordinals.is_empty() && self.patterns.is_empty()
    }
}

/// Resolved entry-log plan.
#[derive(Clone, Default)]
pub struct LogPlan {
    symbols: BTreeMap<u16, String>,
    records: Vec<OverrideRecord>,
    warnings: Vec<String>,
}

impl LogPlan {
    /// Logged ordinals mapped to their generated stub symbol.
    #[must_use]
    pub fn symbols(&self) -> &BTreeMap<u16, String> {
        &self.symbols
    }

    /// Audit records in ordinal order.
    #[must_use]
    pub fn records(&self) -> &[OverrideRecord] {
        &self.records
    }

    /// Selector warnings (for example an unmatched regex).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Number of logged export groups.
    #[must_use]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// True when no export is logged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }
}

fn entry_names(entry: &kotama_image::pe_export::PeExport) -> Vec<String> {
    entry
        .names
        .iter()
        .filter_map(|name| std::str::from_utf8(name).ok().map(str::to_string))
        .collect()
}

/// Resolve exact/ordinal/regular-expression entry logging against an export table.
///
/// # Errors
/// Returns an error for invalid regexes or unknown exact selectors.
pub fn plan_logs(table: &PeExportTable, selection: &LogSelection) -> Result<LogPlan, ProxyError> {
    let patterns: Vec<Regex> = selection
        .patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern)
                .map_err(|error| ProxyError(format!("invalid log regex {pattern:?}: {error}")))
        })
        .collect::<Result<_, _>>()?;
    let excludes: Vec<Regex> = selection
        .exclude_patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern).map_err(|error| {
                ProxyError(format!("invalid log exclude regex {pattern:?}: {error}"))
            })
        })
        .collect::<Result<_, _>>()?;
    for name in &selection.names {
        if !table.entries.iter().any(|entry| {
            entry
                .names
                .iter()
                .any(|candidate| std::str::from_utf8(candidate).is_ok_and(|text| text == name))
        }) {
            return Err(ProxyError(format!("log name not found: {name}")));
        }
    }
    for ordinal in &selection.ordinals {
        if !table.entries.iter().any(|entry| entry.ordinal == *ordinal) {
            return Err(ProxyError(format!("log ordinal not found: {ordinal}")));
        }
    }
    let mut warnings = Vec::new();
    for (pattern, regex) in selection.patterns.iter().zip(&patterns) {
        if !table
            .entries
            .iter()
            .any(|entry| entry_names(entry).iter().any(|name| regex.is_match(name)))
        {
            warnings.push(format!("log regex matched no exports: {pattern}"));
        }
    }
    let mut symbols = BTreeMap::new();
    let mut records = Vec::new();
    for entry in &table.entries {
        let names = entry_names(entry);
        let included = selection.all
            || selection.ordinals.contains(&entry.ordinal)
            || names.iter().any(|name| selection.names.contains(name))
            || names
                .iter()
                .any(|name| patterns.iter().any(|regex| regex.is_match(name)));
        if !included {
            continue;
        }
        let excluded = selection.exclude_ordinals.contains(&entry.ordinal)
            || names
                .iter()
                .any(|name| selection.exclude_names.contains(name))
            || names
                .iter()
                .any(|name| excludes.iter().any(|regex| regex.is_match(name)));
        if excluded {
            continue;
        }
        let symbol = format!("KOTAMA_LOG_STUB_{}", entry.ordinal);
        symbols.insert(entry.ordinal, symbol.clone());
        records.push(OverrideRecord {
            ordinal: entry.ordinal,
            names,
            symbol,
        });
    }
    Ok(LogPlan {
        symbols,
        records,
        warnings,
    })
}

/// Resolve exact-name/ordinal overrides against a strict export table.
///
/// Unknown exact selectors are errors. Alias names on one ordinal are overridden
/// together; each group gets one generated symbol so a user C file can implement
/// it without guessing decorated-name rules.
///
/// # Errors
/// Returns an error for unknown selectors or non-UTF-8 export names.
pub fn plan_overrides(
    table: &PeExportTable,
    selection: &OverrideSelection,
) -> Result<OverridePlan, ProxyError> {
    let mut wanted = BTreeMap::<u16, ()>::new();
    for name in &selection.names {
        let mut found = false;
        for entry in &table.entries {
            if entry
                .names
                .iter()
                .any(|candidate| std::str::from_utf8(candidate).is_ok_and(|text| text == name))
            {
                wanted.insert(entry.ordinal, ());
                found = true;
            }
        }
        if !found {
            return Err(ProxyError(format!("override name not found: {name}")));
        }
    }
    for ordinal in &selection.ordinals {
        if !table.entries.iter().any(|entry| entry.ordinal == *ordinal) {
            return Err(ProxyError(format!("override ordinal not found: {ordinal}")));
        }
        wanted.insert(*ordinal, ());
    }
    for name in &selection.exclude_names {
        for entry in &table.entries {
            if entry
                .names
                .iter()
                .any(|candidate| std::str::from_utf8(candidate).is_ok_and(|text| text == name))
            {
                wanted.remove(&entry.ordinal);
            }
        }
    }
    for ordinal in &selection.exclude_ordinals {
        wanted.remove(ordinal);
    }
    let mut symbols = BTreeMap::new();
    let mut records = Vec::new();
    for ordinal in wanted.keys() {
        let entry = table
            .entries
            .iter()
            .find(|entry| entry.ordinal == *ordinal)
            .ok_or_else(|| ProxyError(format!("missing export ordinal {ordinal}")))?;
        let symbol = format!("KOTAMA_OVERRIDE_{ordinal}");
        let mut names = Vec::new();
        for name in &entry.names {
            names.push(name_text(name)?);
        }
        symbols.insert(*ordinal, symbol.clone());
        records.push(OverrideRecord {
            ordinal: *ordinal,
            names,
            symbol,
        });
    }
    Ok(OverridePlan { symbols, records })
}

/// Override and log plans bundled for manifest generation.
#[derive(Clone, Copy, Default)]
pub struct ExportActions<'a> {
    /// Explicit local overrides.
    pub overrides: Option<&'a OverridePlan>,
    /// Entry-log stubs.
    pub logs: Option<&'a LogPlan>,
}

/// One auditable export decision.
#[derive(Serialize)]
pub struct MirrorExport {
    /// Public ordinal.
    pub ordinal: u16,
    /// Public names in deterministic order; empty means ordinal-only.
    pub names: Vec<String>,
    /// Either forward or override.
    pub action: &'static str,
    /// The .def target for forwarded exports; empty for overrides.
    pub forwarded_to: String,
    /// Generated symbol the hooks file must define, for overrides.
    pub symbol: Option<String>,
}

/// User hook source recorded in the manifest.
#[derive(Serialize)]
pub struct HookSource {
    /// Source basename, never a machine-specific absolute path.
    pub source: String,
    /// Source SHA-256.
    pub source_sha256: String,
}

/// The deterministic manifest written beside proxy.def.
#[derive(Serialize)]
pub struct MirrorManifest {
    /// Input basename, never a machine-specific absolute path.
    pub input: String,
    /// Input size in bytes.
    pub input_size: u64,
    /// Input SHA-256.
    pub input_sha256: String,
    /// Output mirror basename.
    pub library: String,
    /// Backing original basename.
    pub backing: String,
    /// Complete export decisions; no entry is dropped.
    pub exports: Vec<MirrorExport>,
    /// Number of overridden export groups.
    pub override_count: usize,
    /// Number of logged export groups.
    pub log_count: usize,
    /// User hook source when overrides were selected.
    pub hooks: Option<HookSource>,
    /// Present only after a successful direct build.
    pub built_dll_sha256: Option<String>,
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn atom(bytes: &[u8]) -> Result<String, ProxyError> {
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|byte| *byte < 0x20 || *byte > 0x7e || *byte == b'"' || *byte == b'\\')
    {
        return Err(ProxyError(format!(
            "name cannot be represented safely in a .def file: {}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|error| ProxyError(error.to_string()))?;
    if text
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "_@?$#.-".contains(ch))
    {
        Ok(text.to_string())
    } else {
        Ok(format!("\"{text}\""))
    }
}

fn module(name: &str) -> Result<String, ProxyError> {
    if name.is_empty() || name.contains(['/', '\\', '"', '\r', '\n']) || name == "." || name == ".."
    {
        return Err(ProxyError(format!("unsafe module name: {name:?}")));
    }
    Ok(name.to_string())
}

fn target_text(target: &PeExportTarget, ordinal: u16, backing: &str) -> Result<String, ProxyError> {
    match target {
        PeExportTarget::Address(_) => Ok(format!("{backing}.#{ordinal}")),
        PeExportTarget::Forward { library, target } => {
            let library = atom(library)?;
            match target {
                PeForwardTarget::Name(name) => Ok(format!("{library}.{}", atom(name)?)),
                PeForwardTarget::Ordinal(target) => Ok(format!("{library}.#{target}")),
            }
        }
    }
}

/// Render a buildable module-definition file that forwards every export.
///
/// Address exports use ordinal forwarding, preserving public aliases and NONAME
/// entries without relying on RVAs. Original forwarders are reproduced verbatim.
///
/// # Errors
/// Returns an error for unsafe module names or unrepresentable export names.
pub fn mirror_def(table: &PeExportTable, options: &MirrorOptions) -> Result<String, ProxyError> {
    mirror_def_with(table, options, None, None)
}

/// Render a mirror with optional overridden or logged export groups.
///
/// Overridden groups use the user-supplied hooks source under KOTAMA_OVERRIDE_<ordinal>;
/// logged groups use generated KOTAMA_LOG_STUB_<ordinal> assembly. An ordinal cannot be
/// both; every other export forwards.
///
/// # Errors
/// Returns an error for unsafe names, unrepresentable exports or conflicting actions.
pub fn mirror_def_with(
    table: &PeExportTable,
    options: &MirrorOptions,
    overrides: Option<&OverridePlan>,
    logs: Option<&LogPlan>,
) -> Result<String, ProxyError> {
    let library = module(&options.library)?;
    let backing = module(&options.backing)?;
    let mut out = format!("LIBRARY \"{library}\"\nEXPORTS\n");
    for entry in &table.entries {
        let override_symbol = overrides.and_then(|plan| plan.symbols().get(&entry.ordinal));
        let log_symbol = logs.and_then(|plan| plan.symbols().get(&entry.ordinal));
        if override_symbol.is_some() && log_symbol.is_some() {
            return Err(ProxyError(format!(
                "ordinal {} cannot be both overridden and logged",
                entry.ordinal
            )));
        }
        if let Some(symbol) = override_symbol.or(log_symbol) {
            if entry.names.is_empty() {
                out.push_str(&format!("    {symbol} @{} NONAME\n", entry.ordinal));
            } else {
                for name in &entry.names {
                    out.push_str(&format!(
                        "    {}={symbol} @{}\n",
                        atom(name)?,
                        entry.ordinal
                    ));
                }
            }
            continue;
        }
        let target = target_text(&entry.target, entry.ordinal, &backing)?;
        if entry.names.is_empty() {
            out.push_str(&format!(
                "    KOTAMA_ORDINAL_{}={target} @{} NONAME\n",
                entry.ordinal, entry.ordinal
            ));
        } else {
            for name in &entry.names {
                out.push_str(&format!(
                    "    {}={target} @{}\n",
                    atom(name)?,
                    entry.ordinal
                ));
            }
        }
    }
    Ok(out)
}

/// The export table a mirror built from this plan must declare.
///
/// An address export of the input becomes a forwarder to the backing's export
/// of the same ordinal; the input's own forwarders are kept as they were; an
/// override or a log stub is [`PeExportTarget::Address`] with the value 0. That
/// zero stands for *some address* and [`mirror_drift`] never compares it: where
/// the linker puts a stub is not the plan's to say. Names and ordinals are the
/// input's. `options.backing` is taken as given, so this is meaningful for a
/// plan [`mirror_def_with`] accepted.
#[must_use]
pub fn planned_table(
    table: &PeExportTable,
    options: &MirrorOptions,
    actions: ExportActions<'_>,
) -> PeExportTable {
    let entries = table
        .entries
        .iter()
        .map(|entry| {
            let replaced = actions
                .overrides
                .is_some_and(|plan| plan.symbols().contains_key(&entry.ordinal))
                || actions
                    .logs
                    .is_some_and(|plan| plan.symbols().contains_key(&entry.ordinal));
            let target = if replaced {
                PeExportTarget::Address(0)
            } else {
                match &entry.target {
                    PeExportTarget::Address(_) => PeExportTarget::Forward {
                        library: options.backing.as_bytes().to_vec(),
                        target: PeForwardTarget::Ordinal(entry.ordinal),
                    },
                    forwarder => forwarder.clone(),
                }
            };
            PeExport {
                ordinal: entry.ordinal,
                names: entry.names.clone(),
                target,
            }
        })
        .collect();
    PeExportTable {
        ordinal_base: table.ordinal_base,
        entries,
    }
}

/// One ordinal on which a built mirror is not the plan: what each side exports
/// there, or `None` where that side exports nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorDrift {
    /// The public ordinal.
    pub ordinal: u16,
    /// The plan's export, described; `None` when the plan has none here.
    pub planned: Option<String>,
    /// The built mirror's export, described; `None` when it has none here.
    pub built: Option<String>,
}

impl std::fmt::Display for MirrorDrift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ordinal {}: the plan has {}; the built mirror has {}",
            self.ordinal,
            side(&self.planned),
            side(&self.built)
        )
    }
}

fn side(text: &Option<String>) -> &str {
    text.as_deref().unwrap_or("nothing")
}

fn describe(entry: &PeExport) -> String {
    let names = if entry.names.is_empty() {
        "no name".to_string()
    } else {
        entry
            .names
            .iter()
            .map(|name| format!("`{}`", String::from_utf8_lossy(name.as_slice())))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let target = match &entry.target {
        PeExportTarget::Address(_) => "an address in the mirror".to_string(),
        PeExportTarget::Forward { library, target } => match target {
            PeForwardTarget::Name(name) => format!(
                "a forwarder to `{}.{}`",
                String::from_utf8_lossy(library.as_slice()),
                String::from_utf8_lossy(name.as_slice())
            ),
            PeForwardTarget::Ordinal(ordinal) => format!(
                "a forwarder to `{}#{ordinal}`",
                String::from_utf8_lossy(library.as_slice())
            ),
        },
    };
    format!("{names} → {target}")
}

/// Whether a built target is the planned one. Two addresses agree whatever
/// their values: an override's or a stub's is the linker's to choose.
fn same_target(planned: &PeExportTarget, built: &PeExportTarget) -> bool {
    match (planned, built) {
        (PeExportTarget::Address(_), PeExportTarget::Address(_)) => true,
        _ => planned == built,
    }
}

fn by_ordinal(table: &PeExportTable) -> BTreeMap<u16, &PeExport> {
    table
        .entries
        .iter()
        .map(|entry| (entry.ordinal, entry))
        .collect()
}

/// Every ordinal on which a built mirror's export table is not the plan's, in
/// ordinal order. The linker's exit status says it wrote a DLL; this says
/// whether the DLL is the mirror that was asked for.
#[must_use]
pub fn mirror_drift(planned: &PeExportTable, built: &PeExportTable) -> Vec<MirrorDrift> {
    let mut planned = by_ordinal(planned);
    let mut built = by_ordinal(built);
    let ordinals = planned
        .keys()
        .chain(built.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    ordinals
        .into_iter()
        .filter_map(|ordinal| {
            let plan = planned.remove(&ordinal);
            let actual = built.remove(&ordinal);
            match (plan, actual) {
                (Some(plan), Some(actual)) => {
                    let agrees =
                        plan.names == actual.names && same_target(&plan.target, &actual.target);
                    (!agrees).then(|| MirrorDrift {
                        ordinal,
                        planned: Some(describe(plan)),
                        built: Some(describe(actual)),
                    })
                }
                (Some(plan), None) => Some(MirrorDrift {
                    ordinal,
                    planned: Some(describe(plan)),
                    built: None,
                }),
                (None, Some(actual)) => Some(MirrorDrift {
                    ordinal,
                    planned: None,
                    built: Some(describe(actual)),
                }),
                (None, None) => None,
            }
        })
        .collect()
}

/// How many ordinals [`drift_report`] lists before it says how many more there are.
const DRIFT_LINES: usize = 8;

/// The drift as indented lines for an error: each ordinal on its own, and a
/// table that is wrong everywhere does not print all of it.
#[must_use]
pub fn drift_report(drift: &[MirrorDrift]) -> String {
    let mut lines = drift
        .iter()
        .take(DRIFT_LINES)
        .map(|entry| format!("  {entry}"))
        .collect::<Vec<_>>();
    let rest = drift.len().saturating_sub(DRIFT_LINES);
    if rest > 0 {
        lines.push(format!("  … and {rest} more"));
    }
    lines.join("\n")
}

/// Build the deterministic audit manifest for one input image.
#[must_use]
pub fn manifest(
    input_name: &str,
    input: &[u8],
    table: &PeExportTable,
    options: &MirrorOptions,
    built_dll: Option<&[u8]>,
) -> MirrorManifest {
    manifest_with(
        input_name,
        input,
        table,
        options,
        built_dll,
        ExportActions::default(),
        None,
    )
}

/// Build a manifest that also records override/log decisions and the hooks source.
#[must_use]
pub fn manifest_with(
    input_name: &str,
    input: &[u8],
    table: &PeExportTable,
    options: &MirrorOptions,
    built_dll: Option<&[u8]>,
    actions: ExportActions<'_>,
    hooks: Option<(&str, &[u8])>,
) -> MirrorManifest {
    let exports: Vec<MirrorExport> = table
        .entries
        .iter()
        .map(|entry| {
            let override_symbol = actions
                .overrides
                .and_then(|plan| plan.symbols().get(&entry.ordinal).cloned());
            let log_symbol = actions
                .logs
                .and_then(|plan| plan.symbols().get(&entry.ordinal).cloned());
            let (action, symbol) = if let Some(symbol) = override_symbol {
                ("override", Some(symbol))
            } else if let Some(symbol) = log_symbol {
                ("log", Some(symbol))
            } else {
                ("forward", None)
            };
            let forwarded_to = if symbol.is_some() {
                String::new()
            } else {
                target_text(&entry.target, entry.ordinal, &options.backing)
                    .unwrap_or_else(|error| format!("invalid: {error}"))
            };
            MirrorExport {
                ordinal: entry.ordinal,
                names: entry
                    .names
                    .iter()
                    .map(|name| match std::str::from_utf8(name) {
                        Ok(text) => text.to_string(),
                        Err(_) => format!(
                            "hex:{}",
                            name.iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>()
                        ),
                    })
                    .collect(),
                action,
                forwarded_to,
                symbol,
            }
        })
        .collect();
    MirrorManifest {
        input: input_name.to_string(),
        input_size: input.len() as u64,
        input_sha256: hex_digest(input),
        library: options.library.clone(),
        backing: options.backing.clone(),
        override_count: exports
            .iter()
            .filter(|export| export.action == "override")
            .count(),
        log_count: exports
            .iter()
            .filter(|export| export.action == "log")
            .count(),
        exports,
        hooks: hooks.map(|(source, bytes)| HookSource {
            source: source.to_string(),
            source_sha256: hex_digest(bytes),
        }),
        built_dll_sha256: built_dll.map(hex_digest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> PeExportTable {
        PeExportTable {
            ordinal_base: 5,
            entries: vec![
                PeExport {
                    ordinal: 5,
                    names: vec![b"Alpha".to_vec(), b"Alias".to_vec()],
                    target: PeExportTarget::Address(0x5000),
                },
                PeExport {
                    ordinal: 6,
                    names: vec![],
                    target: PeExportTarget::Address(0x6000),
                },
                PeExport {
                    ordinal: 7,
                    names: vec![b"Forwarded".to_vec()],
                    target: PeExportTarget::Forward {
                        library: b"OTHER".to_vec(),
                        target: PeForwardTarget::Name(b"Run".to_vec()),
                    },
                },
            ],
        }
    }

    #[test]
    fn definition_is_complete_and_deterministic() {
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        };
        let first = mirror_def(&table(), &options).unwrap();
        let second = mirror_def(&table(), &options).unwrap();
        assert_eq!(first, second);
        assert!(first.contains("Alpha=original_real.dll.#5 @5"));
        assert!(first.contains("Alias=original_real.dll.#5 @5"));
        assert!(first.contains("KOTAMA_ORDINAL_6=original_real.dll.#6 @6 NONAME"));
        assert!(first.contains("Forwarded=OTHER.Run @7"));
    }

    #[test]
    fn override_plan_maps_alias_groups_and_keeps_other_exports_forwarding() {
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        };
        let selection = OverrideSelection {
            names: vec!["Alpha".to_string()],
            ordinals: vec![6],
            ..OverrideSelection::default()
        };
        let plan = plan_overrides(&table(), &selection).unwrap();
        assert_eq!(
            plan.records()
                .iter()
                .map(|record| record.ordinal)
                .collect::<Vec<_>>(),
            vec![5, 6]
        );
        let definition = mirror_def_with(&table(), &options, Some(&plan), None).unwrap();
        assert!(definition.contains("Alpha=KOTAMA_OVERRIDE_5 @5"));
        assert!(definition.contains("Alias=KOTAMA_OVERRIDE_5 @5"));
        assert!(definition.contains("KOTAMA_OVERRIDE_6 @6 NONAME"));
        assert!(definition.contains("Forwarded=OTHER.Run @7"));
        let facts = manifest_with(
            "original.dll",
            b"input",
            &table(),
            &options,
            None,
            ExportActions {
                overrides: Some(&plan),
                logs: None,
            },
            Some(("hooks.c", b"int KOTAMA_OVERRIDE_5(void){return 0;}")),
        );
        assert_eq!(facts.exports[0].action, "override");
        assert_eq!(
            facts.exports[0].symbol.as_deref(),
            Some("KOTAMA_OVERRIDE_5")
        );
        assert_eq!(facts.hooks.as_ref().unwrap().source, "hooks.c");
        assert!(facts.exports[2].forwarded_to.contains("OTHER.Run"));
    }

    #[test]
    fn log_plan_supports_regex_deny_and_all() {
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        };
        let plan = plan_logs(
            &table(),
            &LogSelection {
                patterns: vec!["^(Alpha|Alias)$".to_string()],
                ..LogSelection::default()
            },
        )
        .unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan.records()[0].ordinal, 5);
        let definition = mirror_def_with(&table(), &options, None, Some(&plan)).unwrap();
        assert!(definition.contains("Alpha=KOTAMA_LOG_STUB_5 @5"));
        assert!(definition.contains("Alias=KOTAMA_LOG_STUB_5 @5"));
        assert!(definition.contains("KOTAMA_ORDINAL_6=original_real.dll.#6 @6 NONAME"));
        assert!(definition.contains("Forwarded=OTHER.Run @7"));

        let all_but_forwarded = plan_logs(
            &table(),
            &LogSelection {
                all: true,
                exclude_patterns: vec!["^Forward".to_string()],
                ..LogSelection::default()
            },
        )
        .unwrap();
        assert_eq!(
            all_but_forwarded
                .records()
                .iter()
                .map(|record| record.ordinal)
                .collect::<Vec<_>>(),
            vec![5, 6]
        );
        let facts = manifest_with(
            "original.dll",
            b"input",
            &table(),
            &options,
            None,
            ExportActions {
                overrides: None,
                logs: Some(&all_but_forwarded),
            },
            None,
        );
        assert_eq!(facts.exports[0].action, "log");
        assert_eq!(
            facts.exports[0].symbol.as_deref(),
            Some("KOTAMA_LOG_STUB_5")
        );
    }

    #[test]
    fn invalid_or_unmatched_log_selectors_are_reported() {
        assert!(plan_logs(
            &table(),
            &LogSelection {
                patterns: vec!["(".to_string()],
                ..LogSelection::default()
            }
        )
        .is_err());
        let plan = plan_logs(
            &table(),
            &LogSelection {
                patterns: vec!["^zzz$".to_string()],
                ..LogSelection::default()
            },
        )
        .unwrap();
        assert!(plan.is_empty());
        assert_eq!(plan.warnings().len(), 1);
    }

    #[test]
    fn unknown_override_names_are_errors() {
        let selection = OverrideSelection {
            names: vec!["Missing".to_string()],
            ..OverrideSelection::default()
        };
        assert!(plan_overrides(&table(), &selection).is_err());
    }

    #[test]
    fn rejects_module_path_injection() {
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "../original.dll".to_string(),
        };
        assert!(mirror_def(&table(), &options).is_err());
    }

    fn options() -> MirrorOptions {
        MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        }
    }

    fn entry(ordinal: u16, names: &[&[u8]], target: PeExportTarget) -> PeExport {
        PeExport {
            ordinal,
            names: names.iter().map(|name| name.to_vec()).collect(),
            target,
        }
    }

    fn forwarder(library: &[u8], target: PeForwardTarget) -> PeExportTarget {
        PeExportTarget::Forward {
            library: library.to_vec(),
            target,
        }
    }

    fn tables(entries: &[PeExport]) -> PeExportTable {
        PeExportTable {
            ordinal_base: 5,
            entries: entries.to_vec(),
        }
    }

    fn drift(ordinal: u16, planned: Option<&str>, built: Option<&str>) -> MirrorDrift {
        MirrorDrift {
            ordinal,
            planned: planned.map(str::to_string),
            built: built.map(str::to_string),
        }
    }

    /// The plan read as a table: an address export of the input forwards to the
    /// backing's ordinal, the input's own forwarder is kept as it was, and an
    /// override or a log stub is an address.
    ///
    /// mutate: input-address-kept (an address export left as an address makes
    /// every real mirror, which forwards it, look wrong); override-forwarded
    /// (an override left forwarding makes a mirror that implements it look wrong).
    #[test]
    fn planned_table_is_the_plan_read_as_a_table() {
        let plain = planned_table(&table(), &options(), ExportActions::default());
        let target = |planned: &PeExportTable, ordinal: u16| {
            planned
                .entries
                .iter()
                .find(|entry| entry.ordinal == ordinal)
                .unwrap()
                .target
                .clone()
        };
        assert_eq!(
            target(&plain, 5),
            forwarder(b"original_real.dll", PeForwardTarget::Ordinal(5))
        );
        assert_eq!(
            target(&plain, 6),
            forwarder(b"original_real.dll", PeForwardTarget::Ordinal(6))
        );
        assert_eq!(target(&plain, 7), table().entries[2].target);

        let overrides = plan_overrides(
            &table(),
            &OverrideSelection {
                names: vec!["Alpha".to_string()],
                ..OverrideSelection::default()
            },
        )
        .unwrap();
        let logs = plan_logs(
            &table(),
            &LogSelection {
                ordinals: vec![6],
                ..LogSelection::default()
            },
        )
        .unwrap();
        let acted = planned_table(
            &table(),
            &options(),
            ExportActions {
                overrides: Some(&overrides),
                logs: Some(&logs),
            },
        );
        assert_eq!(acted.ordinal_base, 5);
        assert_eq!(target(&acted, 5), PeExportTarget::Address(0));
        assert_eq!(target(&acted, 6), PeExportTarget::Address(0));
        assert_eq!(target(&acted, 7), table().entries[2].target);
        assert_eq!(acted.entries[0].names, table().entries[0].names);
    }

    /// A mirror that declares what the plan says has no drift, whatever addresses
    /// the linker gave its override and its stub.
    #[test]
    fn mirror_drift_is_empty_when_the_built_table_is_the_plan() {
        let planned = tables(&[
            entry(5, &[b"Alpha"], PeExportTarget::Address(0)),
            entry(
                8,
                &[b"Forwarded"],
                forwarder(b"kernel32", PeForwardTarget::Name(b"Sleep".to_vec())),
            ),
        ]);
        let built = tables(&[
            entry(5, &[b"Alpha"], PeExportTarget::Address(0x1800)),
            entry(
                8,
                &[b"Forwarded"],
                forwarder(b"kernel32", PeForwardTarget::Name(b"Sleep".to_vec())),
            ),
        ]);
        assert!(mirror_drift(&planned, &built).is_empty());
    }

    /// The shape zig 0.14.0's linker writes for an x86 `.def` forwarder: the
    /// cdecl underscore goes on the whole string, naming a DLL the plan never
    /// did. It must not pass for the planned forwarder.
    ///
    /// mutate: forwarder-library-ignored (comparing only the target lets
    /// `_kernel32.Sleep` pass as `kernel32.Sleep`).
    #[test]
    fn mirror_drift_names_a_forwarder_the_linker_rewrote() {
        let planned = tables(&[entry(
            8,
            &[b"Forwarded"],
            forwarder(b"kernel32", PeForwardTarget::Name(b"Sleep".to_vec())),
        )]);
        let built = tables(&[entry(
            8,
            &[b"Forwarded"],
            forwarder(b"_kernel32", PeForwardTarget::Name(b"Sleep".to_vec())),
        )]);
        assert_eq!(
            mirror_drift(&planned, &built),
            vec![drift(
                8,
                Some("`Forwarded` → a forwarder to `kernel32.Sleep`"),
                Some("`Forwarded` → a forwarder to `_kernel32.Sleep`"),
            )]
        );
    }

    /// Every other way a table can differ, each on its own ordinal: a name the
    /// mirror dropped, a name it gave a NONAME export, a forwarder it made an
    /// address and an address it made a forwarder, an ordinal forwarder it made
    /// one by name, an export it dropped and one it added.
    ///
    /// mutate: names-ignored (an export with the right target passes under any
    /// names); target-kind-ignored (an address passes for a forwarder, and a
    /// forwarder for an address).
    #[test]
    fn mirror_drift_reports_each_difference_on_its_own_ordinal() {
        let planned = tables(&[
            entry(5, &[b"Alpha", b"Alias"], PeExportTarget::Address(0)),
            entry(6, &[], PeExportTarget::Address(0)),
            entry(
                7,
                &[],
                forwarder(b"original.dll", PeForwardTarget::Ordinal(7)),
            ),
            entry(
                8,
                &[b"Forwarded"],
                forwarder(b"kernel32", PeForwardTarget::Name(b"Sleep".to_vec())),
            ),
            entry(
                9,
                &[b"Other"],
                forwarder(b"back.dll", PeForwardTarget::Ordinal(9)),
            ),
            entry(10, &[b"Gone"], PeExportTarget::Address(0)),
            entry(12, &[b"Stub"], PeExportTarget::Address(0)),
        ]);
        let built = tables(&[
            entry(5, &[b"Alpha"], PeExportTarget::Address(0x1000)),
            entry(6, &[], PeExportTarget::Address(0x1010)),
            entry(
                7,
                &[b"Plain"],
                forwarder(b"original.dll", PeForwardTarget::Ordinal(7)),
            ),
            entry(8, &[b"Forwarded"], PeExportTarget::Address(0x1020)),
            entry(
                9,
                &[b"Other"],
                forwarder(b"back.dll", PeForwardTarget::Name(b"9".to_vec())),
            ),
            entry(11, &[b"Stray"], PeExportTarget::Address(0x1040)),
            entry(
                12,
                &[b"Stub"],
                forwarder(b"back.dll", PeForwardTarget::Ordinal(12)),
            ),
        ]);
        assert_eq!(
            mirror_drift(&planned, &built),
            vec![
                drift(
                    5,
                    Some("`Alpha`, `Alias` → an address in the mirror"),
                    Some("`Alpha` → an address in the mirror"),
                ),
                drift(
                    7,
                    Some("no name → a forwarder to `original.dll#7`"),
                    Some("`Plain` → a forwarder to `original.dll#7`"),
                ),
                drift(
                    8,
                    Some("`Forwarded` → a forwarder to `kernel32.Sleep`"),
                    Some("`Forwarded` → an address in the mirror"),
                ),
                drift(
                    9,
                    Some("`Other` → a forwarder to `back.dll#9`"),
                    Some("`Other` → a forwarder to `back.dll.9`"),
                ),
                drift(10, Some("`Gone` → an address in the mirror"), None),
                drift(11, None, Some("`Stray` → an address in the mirror")),
                drift(
                    12,
                    Some("`Stub` → an address in the mirror"),
                    Some("`Stub` → a forwarder to `back.dll#12`"),
                ),
            ]
        );
    }

    /// The report is indented lines with both sides of each ordinal, and a
    /// table that is wrong everywhere does not print all of it.
    #[test]
    fn drift_report_stops_at_eight_lines() {
        let one = drift(
            8,
            Some("`Forwarded` → a forwarder to `kernel32.Sleep`"),
            None,
        );
        assert_eq!(
            one.to_string(),
            "ordinal 8: the plan has `Forwarded` → a forwarder to `kernel32.Sleep`; \
             the built mirror has nothing"
        );
        let many = (0..10)
            .map(|ordinal| drift(ordinal, Some("`Gone` → an address in the mirror"), None))
            .collect::<Vec<_>>();
        let report = drift_report(&many);
        let lines = report.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 9);
        assert!(lines[..8].iter().all(|line| line.starts_with("  ordinal ")));
        assert_eq!(lines[8], "  … and 2 more");
        assert_eq!(drift_report(&[]), "");
    }
}
