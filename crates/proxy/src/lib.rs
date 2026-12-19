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
/// Unknown exact selectors are errors. Every name on a selected ordinal names the
/// same group and yields one generated symbol, so a user C file can implement it
/// without guessing decorated-name rules. Rendering such a plan for an alias
/// group is refused by [`mirror_def_with`], because a `.def` cannot express one
/// ordinal with two names.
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

/// Module-definition directive names as lld matches them: an export whose name
/// is one of these is read as a directive unless it is quoted. The set is lld's
/// and case-sensitive, so `Data` needs no quoting while `DATA` does. Measured on
/// both `x86_64-windows-gnu` and `x86-windows-gnu` with zig 0.17.1: all twelve
/// are refused unquoted (`unknown directive: DATA`) and accepted quoted.
const DEF_DIRECTIVES: [&str; 12] = [
    "BASE",
    "CONSTANT",
    "DATA",
    "EXPORTAS",
    "EXPORTS",
    "HEAPSIZE",
    "LIBRARY",
    "NAME",
    "NONAME",
    "PRIVATE",
    "STACKSIZE",
    "VERSION",
];

fn representable(bytes: &[u8]) -> Result<&str, ProxyError> {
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
    std::str::from_utf8(bytes).map_err(|error| ProxyError(error.to_string()))
}

/// An export name, in the one position where a quoted name is read back as
/// itself: lld keeps it verbatim in the export directory.
///
/// A name that is also an lld directive is quoted, because unquoted `DATA=...`
/// is read as the `DATA` directive and the link stops with `unknown directive`.
fn atom(bytes: &[u8]) -> Result<String, ProxyError> {
    let text = representable(bytes)?;
    let safe = text
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "_@?$#.-".contains(ch));
    if safe && !DEF_DIRECTIVES.contains(&text) {
        Ok(text.to_string())
    } else {
        Ok(format!("\"{text}\""))
    }
}

/// A forwarder target name or library, where a quoted name is **not** read back
/// as itself: `other."DATA"` links, and the forwarder string lld stores is the
/// literal `other."DATA"`, naming a module and export nobody has.
///
/// So this position refuses what [`atom`] could have quoted. A refusal here is
/// the honest outcome: the alternative is a `.def` whose forwarder is silently
/// not the input's, which `--build` catches only after a wasted link and which
/// a plain run would exit 0 on.
fn forward_atom(bytes: &[u8]) -> Result<String, ProxyError> {
    let text = representable(bytes)?;
    let safe = text
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "_@?$#.-".contains(ch));
    if safe {
        Ok(text.to_string())
    } else {
        Err(ProxyError(format!(
            "module or export name in a forwarder cannot be written in a .def file: {text:?}"
        )))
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
        PeExportTarget::Address(_) => {
            // The same check the mirror's own `EXPORTS` lines apply: a backing that
            // cannot be written bare is invalid here too, so a manifest describing an
            // unmatchable input says `invalid: …` instead of printing a forwarder lld
            // would refuse.
            let backing = forward_atom(backing.as_bytes())?;
            Ok(format!("{backing}.#{ordinal}"))
        }
        PeExportTarget::Forward { library, target } => {
            let library = forward_atom(library)?;
            match target {
                PeForwardTarget::Name(name) => Ok(format!("{library}.{}", forward_atom(name)?)),
                PeForwardTarget::Ordinal(target) => Ok(format!("{library}.#{target}")),
            }
        }
    }
}

/// The export groups a `.def` cannot express: one ordinal with more than one
/// name, an alias group.
///
/// lld refuses a second name on one ordinal (`duplicate export ordinal`), and if
/// the second line drops the ordinal, lld gives the alias its own instead —
/// measured on both Windows GNU targets with zig 0.17.1, where `Alias=Alpha`
/// moved from ordinal 5 to 6 while the command still exited 0. `.def` has no
/// way to say "two names, one ordinal" for a forwarder, so the mirror would not
/// be the plan's; the error names the ordinal and its names, because the
/// linker's own `duplicate export ordinal: Alias` never says which export group
/// of the input it came from.
fn refuse_alias_groups(table: &PeExportTable) -> Result<(), ProxyError> {
    let Some(entry) = table.entries.iter().find(|entry| entry.names.len() > 1) else {
        return Ok(());
    };
    let names = entry
        .names
        .iter()
        .map(|name| match std::str::from_utf8(name) {
            Ok(text) => format!("`{text}`"),
            Err(_) => format!(
                "`hex:{}`",
                name.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(ProxyError(format!(
        "ordinal {} has {} export names ({names}); one ordinal carrying more than one name \
         cannot be written in a .def file, so the mirror could not be the plan's",
        entry.ordinal,
        entry.names.len()
    )))
}

/// Render a buildable module-definition file that forwards every export.
///
/// Address exports use ordinal forwarding, which keeps NONAME entries without
/// relying on RVAs; original forwarders are reproduced verbatim. An input with
/// an alias group is refused (see [`refuse_alias_groups`]).
///
/// # Errors
/// Returns an error for unsafe module names, unrepresentable export names, and
/// alias groups.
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
    // The library name is quoted in the LIBRARY line and may contain spaces; the
    // backing is written bare in every forwarder, so it goes through the same
    // check as a forwarder's library. Without this a backing like `my lib.dll`
    // is written unquoted and lld reads the rest of the line as extra symbols.
    forward_atom(backing.as_bytes())?;
    refuse_alias_groups(table)?;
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

    /// An export table a `.def` can express: one name per ordinal, plus one
    /// NONAME ordinal and one forwarder.
    fn table() -> PeExportTable {
        PeExportTable {
            ordinal_base: 5,
            entries: vec![
                PeExport {
                    ordinal: 5,
                    names: vec![b"Alpha".to_vec()],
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

    /// The same table with an alias group on ordinal 5: `Alpha` and `Alias` share
    /// one ordinal, which a `.def` cannot state for a forwarder.
    fn alias_table() -> PeExportTable {
        let mut table = table();
        table.entries[0].names = vec![b"Alpha".to_vec(), b"Alias".to_vec()];
        table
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
        assert!(first.contains("KOTAMA_ORDINAL_6=original_real.dll.#6 @6 NONAME"));
        assert!(first.contains("Forwarded=OTHER.Run @7"));
    }

    /// The alias group does not have to sit on the first ordinal: the scan looks at
    /// every entry, so a group on a later ordinal is refused with its own ordinal.
    ///
    /// mutate: M3 first-entry-only (a scan that inspects only the first entry still
    /// passes every alias test when the only fixture puts the group at index 0).
    #[test]
    fn an_alias_group_on_a_later_ordinal_is_refused_too() {
        let late = tables(&[
            entry(5, &[b"Plain"], PeExportTarget::Address(0x1000)),
            entry(6, &[b"Alpha", b"Alias"], PeExportTarget::Address(0x1010)),
            entry(7, &[b"Tail"], PeExportTarget::Address(0x1020)),
        ]);
        let error = mirror_def(&late, &options()).unwrap_err().to_string();
        assert!(
            error.contains("ordinal 6 has 2 export names (`Alpha`, `Alias`)"),
            "unexpected error: {error}"
        );
        // And a table whose only multi-name group is on the last ordinal.
        let last = tables(&[
            entry(5, &[b"Plain"], PeExportTarget::Address(0x1000)),
            entry(6, &[b"Tail", b"Other"], PeExportTarget::Address(0x1010)),
        ]);
        let error = mirror_def(&last, &options()).unwrap_err().to_string();
        assert!(
            error.contains("ordinal 6 has 2 export names (`Tail`, `Other`)"),
            "unexpected error: {error}"
        );
    }

    /// An alias group is refused with the ordinal and its names, never rendered
    /// into a `.def` whose second name would silently move to its own ordinal.
    ///
    /// mutate: M1 alias-groups-allowed (dropping the refusal lets `mirror_def` return
    /// a definition with two names on ordinal 5, which is the shape lld rejects);
    /// M2 (message loses ordinal and names); M15 (says `two` for three);
    /// M16 (lists only the first name).
    #[test]
    fn an_alias_group_is_refused_naming_the_ordinal_and_its_names() {
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        };
        let error = mirror_def(&alias_table(), &options)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("ordinal 5 has 2 export names (`Alpha`, `Alias`)"),
            "unexpected error: {error}"
        );
        assert!(
            error.contains("cannot be written in a .def file"),
            "the error must say why: {error}"
        );

        // Three names on one ordinal name all three and say how many, so the
        // message stays true when a group is larger than the one it was written for.
        let mut three = table();
        three.entries[0].names = vec![b"Alpha".to_vec(), b"Alias".to_vec(), b"A3".to_vec()];
        let error = mirror_def(&three, &options).unwrap_err().to_string();
        assert!(
            error.contains("ordinal 5 has 3 export names (`Alpha`, `Alias`, `A3`)"),
            "unexpected error: {error}"
        );
        // The sentence stays true for a group larger than two.
        assert!(
            error.contains("more than one name"),
            "a three-name group must not be described as two: {error}"
        );
    }

    /// An override selects its ordinal, and every other export keeps forwarding.
    /// The alias-group half of this plan is checked separately: a plan can name
    /// an alias group, but rendering it is refused (a `.def` cannot state it).
    #[test]
    fn override_plan_maps_ordinals_and_keeps_other_exports_forwarding() {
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
        assert!(definition.contains("KOTAMA_OVERRIDE_6 @6 NONAME"));
        assert!(definition.contains("Forwarded=OTHER.Run @7"));
        // An alias group is still refused when the plan overrides it: the group
        // itself cannot be written, however its one ordinal is rendered.
        let alias = plan_overrides(
            &alias_table(),
            &OverrideSelection {
                names: vec!["Alpha".to_string()],
                ..OverrideSelection::default()
            },
        )
        .unwrap();
        assert_eq!(
            alias.records()[0].names,
            vec!["Alpha".to_string(), "Alias".to_string()]
        );
        assert!(mirror_def_with(&alias_table(), &options, Some(&alias), None).is_err());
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
                patterns: vec!["^Alpha$".to_string()],
                ..LogSelection::default()
            },
        )
        .unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan.records()[0].ordinal, 5);
        let definition = mirror_def_with(&table(), &options, None, Some(&plan)).unwrap();
        assert!(definition.contains("Alpha=KOTAMA_LOG_STUB_5 @5"));
        assert!(definition.contains("KOTAMA_ORDINAL_6=original_real.dll.#6 @6 NONAME"));
        assert!(definition.contains("Forwarded=OTHER.Run @7"));
        // A log plan whose ordinal carries an alias group is refused when rendered,
        // even though the selector matched the group by name.
        let alias_plan = plan_logs(
            &alias_table(),
            &LogSelection {
                names: vec!["Alias".to_string()],
                ..LogSelection::default()
            },
        )
        .unwrap();
        assert_eq!(alias_plan.records()[0].ordinal, 5);
        assert!(mirror_def_with(&alias_table(), &options, None, Some(&alias_plan)).is_err());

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

    /// A name that is also an lld directive is quoted so the `.def` reads it as a
    /// name, and a name that only differs in case is left bare: lld's directive
    /// set is case-sensitive. The keyword set is the one measured against zig
    /// 0.17.1 on both Windows GNU targets.
    ///
    /// mutate: M4 directive-quoted-as-bare (dropping the keyword check leaves `DATA`
    /// bare and lld stops at `unknown directive: DATA`); M5 every-name-quoted
    /// (quoting every name would also quote `Alpha`); M6 case-insensitive (quotes
    /// `data`, which needs no quoting).
    #[test]
    fn a_directive_keyword_export_name_is_quoted_and_case_differing_ones_are_not() {
        for keyword in [
            "BASE",
            "CONSTANT",
            "DATA",
            "EXPORTAS",
            "EXPORTS",
            "HEAPSIZE",
            "LIBRARY",
            "NAME",
            "NONAME",
            "PRIVATE",
            "STACKSIZE",
            "VERSION",
        ] {
            assert_eq!(
                atom(keyword.as_bytes()).unwrap(),
                format!("\"{keyword}\""),
                "{keyword} is a directive and must be quoted"
            );
        }
        // Case-differing and ordinary names stay bare, so the .def is unchanged
        // for every export that already worked.
        for bare in [
            "Alpha",
            "data",
            "Data",
            "Version",
            "plain_name",
            "a.b",
            "a-b",
        ] {
            assert_eq!(
                atom(bare.as_bytes()).unwrap(),
                bare,
                "{bare} needs no quoting"
            );
        }
        // A name with a space is quoted in the export position; the same name in a
        // forwarder target position is refused, because there a quote is literal.
        assert_eq!(atom(b"has space").unwrap(), "\"has space\"");
        let name_error = forward_atom(b"has space").unwrap_err().to_string();
        assert!(
            name_error.contains("cannot be written in a .def file"),
            "unexpected error: {name_error}"
        );
        // A directive keyword is fine in a forwarder position unquoted: lld reads
        // the name after the dot as a symbol name, not as a directive.
        assert_eq!(forward_atom(b"DATA").unwrap(), "DATA");
    }

    /// The shared input gate refuses what no `.def` can hold: an empty name, a
    /// control character, a non-ASCII byte, a quote, a backslash. Each is refused
    /// in both positions, and the error names the offending bytes.
    ///
    /// mutate: M10-M14 gate-loosened (letting any one of these through writes a `.def` lld
    /// misreads, or a forwarder string that is not the input's).
    #[test]
    fn names_a_def_cannot_hold_are_refused_in_both_positions() {
        for bad in [
            b"".as_slice(),
            b"a\x01b".as_slice(),
            b"caf\xc3\xa9".as_slice(),
            b"a\"b".as_slice(),
            b"a\\b".as_slice(),
        ] {
            let error = atom(bad).unwrap_err().to_string();
            assert!(
                error.contains("cannot be represented safely in a .def file"),
                "atom({bad:?}): {error}"
            );
            let error = forward_atom(bad).unwrap_err().to_string();
            assert!(
                error.contains("cannot be represented safely in a .def file"),
                "forward_atom({bad:?}): {error}"
            );
        }
        // An empty name's error prints no bytes rather than panicking.
        assert_eq!(
            atom(b"").unwrap_err().to_string(),
            "name cannot be represented safely in a .def file: "
        );
    }

    /// A forwarder whose library or target cannot be written bare is refused, not
    /// quoted: in the target position lld stores the quotes literally, so a
    /// quoted name would link and forward to a module nobody has. Measured with
    /// zig 0.17.1: `other."has space"` links and the export table holds
    /// `other."has space"` as the forwarder string.
    ///
    /// mutate: M7 forwarder-quoted (routing the target position through `atom` lets
    /// the render succeed, and the built mirror forwards somewhere else).
    #[test]
    fn a_forwarder_that_cannot_be_written_bare_is_refused() {
        let spaced_library = tables(&[entry(
            5,
            &[b"Forwarded"],
            forwarder(b"my lib", PeForwardTarget::Ordinal(5)),
        )]);
        let spaced_target = tables(&[entry(
            5,
            &[b"Forwarded"],
            forwarder(b"OTHER", PeForwardTarget::Name(b"has space".to_vec())),
        )]);
        for table in [spaced_library, spaced_target] {
            let error = mirror_def(&table, &options()).unwrap_err().to_string();
            assert!(
                error.contains("cannot be written in a .def file"),
                "unexpected error: {error}"
            );
        }
        // A directive keyword is fine in the target position, and stays bare.
        let keyword_target = tables(&[entry(
            5,
            &[b"Forwarded"],
            forwarder(b"OTHER", PeForwardTarget::Name(b"DATA".to_vec())),
        )]);
        assert!(mirror_def(&keyword_target, &options())
            .unwrap()
            .contains("Forwarded=OTHER.DATA @5"));
    }

    /// `proxy inspect` describes an input it cannot mirror. A forwarder whose module
    /// name cannot be written bare is one: the manifest's `forwarded_to` says so
    /// instead of printing a quoted string a reader would take for the plan. (The
    /// fallback already existed for names with quotes or control characters; before
    /// this change a name with a space reached it too and showed `\"my lib\".Foo`,
    /// which is not what lld would store.)
    ///
    /// mutate: M9 inspect-lies (returning the quoted rendering for an unrepresentable
    /// forwarder puts `\"my lib\".Foo` back in the field).
    #[test]
    fn the_manifest_says_an_unrepresentable_forwarder_is_invalid() {
        let table = tables(&[entry(
            5,
            &[b"W"],
            forwarder(b"my lib", PeForwardTarget::Name(b"Foo".to_vec())),
        )]);
        let facts = manifest("input.dll", b"input", &table, &options(), None);
        assert!(
            facts.exports[0].forwarded_to.starts_with("invalid: "),
            "unexpected field: {}",
            facts.exports[0].forwarded_to
        );
        assert!(
            facts.exports[0]
                .forwarded_to
                .contains("cannot be written in a .def file"),
            "the field must say why: {}",
            facts.exports[0].forwarded_to
        );
    }

    /// The backing is checked first, before the table is scanned for anything else:
    /// a mirror with both an unrepresentable backing and an alias group names the
    /// backing, which is the caller's own argument and the thing to fix first.
    /// `target_text` would still refuse the backing later, entry by entry — but by
    /// then the alias group would already have been reported instead.
    ///
    /// mutate: M8 backing-check-removed (the alias group is reported and the backing
    /// is never named).
    #[test]
    fn the_backing_is_reported_before_the_table_is_scanned() {
        let table = tables(&[entry(
            5,
            &[b"Alpha", b"Alias"],
            PeExportTarget::Address(0x1000),
        )]);
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "my lib.dll".to_string(),
        };
        let error = mirror_def(&table, &options).unwrap_err().to_string();
        assert!(
            error.contains("\"my lib.dll\""),
            "the backing must be the name reported: {error}"
        );
    }
    /// The manifest's `forwarded_to` refuses an unrepresentable backing by itself,
    /// without leaning on `mirror_def_with`'s own check: `manifest` can be called
    /// on its own (`proxy inspect`), so this path has to stand on its own.
    ///
    /// mutate: M9 manifest-backing-unchecked (dropping the check in `target_text`
    /// prints `my lib.dll.#5`, a forwarder lld would refuse).
    #[test]
    fn the_manifest_refuses_a_backing_it_cannot_write_on_its_own() {
        let table = tables(&[entry(5, &[b"Alpha"], PeExportTarget::Address(0x1000))]);
        let options = MirrorOptions {
            library: "mirror.dll".to_string(),
            backing: "my lib.dll".to_string(),
        };
        let facts = manifest("input.dll", b"input", &table, &options, None);
        assert!(
            facts.exports[0].forwarded_to.starts_with("invalid: "),
            "unexpected field: {}",
            facts.exports[0].forwarded_to
        );
        // A forwarder export in the same table is described by its own target,
        // which is writable, and so is not affected by the backing.
        let mixed = tables(&[
            entry(5, &[b"Alpha"], PeExportTarget::Address(0x1000)),
            entry(
                6,
                &[b"Fwd"],
                forwarder(b"OTHER", PeForwardTarget::Ordinal(9)),
            ),
        ]);
        let facts = manifest("input.dll", b"input", &mixed, &options, None);
        assert_eq!(facts.exports[1].forwarded_to, "OTHER.#9");
    }

    /// A backing name that cannot be written bare is refused for the same reason a
    /// forwarder's library is: it goes into every forwarder unquoted. The mirror's
    /// own library name is exempt — it is written inside quotes.
    ///
    /// mutate: M8 backing-unchecked (dropping the check emits `Alpha=my lib.dll.#5 @5`,
    /// which lld reads as `undefined symbol: my` plus `lib.dll.#5`).
    #[test]
    fn a_backing_name_that_cannot_be_written_bare_is_refused() {
        let table = tables(&[entry(5, &[b"Alpha"], PeExportTarget::Address(0x1000))]);
        let options = MirrorOptions {
            library: "my mirror.dll".to_string(),
            backing: "my lib.dll".to_string(),
        };
        let error = mirror_def(&table, &options).unwrap_err().to_string();
        assert!(
            error.contains("cannot be written in a .def file"),
            "unexpected error: {error}"
        );
        // The same table with a bare-writable backing renders, and the library name
        // keeps its space because the LIBRARY line quotes it.
        let ok = MirrorOptions {
            library: "my mirror.dll".to_string(),
            backing: "original_real.dll".to_string(),
        };
        let definition = mirror_def(&table, &ok).unwrap();
        assert!(definition.contains("LIBRARY \"my mirror.dll\""));
        assert!(definition.contains("    Alpha=original_real.dll.#5 @5\n"));
    }

    /// The rendered `.def` quotes a directive keyword in the export-name column
    /// and keeps every other line identical, so the shape of the file is one rule.
    #[test]
    fn a_directive_keyword_is_quoted_in_the_rendered_definition() {
        let table = tables(&[
            entry(5, &[b"Alpha"], PeExportTarget::Address(0x1000)),
            entry(6, &[b"DATA"], PeExportTarget::Address(0x1010)),
            entry(7, &[b"data"], PeExportTarget::Address(0x1020)),
        ]);
        let definition = mirror_def(&table, &options()).unwrap();
        assert!(definition.contains("    Alpha=original_real.dll.#5 @5\n"));
        assert!(definition.contains("    \"DATA\"=original_real.dll.#6 @6\n"));
        assert!(definition.contains("    data=original_real.dll.#7 @7\n"));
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
