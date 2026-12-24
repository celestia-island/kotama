//! Where one piece of evidence came from.
//!
//! Discovery keeps only the set of rules that point at an entry; which call
//! instruction, which pointer slot or which table entry did the pointing is
//! dropped on the way. This module answers that second question for one
//! target: it re-runs the one rule asked for and keeps the sites that resolve
//! to the target, instead of the targets they resolve to.
//!
//! Everything here is read-only and deterministic: the same image and the same
//! question give the same answer twice.

use crate::{
    direct_near_target, has_code_boundary_before, in_exec_range, is_frame_relative_start,
    looks_like_function_start, pe_image_base, ViewAdapter,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};
use kotama::{AddressSpace, Evidence};
use kotama_image::{Arch, LoadedModule, SymbolInfo};

/// What kind of thing the site is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OriginKind {
    /// A direct `call` instruction whose target is the entry.
    Call,
    /// A pointer slot in a non-executable section holding the entry's address.
    PointerSlot,
    /// An instruction carrying the entry's address as an immediate.
    Immediate,
    /// A table entry (symbol table, unwind info, exception directory) naming the entry.
    TableEntry,
    /// The image's own entry point.
    ImageEntry,
}

impl OriginKind {
    /// The short name the wire uses.
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::PointerSlot => "pointer_slot",
            Self::Immediate => "immediate",
            Self::TableEntry => "table_entry",
            Self::ImageEntry => "image_entry",
        }
    }
}

/// One place a rule pointed at the entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EvidenceOrigin {
    /// The rule, as the function table names it.
    pub rule: Evidence,
    /// What the site is.
    pub kind: OriginKind,
    /// The site's RVA: the instruction, the slot, the table entry's value, or the entry itself.
    pub site: u64,
    /// The length the table entry claims for the entry (0 when the rule claims none).
    pub length: u64,
    /// The symbol name the table entry carries, when it carries one.
    pub name: Option<String>,
}

/// Why a rule has no origin here.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OriginError {
    /// The architecture has no x86 decoder and the rule is a reference rule.
    Unsupported,
    /// The rule is not one discovery ever adds.
    UnknownRule,
    /// The rule is a reference rule and no site in the image resolves to the target.
    NotFound,
    /// The rule is real but its origin is not answered here (the prologue rule
    /// names a shape, not a site; the exception-directory rules need data
    /// directories the view does not carry).
    NotAnswered,
}

impl std::fmt::Display for OriginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("no decoder for this architecture"),
            Self::UnknownRule => f.write_str("not a rule discovery uses"),
            Self::NotFound => f.write_str("no such evidence for that address"),
            Self::NotAnswered => f.write_str("this rule has no origin here"),
        }
    }
}

impl std::error::Error for OriginError {}

/// The rules that are a table entry (or the image entry) rather than a reference
/// found by scanning code and data.
fn table_rule(rule: Evidence) -> Option<(OriginKind, &'static str)> {
    match rule {
        Evidence::Symtab => Some((OriginKind::TableEntry, "symtab")),
        Evidence::Dynsym => Some((OriginKind::TableEntry, "dynsym")),
        Evidence::Dwarf | Evidence::Pdb => Some((OriginKind::TableEntry, "debug")),
        Evidence::EhFrame => Some((OriginKind::TableEntry, "eh_frame")),
        Evidence::Pdata | Evidence::UnwindInfo => Some((OriginKind::TableEntry, "unwind")),
        Evidence::FunctionStarts => Some((OriginKind::TableEntry, "function_starts")),
        Evidence::TlsCallback => Some((OriginKind::TableEntry, "tls")),
        Evidence::Entry => Some((OriginKind::ImageEntry, "image_entry")),
        _ => None,
    }
}

/// Where `rule` pointed at `target`, for a module behind a [`ScanView`](crate::ScanView).
///
/// The table rules are answered from the view's tables (live images have none,
/// so those answer `NotFound` there); the reference rules - `call`, `pointer`,
/// `immediate`, `prologue` - re-run the one rule and keep the sites that
/// resolve to `target`. Nothing is written and nothing is cached.
///
/// # Errors
/// `Unsupported` for a reference rule on an architecture with no x86 decoder;
/// `UnknownRule` for a rule discovery never adds; `NotFound` when the rule
/// has nothing that points at the target.
pub fn origin_with(
    view: &crate::ScanView<'_>,
    space: &dyn AddressSpace,
    target: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, OriginError> {
    if let Some((kind, _)) = table_rule(rule) {
        let tables: [&[SymbolInfo]; 4] = [
            view.symbols,
            view.dynamic_symbols,
            view.debug_functions,
            view.eh_frame_functions,
        ];
        let pick = match rule {
            Evidence::Symtab => Some(0),
            Evidence::Dynsym => Some(1),
            Evidence::Dwarf | Evidence::Pdb => Some(2),
            Evidence::EhFrame => Some(3),
            _ => None,
        };
        let found = pick
            .map(|index| tables[index])
            .and_then(|table| table.iter().find(|symbol| symbol.rva == target));
        if rule == Evidence::Entry {
            return if view.entry_rva == Some(target) {
                Ok(vec![EvidenceOrigin {
                    rule,
                    kind,
                    site: target,
                    length: 0,
                    name: None,
                }])
            } else {
                Err(OriginError::NotFound)
            };
        }
        // `pdata` / `unwind` / `function_starts` / `tls` come from data
        // directories the view does not carry: answered by discovery, not here.
        if matches!(
            rule,
            Evidence::Pdata
                | Evidence::UnwindInfo
                | Evidence::FunctionStarts
                | Evidence::TlsCallback
        ) {
            return Err(OriginError::NotAnswered);
        }
        return match found {
            Some(symbol) => Ok(vec![EvidenceOrigin {
                rule,
                kind,
                site: symbol.rva,
                length: symbol.size,
                name: (!symbol.name.is_empty()).then(|| symbol.name.clone()),
            }]),
            None => Err(OriginError::NotFound),
        };
    }
    let module = ViewAdapter {
        container: view.container,
        arch: view.arch,
        image_base: view.image_base,
        entry_rva: view.entry_rva,
        sections: view.sections,
        symbols: view.symbols,
        dynamic_symbols: view.dynamic_symbols,
        debug_functions: view.debug_functions,
        eh_frame_functions: view.eh_frame_functions,
        space,
    };
    let exec_ranges: Vec<(u64, u64)> = view
        .sections
        .iter()
        .filter(|section| section.executable && section.size > 0)
        .map(|section| (section.rva, section.size))
        .collect();
    let kind = match rule {
        Evidence::CallTarget => OriginKind::Call,
        Evidence::PointerTarget => OriginKind::PointerSlot,
        Evidence::ImmediateTarget => OriginKind::Immediate,
        Evidence::PrologueTarget => return Err(OriginError::NotAnswered),
        _ => return Err(OriginError::UnknownRule),
    };
    let bitness = view.arch.bitness();
    if bitness == 0 {
        return Err(OriginError::Unsupported);
    }
    let mut found = Vec::new();
    match rule {
        Evidence::CallTarget => {
            for (start, size) in &exec_ranges {
                let Some(bytes) = space.read(*start, usize::try_from(*size).unwrap_or(usize::MAX))
                else {
                    continue;
                };
                let mut decoder = Decoder::with_ip(bitness, bytes, *start, DecoderOptions::NONE);
                let mut buffer = Instruction::default();
                while decoder.can_decode() {
                    decoder.decode_out(&mut buffer);
                    if buffer.flow_control() == FlowControl::Call
                        && direct_near_target(&buffer) == Some(target)
                        && !is_frame_relative_start(space, target)
                    {
                        found.push(EvidenceOrigin {
                            rule,
                            kind,
                            site: buffer.ip(),
                            length: buffer.len() as u64,
                            name: None,
                        });
                    }
                }
            }
        }
        Evidence::PointerTarget => {
            let image_base = if module.image_base != 0 {
                module.image_base
            } else {
                pe_image_base(space, module.container).ok_or(OriginError::NotFound)?
            };
            let preferred_base = pe_image_base(space, module.container).unwrap_or(image_base);
            let pointer_size = usize::try_from(bitness / 8).unwrap_or(0);
            if pointer_size != 4 && pointer_size != 8 {
                return Err(OriginError::Unsupported);
            }
            for section in view.sections.iter().filter(|s| !s.executable && s.size > 0) {
                let Ok(size) = usize::try_from(section.size) else {
                    continue;
                };
                let Some(bytes) = space.read(section.rva, size) else {
                    continue;
                };
                for (index, chunk) in bytes.chunks_exact(pointer_size).enumerate() {
                    let value = if pointer_size == 4 {
                        let mut b = [0u8; 4];
                        b.copy_from_slice(chunk);
                        u64::from(u32::from_le_bytes(b))
                    } else {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(chunk);
                        u64::from_le_bytes(b)
                    };
                    let hits = value.checked_sub(image_base) == Some(target)
                        || in_exec_range(&exec_ranges, value) && value == target
                        || value.checked_sub(preferred_base) == Some(target);
                    if hits {
                        found.push(EvidenceOrigin {
                            rule,
                            kind,
                            site: section.rva + (index * pointer_size) as u64,
                            length: pointer_size as u64,
                            name: None,
                        });
                    }
                }
            }
        }
        Evidence::ImmediateTarget | Evidence::PrologueTarget => {
            let image_base = if module.image_base != 0 {
                module.image_base
            } else {
                pe_image_base(space, module.container).ok_or(OriginError::NotFound)?
            };
            let preferred_base = pe_image_base(space, module.container).unwrap_or(image_base);
            for (start, size) in &exec_ranges {
                let Some(bytes) = space.read(*start, usize::try_from(*size).unwrap_or(usize::MAX))
                else {
                    continue;
                };
                let mut decoder = Decoder::with_ip(bitness, bytes, *start, DecoderOptions::NONE);
                let mut buffer = Instruction::default();
                while decoder.can_decode() {
                    decoder.decode_out(&mut buffer);
                    for index in 0..buffer.op_count() {
                        let value = match buffer.op_kind(index) {
                            OpKind::Immediate32 => u64::from(buffer.immediate32()),
                            OpKind::Immediate64 => buffer.immediate64(),
                            _ => continue,
                        };
                        let resolved = value
                            .checked_sub(image_base)
                            .filter(|rva| in_exec_range(&exec_ranges, *rva))
                            .or_else(|| in_exec_range(&exec_ranges, value).then_some(value))
                            .or_else(|| {
                                value
                                    .checked_sub(preferred_base)
                                    .filter(|rva| in_exec_range(&exec_ranges, *rva))
                            });
                        // Discovery keeps an immediate only when it lands on an
                        // aligned address that looks like a function start with a
                        // boundary before it; the same gate, so the origins are
                        // the ones it kept.
                        let aligned = target.is_multiple_of(4)
                            && (!matches!(module.arch, Arch::X86) || target.is_multiple_of(16));
                        if resolved == Some(target)
                            && aligned
                            && looks_like_function_start(space, target)
                            && has_code_boundary_before(space, target)
                        {
                            found.push(EvidenceOrigin {
                                rule,
                                kind,
                                site: buffer.ip(),
                                length: buffer.len() as u64,
                                name: None,
                            });
                        }
                    }
                }
            }
        }
        _ => unreachable!("gated above"),
    }
    if found.is_empty() {
        return Err(OriginError::NotFound);
    }
    found.sort_by_key(|origin| origin.site);
    found.dedup_by(|a, b| a.site == b.site);
    Ok(found)
}

/// Where `rule` pointed at `target` in a loaded module: the static-file twin
/// of [`origin_with`], building the view the way [`discover`](crate::discover)
/// does.
///
/// # Errors
/// As [`origin_with`].
pub fn origin(
    module: &LoadedModule,
    target: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, OriginError> {
    let view = crate::ScanView {
        container: module.container,
        arch: module.arch,
        image_base: module.image_base,
        entry_rva: module.entry_rva,
        sections: &module.sections,
        symbols: &module.symbols,
        dynamic_symbols: &module.dynamic_symbols,
        debug_functions: &module.debug_functions,
        eh_frame_functions: &module.eh_frame_functions,
    };
    origin_with(&view, &module.address_space(), target, rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(rel: &str) -> Option<std::path::PathBuf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated")
            .join(rel);
        path.exists().then_some(path)
    }

    /// A `call` origin is the call instruction itself: its bytes decode to a
    /// direct call whose target is the entry asked about, and discovery lists
    /// the entry under that rule. Every origin is one the rule kept.
    #[test]
    fn a_call_origin_is_a_call_instruction_pointing_at_the_entry() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
            return;
        };
        let data = std::fs::read(&path).expect("read");
        let module = LoadedModule::parse(&data).expect("parse");
        let entries = crate::discover(&module);
        let callee = entries
            .iter()
            .find(|entry| entry.evidence.contains(&Evidence::CallTarget))
            .expect("a call target");
        let origins = origin(&module, callee.rva, Evidence::CallTarget).expect("origins");
        assert!(!origins.is_empty());
        let space = module.address_space();
        for origin in &origins {
            assert_eq!(origin.kind, OriginKind::Call);
            assert_eq!(origin.rule, Evidence::CallTarget);
            let Some(code) = space.read(origin.site, 16) else {
                panic!("the site is not readable: {origin:?}");
            };
            let mut decoder = Decoder::with_ip(
                module.arch.bitness(),
                code,
                origin.site,
                DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            assert_eq!(instruction.flow_control(), FlowControl::Call, "{origin:?}");
            assert_eq!(
                direct_near_target(&instruction),
                Some(callee.rva),
                "{origin:?}"
            );
            assert_eq!(origin.length, instruction.len() as u64);
        }
        // An address no rule points at has no call origin.
        let none = origin(
            &module,
            module
                .sections
                .iter()
                .map(|s| s.rva + s.size)
                .max()
                .unwrap_or(0)
                + 0x10,
            Evidence::CallTarget,
        );
        assert!(matches!(none, Err(OriginError::NotFound)), "{none:?}");
    }

    /// The table rules are answered from the tables: the entry's own rva is
    /// the site, the symbol's size and name ride along, and a rule the view
    /// has no table for is not invented.
    #[test]
    fn a_table_rule_is_answered_from_the_table() {
        let Some(path) = fixture("x86_64-linux-gnu/-O0/spin") else {
            return;
        };
        let data = std::fs::read(&path).expect("read");
        let module = LoadedModule::parse(&data).expect("parse");
        let tick = module
            .symbols
            .iter()
            .find(|symbol| symbol.name == "tick")
            .expect("tick is in the symtab at -O0");
        let origins = origin(&module, tick.rva, Evidence::Symtab).expect("origins");
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0].kind, OriginKind::TableEntry);
        assert_eq!(origins[0].site, tick.rva);
        assert_eq!(origins[0].name.as_deref(), Some("tick"));
        // The image entry is its own origin.
        let entry = module.entry_rva.expect("an entry");
        let origins = origin(&module, entry, Evidence::Entry).expect("origins");
        assert_eq!(origins[0].kind, OriginKind::ImageEntry);
        // A rule discovery never adds, and a rule with nothing here, say so.
        assert!(matches!(
            origin(&module, tick.rva, Evidence::Pdata),
            Err(OriginError::NotAnswered)
        ));
        assert!(matches!(
            origin(&module, tick.rva, Evidence::Entry),
            Err(OriginError::NotFound)
        ));
    }

    /// The short names round-trip: what `short` prints, `from_short` reads back.
    #[test]
    fn short_names_round_trip() {
        for rule in [
            Evidence::Symtab,
            Evidence::Dynsym,
            Evidence::Dwarf,
            Evidence::Pdb,
            Evidence::Pdata,
            Evidence::UnwindInfo,
            Evidence::EhFrame,
            Evidence::FunctionStarts,
            Evidence::TlsCallback,
            Evidence::Entry,
            Evidence::CallTarget,
            Evidence::PointerTarget,
            Evidence::ImmediateTarget,
            Evidence::PrologueTarget,
        ] {
            assert_eq!(Evidence::from_short(rule.short()), Some(rule));
        }
        assert_eq!(Evidence::from_short("nope"), None);
    }
}
