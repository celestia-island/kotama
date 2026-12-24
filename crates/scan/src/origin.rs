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

use crate::ViewAdapter;
use iced_x86::{Decoder, DecoderOptions};
use kotama::{AddressSpace, Evidence};
use kotama_image::{LoadedModule, SymbolInfo};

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
    // The reference rules are answered from discovery's own site maps, not from
    // a second copy of their tests: a site is named here exactly when the rule
    // kept it there. One kernel per rule, two readers.
    let bitness = view.arch.bitness();
    let (kind, sites): (OriginKind, Vec<u64>) = match rule {
        Evidence::CallTarget => {
            if bitness == 0 {
                return Err(OriginError::Unsupported);
            }
            (
                OriginKind::Call,
                crate::direct_call_sites(&module, &exec_ranges)
                    .get(&target)
                    .map(|sites| sites.iter().copied().collect())
                    .unwrap_or_default(),
            )
        }
        Evidence::PointerTarget => {
            if bitness == 0 {
                return Err(OriginError::Unsupported);
            }
            (
                OriginKind::PointerSlot,
                crate::data_pointer_slots(&module, &exec_ranges)
                    .get(&target)
                    .map(|sites| sites.iter().copied().collect())
                    .unwrap_or_default(),
            )
        }
        Evidence::ImmediateTarget => {
            if bitness == 0 {
                return Err(OriginError::Unsupported);
            }
            (
                OriginKind::Immediate,
                crate::immediate_sites(&module, &exec_ranges)
                    .get(&target)
                    .map(|sites| sites.iter().copied().collect())
                    .unwrap_or_default(),
            )
        }
        Evidence::PrologueTarget => return Err(OriginError::NotAnswered),
        _ => return Err(OriginError::UnknownRule),
    };
    if sites.is_empty() {
        return Err(OriginError::NotFound);
    }
    // The site's own length: a call or an immediate is one instruction, read
    // back and decoded for its length; a pointer slot is one pointer wide.
    let pointer_size = u64::from(bitness / 8);
    let found = sites
        .into_iter()
        .map(|site| EvidenceOrigin {
            rule,
            kind,
            site,
            length: match kind {
                OriginKind::PointerSlot => pointer_size,
                _ => instruction_length(space, bitness, site).unwrap_or(0),
            },
            name: None,
        })
        .collect();
    Ok(found)
}

/// How long the instruction at `site` is, read back and decoded once.
fn instruction_length(space: &dyn AddressSpace, bitness: u32, site: u64) -> Option<u64> {
    let code = space.read(site, 15)?;
    let mut decoder = Decoder::with_ip(bitness, code, site, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let instruction = decoder.decode();
    (!instruction.is_invalid())
        .then(|| u64::try_from(instruction.len()).ok())
        .flatten()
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
    use kotama::AddressSpace;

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
            let mut decoder = iced_x86::Decoder::with_ip(
                module.arch.bitness(),
                code,
                origin.site,
                iced_x86::DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            assert_eq!(
                instruction.flow_control(),
                iced_x86::FlowControl::Call,
                "{origin:?}"
            );
            assert_eq!(
                crate::direct_near_target(&instruction),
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

    /// A tiny address space the tests lay bytes into: one executable section
    /// and, for the pointer rule, one data section.
    struct Space {
        base: u64,
        bytes: Vec<u8>,
        segments: Vec<kotama::Segment>,
    }

    impl Space {
        fn new(exec: (u64, u64), data: Option<(u64, u64)>) -> Self {
            let segment = |rva, size, execute| kotama::Segment {
                rva,
                size,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute,
                },
            };
            let end = data.map_or(exec.1 + exec.0, |d| d.0 + d.1);
            let mut segments = vec![segment(exec.0, exec.1, true)];
            if let Some(d) = data {
                segments.push(segment(d.0, d.1, false));
            }
            Self {
                base: exec.0,
                bytes: vec![0u8; usize::try_from(end - exec.0).unwrap()],
                segments,
            }
        }

        fn write(&mut self, rva: u64, bytes: &[u8]) {
            let offset = usize::try_from(rva - self.base).unwrap();
            self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl AddressSpace for Space {
        fn segments(&self) -> &[kotama::Segment] {
            &self.segments
        }

        fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
            let offset = usize::try_from(rva.checked_sub(self.base)?).ok()?;
            self.bytes.get(offset..offset.checked_add(len)?)
        }
    }

    fn section(rva: u64, size: u64, executable: bool) -> kotama_image::SectionInfo {
        kotama_image::SectionInfo {
            rva,
            size,
            name: if executable { ".text" } else { ".data" }.into(),
            executable,
        }
    }

    /// The pointer rule's origin is the slot discovery kept: the same synthetic
    /// image discovery's own test seeds a function from, the same slot, and a
    /// data address that is nobody's target has no origin. The immediate rule
    /// likewise names the instruction that carries the address.
    #[test]
    fn pointer_and_immediate_origins_are_the_sites_discovery_kept() {
        use kotama_image::{Arch, Container};
        // `.text` at 0x1000 (0x1000 long), `.data` at 0x2000 (0x1000 long), PE32,
        // preferred base 0x400000 - discovery's pointer-seed test verbatim.
        let mut space = Space::new((0x1000, 0x1000), Some((0x2000, 0x1000)));
        space.write(0x1000, &[0xC3]);
        space.write(0x1010, &[0x55, 0x8B, 0xEC, 0xC3]);
        space.write(0x2000, &0x40_1010u32.to_le_bytes());
        // push 0x401020; ret at 0x1020, and a function start at 0x1030.
        space.write(0x1020, &[0x68, 0x30, 0x10, 0x40, 0x00, 0xC3]);
        space.write(0x1030, &[0x55, 0x8B, 0xEC, 0xC3]);
        let sections = [
            section(0x1000, 0x1000, true),
            section(0x2000, 0x1000, false),
        ];
        let view = crate::ScanView {
            container: Container::Pe32,
            arch: Arch::X86,
            image_base: 0x400_000,
            entry_rva: Some(0x1000),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let discovered = crate::discover_with(
            crate::ScanView {
                container: Container::Pe32,
                arch: Arch::X86,
                image_base: 0x400_000,
                entry_rva: Some(0x1000),
                sections: &sections,
                symbols: &[],
                dynamic_symbols: &[],
                debug_functions: &[],
                eh_frame_functions: &[],
            },
            &space,
        );
        let has = |rva: u64, rule: Evidence| {
            discovered
                .iter()
                .any(|function| function.rva == rva && function.evidence.contains(&rule))
        };
        assert!(has(0x1010, Evidence::PointerTarget), "{discovered:?}");
        assert!(has(0x1030, Evidence::ImmediateTarget), "{discovered:?}");
        // The pointer origin is the slot at 0x2000, four bytes wide.
        let pointer = origin_with(&view, &space, 0x1010, Evidence::PointerTarget).expect("origins");
        assert_eq!(pointer.len(), 1, "{pointer:?}");
        assert_eq!(pointer[0].kind, OriginKind::PointerSlot);
        assert_eq!(pointer[0].site, 0x2000);
        assert_eq!(pointer[0].length, 4);
        // The immediate origin is the `push` at 0x1020, five bytes long.
        let immediate =
            origin_with(&view, &space, 0x1030, Evidence::ImmediateTarget).expect("origins");
        assert_eq!(immediate.len(), 1, "{immediate:?}");
        assert_eq!(immediate[0].kind, OriginKind::Immediate);
        assert_eq!(immediate[0].site, 0x1020);
        assert_eq!(immediate[0].length, 5);
        // The slot itself is data: no rule points at it, and a rule that is not
        // a reference rule is not answered here.
        assert!(matches!(
            origin_with(&view, &space, 0x2000, Evidence::PointerTarget),
            Err(OriginError::NotFound)
        ));
        assert!(matches!(
            origin_with(&view, &space, 0x1010, Evidence::PrologueTarget),
            Err(OriginError::NotAnswered)
        ));
    }

    /// A direct call's origin is the call, and a data address nobody calls has
    /// none - the call rule keeps a site only for a target in executable code.
    #[test]
    fn a_call_origin_needs_its_target_in_code() {
        use kotama_image::{Arch, Container};
        let mut space = Space::new((0x1000, 0x1000), Some((0x2000, 0x1000)));
        // call rel32 from 0x1000 to 0x1010: E8 0B 00 00 00 (0x1005 + 0xB = 0x1010).
        space.write(0x1000, &[0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3]);
        space.write(0x1010, &[0x55, 0x8B, 0xEC, 0xC3]);
        let sections = [
            section(0x1000, 0x1000, true),
            section(0x2000, 0x1000, false),
        ];
        let view = crate::ScanView {
            container: Container::Pe32,
            arch: Arch::X86,
            image_base: 0x400_000,
            entry_rva: Some(0x1000),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let calls = origin_with(&view, &space, 0x1010, Evidence::CallTarget).expect("origins");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(
            (calls[0].kind, calls[0].site, calls[0].length),
            (OriginKind::Call, 0x1000, 5)
        );
        // The data section is not a call target discovery keeps, even if a call
        // instruction's displacement happens to land there.
        space.write(0x1000, &[0xE8, 0xFB, 0x0F, 0x00, 0x00, 0xC3]);
        assert!(matches!(
            origin_with(&view, &space, 0x2000, Evidence::CallTarget),
            Err(OriginError::NotFound)
        ));
    }
}
