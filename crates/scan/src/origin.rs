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
    /// The address the site resolves to: the entry itself, or - when discovery
    /// merged a candidate inside the body into the entry's evidence set - that
    /// inner candidate.
    pub points_at: u64,
    /// The site's width: the instruction's length for a call or an immediate, the
    /// slot's width for a pointer slot (4 or 8), the size the table entry claims
    /// for a table rule (0 when it claims none).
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
            Self::NotFound => f.write_str("no site of this rule points there"),
            Self::NotAnswered => f.write_str("this rule has no origin here"),
        }
    }
}

impl std::error::Error for OriginError {}

/// The rules that are a table entry (or the image entry) rather than a reference
/// found by scanning code and data.
fn table_rule(rule: Evidence) -> Option<OriginKind> {
    match rule {
        Evidence::Symtab
        | Evidence::Dynsym
        | Evidence::Dwarf
        | Evidence::Pdb
        | Evidence::EhFrame
        | Evidence::Pdata
        | Evidence::UnwindInfo
        | Evidence::FunctionStarts
        | Evidence::TlsCallback => Some(OriginKind::TableEntry),
        Evidence::Entry => Some(OriginKind::ImageEntry),
        _ => None,
    }
}

/// One site a rule pointed from, before it is dressed as an [`EvidenceOrigin`].
struct Site {
    kind: OriginKind,
    site: u64,
    length: u64,
    points_at: u64,
    name: Option<String>,
}

/// Where `rule` pointed at `target`, for a module behind a [`ScanView`](crate::ScanView).
///
/// The table rules are answered from the view's tables (live images have none,
/// so those answer `NotFound` there); the reference rules - `call`, `pointer`,
/// `immediate` - read discovery's own site maps, so a site is named here
/// exactly when that rule kept it. `prologue` and the data-directory rules are
/// not answered here. Nothing is written and nothing is cached.
///
/// A rule can be listed on a function without a site of that rule resolving to
/// the function's own rva: discovery merges a candidate that falls inside the
/// body into the entry's evidence set. The answer then names the sites that
/// resolve inside the body, and each `points_at` says which address (the entry
/// itself, or that inner candidate) the site resolves to.
///
/// # Errors
/// `Unsupported` for a reference rule on an architecture with no x86 decoder;
/// `UnknownRule` for a rule discovery never adds; `NotAnswered` for a rule
/// whose origin is a shape or a data directory the view does not carry;
/// `NotFound` when the rule has nothing that points at the target.
pub fn origin_with(
    view: &crate::ScanView<'_>,
    space: &dyn AddressSpace,
    target: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, OriginError> {
    let mut sites: Vec<Site> = Vec::new();
    if let Some(kind) = table_rule(rule) {
        if rule == Evidence::Entry {
            return if view.entry_rva == Some(target) {
                Ok(vec![EvidenceOrigin {
                    rule,
                    kind,
                    site: target,
                    points_at: target,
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
        for symbol in pick.map(|index| tables[index]).unwrap_or(&[]) {
            sites.push(Site {
                kind,
                site: symbol.rva,
                length: symbol.size,
                points_at: symbol.rva,
                name: (!symbol.name.is_empty()).then(|| symbol.name.clone()),
            });
        }
    } else {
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
        // The reference rules are answered from discovery's own site maps, not
        // from a second copy of their tests: a site is named here exactly when
        // the rule kept it there. One kernel per rule, two readers.
        let bitness = view.arch.bitness();
        match rule {
            Evidence::CallTarget => {
                if bitness == 0 {
                    return Err(OriginError::Unsupported);
                }
                // `CallTarget` has two sources: a direct `call` instruction, and
                // a thunk's `jmp` (discovery seeds both the same way).
                let calls = crate::direct_call_sites(&module, &exec_ranges);
                let thunks = crate::thunk_jump_sites(&module, &exec_ranges);
                for (points_at, sites_of) in calls.iter().chain(thunks.iter()) {
                    for site in sites_of {
                        sites.push(Site {
                            kind: OriginKind::Call,
                            site: *site,
                            length: instruction_length(space, bitness, *site).unwrap_or(0),
                            points_at: *points_at,
                            name: None,
                        });
                    }
                }
            }
            Evidence::PointerTarget => {
                if bitness == 0 {
                    return Err(OriginError::Unsupported);
                }
                for (points_at, slots) in crate::data_pointer_slots(&module, &exec_ranges) {
                    for (site, width) in slots {
                        sites.push(Site {
                            kind: OriginKind::PointerSlot,
                            site,
                            length: width,
                            points_at,
                            name: None,
                        });
                    }
                }
            }
            Evidence::ImmediateTarget => {
                if bitness == 0 {
                    return Err(OriginError::Unsupported);
                }
                for (points_at, instructions) in crate::immediate_sites(&module, &exec_ranges) {
                    for site in instructions {
                        sites.push(Site {
                            kind: OriginKind::Immediate,
                            site,
                            length: instruction_length(space, bitness, site).unwrap_or(0),
                            points_at,
                            name: None,
                        });
                    }
                }
            }
            Evidence::PrologueTarget => return Err(OriginError::NotAnswered),
            _ => return Err(OriginError::UnknownRule),
        }
    }
    // Exact hits first: the sites that resolve to the entry itself. When there
    // are none, the rule can still be on the entry - discovery merges a
    // candidate inside the body into the entry's evidence set - so ask
    // discovery for the body's end and name the sites that resolve inside it.
    let mut found: Vec<&Site> = sites
        .iter()
        .filter(|site| site.points_at == target)
        .collect();
    if found.is_empty() {
        // Only an entry has a body: an address discovery does not list is
        // nobody's host, whatever sites happen to resolve nearby.
        if let Some(end) = body_end(view, space, target) {
            found = sites
                .iter()
                .filter(|site| site.points_at > target && site.points_at < end)
                .collect();
        }
    }
    if found.is_empty() {
        return Err(OriginError::NotFound);
    }
    let mut found: Vec<EvidenceOrigin> = found
        .into_iter()
        .map(|site| EvidenceOrigin {
            rule,
            kind: site.kind,
            site: site.site,
            points_at: site.points_at,
            length: site.length,
            name: site.name.clone(),
        })
        .collect();
    found.sort_by_key(|origin| origin.site);
    found.dedup_by(|a, b| a.site == b.site);
    Ok(found)
}

/// The end of the function whose entry is `target`, from discovery - asked only
/// when the exact lookup found nothing (a merged candidate). `None` when the
/// address is not an entry, so no body is claimed for it.
fn body_end(view: &crate::ScanView<'_>, space: &dyn AddressSpace, target: u64) -> Option<u64> {
    crate::discover_with(
        crate::ScanView {
            container: view.container,
            arch: view.arch,
            image_base: view.image_base,
            entry_rva: view.entry_rva,
            sections: view.sections,
            symbols: view.symbols,
            dynamic_symbols: view.dynamic_symbols,
            debug_functions: view.debug_functions,
            eh_frame_functions: view.eh_frame_functions,
        },
        space,
    )
    .into_iter()
    .find(|entry| entry.rva == target)
    .map(|entry| target.saturating_add(entry.size.max(1)))
}

/// How long the instruction at `site` is, read back and decoded once.
fn instruction_length(space: &dyn AddressSpace, bitness: u32, site: u64) -> Option<u64> {
    // A read stays inside one segment: at the tail of a section there are not 15
    // bytes to read, so the window is cut at the segment's end (a `call` in the
    // last five bytes is still five bytes long).
    let end = space
        .segments()
        .iter()
        .find(|segment| site >= segment.rva && site < segment.rva.saturating_add(segment.size))
        .map(|segment| segment.rva.saturating_add(segment.size))?;
    let len = usize::try_from(end.saturating_sub(site).min(15)).ok()?;
    if len == 0 {
        return None;
    }
    let code = space.read(site, len)?;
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
        if path.exists() {
            Some(path)
        } else if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
            panic!(
                "required fixture missing: {}; run tools/build_fixtures.py",
                path.display()
            );
        } else {
            None
        }
    }

    /// A `call` origin is the call instruction itself: its bytes decode to a
    /// direct call whose target is the entry asked about, and discovery lists
    /// the entry under that rule. Every origin is one the rule kept.
    #[test]
    fn a_call_origin_is_a_call_instruction_pointing_at_the_entry() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
            eprintln!("skip: fixtures not built");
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
            eprintln!("skip: fixtures not built");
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

    fn scan_view(
        arch: kotama_image::Arch,
        sections: &[kotama_image::SectionInfo],
    ) -> crate::ScanView<'_> {
        crate::ScanView {
            container: kotama_image::Container::Pe32,
            arch,
            image_base: 0x400_000,
            entry_rva: Some(0x1000),
            sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        }
    }

    /// A call in the last five bytes of a section still has its five bytes: the
    /// read back is cut at the segment's end, not at a fixed 15-byte window.
    #[test]
    fn a_site_at_the_end_of_a_section_keeps_its_length() {
        use kotama_image::Arch;
        // A 16-byte executable segment; the call sits in its last five bytes.
        let mut space = Space::new((0x1000, 0x10), None);
        space.write(0x1000, &[0x55, 0x8B, 0xEC, 0xC3]);
        space.write(0x1004, &[0x90; 7]);
        // call 0x1000 from 0x100B: E8 F0 FF FF FF (-0x10).
        space.write(0x100B, &[0xE8, 0xF0, 0xFF, 0xFF, 0xFF]);
        let sections = [section(0x1000, 0x10, true)];
        let view = scan_view(Arch::X86, &sections);
        let calls = origin_with(&view, &space, 0x1000, Evidence::CallTarget).expect("origins");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].site, 0x100B);
        assert_eq!(
            calls[0].length, 5,
            "a call at the section tail is five bytes"
        );
    }

    /// A `CallTarget` also comes from a thunk's `jmp`: the origin is that `jmp`
    /// instruction, not only a direct call.
    #[test]
    fn a_thunk_jump_origin_is_the_jump_instruction() {
        use kotama_image::Arch;
        let mut space = Space::new((0x1000, 0x100), None);
        space.write(0x1000, &[0x90; 14]);
        // int3 int3 padding, then a 16-aligned jmp stub to 0x1040.
        space.write(0x100E, &[0xCC, 0xCC]);
        // E9 rel32 at 0x1010 -> 0x1040: 0x1040 - 0x1015 = 0x2B.
        space.write(0x1010, &[0xE9, 0x2B, 0x00, 0x00, 0x00]);
        space.write(0x1040, &[0x55, 0x8B, 0xEC, 0xC3]);
        let sections = [section(0x1000, 0x100, true)];
        let discovered = crate::discover_with(scan_view(Arch::X86, &sections), &space);
        assert!(
            discovered
                .iter()
                .any(|f| f.rva == 0x1040 && f.evidence.contains(&Evidence::CallTarget)),
            "{discovered:?}"
        );
        let view = scan_view(Arch::X86, &sections);
        let jumps = origin_with(&view, &space, 0x1040, Evidence::CallTarget).expect("origins");
        assert_eq!(jumps.len(), 1, "{jumps:?}");
        assert_eq!(jumps[0].kind, OriginKind::Call);
        assert_eq!(jumps[0].site, 0x1010);
        assert_eq!(jumps[0].length, 5);
    }

    /// Discovery merges a candidate inside a function body into the entry's
    /// evidence set: the rule is listed on the entry, and its sites resolve to
    /// that candidate rather than to the entry's own rva. The answer names those
    /// sites and `points_at` says which address each resolves to.
    #[test]
    fn a_rule_merged_into_an_entry_answers_the_inner_candidates_sites() {
        use kotama_image::{Arch, Container, SymbolInfo};
        let mut space = Space::new((0x1000, 0x1000), None);
        // f (0x1000, size 0x100) starts with `push 0x401040`: an immediate that
        // names 0x1040, a candidate inside f's own body.
        space.write(0x1000, &[0x68, 0x40, 0x10, 0x40, 0x00, 0xC3]);
        space.write(0x1040, &[0x55, 0x8B, 0xEC, 0xC3]);
        let symbols = [SymbolInfo {
            rva: 0x1000,
            size: 0x100,
            name: "f".into(),
        }];
        let sections = [section(0x1000, 0x1000, true)];
        let view = || crate::ScanView {
            container: Container::Pe32,
            arch: Arch::X86,
            image_base: 0x400_000,
            entry_rva: Some(0x1000),
            sections: &sections,
            symbols: &symbols,
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let discovered = crate::discover_with(view(), &space);
        let entry = discovered
            .iter()
            .find(|entry| entry.rva == 0x1000)
            .expect("f");
        assert!(
            entry.evidence.contains(&Evidence::ImmediateTarget),
            "{entry:?}"
        );
        assert!(
            discovered.iter().all(|entry| entry.rva != 0x1040),
            "0x1040 was merged into f: {discovered:?}"
        );
        // No site points at 0x1000 itself: the answer names the merged site and
        // says which address it resolves to.
        let origins =
            origin_with(&view(), &space, 0x1000, Evidence::ImmediateTarget).expect("origins");
        assert_eq!(origins.len(), 1, "{origins:?}");
        assert_eq!(origins[0].site, 0x1000);
        assert_eq!(origins[0].points_at, 0x1040);
        assert_eq!(origins[0].length, 5);
    }

    /// A pointer rule's site is the slot's own rva: slot index 2 sits at the
    /// data section's rva plus 2 * the pointer width, not at the section's rva.
    #[test]
    fn a_pointer_slot_site_is_its_own_rva() {
        use kotama_image::Arch;
        let mut space = Space::new((0x1000, 0x1000), Some((0x2000, 0x1000)));
        space.write(0x1000, &[0xC3]);
        space.write(0x1010, &[0x55, 0x8B, 0xEC, 0xC3]);
        // Slot 2 of the data section names 0x1010 (PE32: VA 0x401010).
        space.write(0x2008, &0x40_1010u32.to_le_bytes());
        let sections = [
            section(0x1000, 0x1000, true),
            section(0x2000, 0x1000, false),
        ];
        let view = scan_view(Arch::X86, &sections);
        let origins = origin_with(&view, &space, 0x1010, Evidence::PointerTarget).expect("origins");
        assert_eq!(origins.len(), 1, "{origins:?}");
        assert_eq!(origins[0].site, 0x2008);
        assert_eq!(origins[0].points_at, 0x1010);
        assert_eq!(origins[0].length, 4);
    }

    /// An architecture with no x86 decoder has no reference-rule origins; the
    /// prologue rule and the data-directory rules are not answered either.
    #[test]
    fn a_reference_rule_on_a_foreign_architecture_is_unsupported() {
        use kotama_image::Arch;
        let space = Space::new((0x1000, 0x10), None);
        let sections = [section(0x1000, 0x10, true)];
        let view = scan_view(Arch::Other("aarch64"), &sections);
        for rule in [
            Evidence::CallTarget,
            Evidence::PointerTarget,
            Evidence::ImmediateTarget,
        ] {
            assert!(
                matches!(
                    origin_with(&view, &space, 0x1000, rule),
                    Err(OriginError::Unsupported)
                ),
                "{rule:?}"
            );
        }
        assert!(matches!(
            origin_with(&view, &space, 0x1000, Evidence::PrologueTarget),
            Err(OriginError::NotAnswered)
        ));
    }

    /// The fallback names only the sites inside the body, not every site in
    /// the image: a second candidate just past the function's end is left out,
    /// and an address that is not an entry has no body to fall back to.
    #[test]
    fn the_fallback_is_bounded_by_the_body_and_an_entry_it_needs() {
        use kotama_image::{Arch, Container, SymbolInfo};
        let mut space = Space::new((0x1000, 0x1000), None);
        // f (0x1000, size 0x40) carries `push 0x401020` - a candidate inside.
        space.write(0x1000, &[0x68, 0x20, 0x10, 0x40, 0x00, 0xC3]);
        // g (0x1040) is its own entry, carrying `push 0x401060` - outside f.
        space.write(0x1040, &[0x68, 0x60, 0x10, 0x40, 0x00, 0xC3]);
        space.write(0x1020, &[0x55, 0x8B, 0xEC, 0xC3]);
        space.write(0x1060, &[0x55, 0x8B, 0xEC, 0xC3]);
        let symbols = [
            SymbolInfo {
                rva: 0x1000,
                size: 0x40,
                name: "f".into(),
            },
            SymbolInfo {
                rva: 0x1040,
                size: 0x40,
                name: "g".into(),
            },
        ];
        let sections = [section(0x1000, 0x1000, true)];
        let view = crate::ScanView {
            container: Container::Pe32,
            arch: Arch::X86,
            image_base: 0x400_000,
            entry_rva: Some(0x1000),
            sections: &sections,
            symbols: &symbols,
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        // f's answer is the one site inside f (resolving to 0x1020); g's own
        // site (resolving to 0x1060) is not f's.
        let f = origin_with(&view, &space, 0x1000, Evidence::ImmediateTarget).expect("f's origins");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].site, f[0].points_at), (0x1000, 0x1020));
        // g's answer is its own site.
        let g = origin_with(&view, &space, 0x1040, Evidence::ImmediateTarget).expect("g's origins");
        assert_eq!(g.len(), 1, "{g:?}");
        assert_eq!((g[0].site, g[0].points_at), (0x1040, 0x1060));
        // An address that is not an entry has no body: every reference rule
        // says NotFound rather than reaching for a nearby function's sites.
        for rule in [
            Evidence::CallTarget,
            Evidence::PointerTarget,
            Evidence::ImmediateTarget,
        ] {
            assert!(
                matches!(
                    origin_with(&view, &space, 0x1030, rule),
                    Err(OriginError::NotFound)
                ),
                "{rule:?}"
            );
        }
    }
}
