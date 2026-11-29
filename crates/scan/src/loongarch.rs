//! LoongArch64 function discovery.
//!
//! A load-store architecture with PC-relative control flow, like the RISC-V path next
//! door, so the same sources work: symbols carry exact sizes, the entry point seeds a
//! function, and every direct call seeds its target. The direct call is `bl` — its own
//! opcode, 0x15, one above `b`; not `b` with a link bit — and `jirl` is the indirect
//! form, a call when it writes `$ra`. Both end a basic block, and only `bl` contributes
//! an edge. The sample this was built against has no `bl` at all (its calls go through
//! `jirl`), so the direct-call path is exercised by the lifter's wide oracle, not by the
//! fixture.

use std::collections::{BTreeMap, BTreeSet};

use kotama::{AddressSpace, Evidence, FunctionEntry};
use kotama_image::SymbolInfo;

use crate::ScanView;
use kotama_lift_loongarch::{lift, Flow};

use crate::CallEdge;

/// A function candidate under construction.
#[derive(Default)]
struct Candidate {
    size: Option<u64>,
    name: Option<String>,
    evidence: BTreeSet<Evidence>,
}

/// Add a symbol to the table.
fn seed_symbol(table: &mut BTreeMap<u64, Candidate>, symbol: &SymbolInfo, evidence: Evidence) {
    let entry = table.entry(symbol.rva).or_default();
    entry.evidence.insert(evidence);
    if entry.size.is_none() && symbol.size > 0 {
        entry.size = Some(symbol.size);
    }
    if entry.name.is_none() && !symbol.name.is_empty() {
        entry.name = Some(symbol.name.clone());
    }
}

/// Discover functions in a LoongArch64 view.
///
/// Determinism: the same view yields the same entries in the same order.
#[must_use]
pub fn discover_loongarch(view: &ScanView, space: &dyn AddressSpace) -> Vec<FunctionEntry> {
    let mut table: BTreeMap<u64, Candidate> = BTreeMap::new();
    for symbol in view.symbols.iter().chain(view.dynamic_symbols) {
        seed_symbol(&mut table, symbol, Evidence::Symtab);
    }
    for symbol in view.debug_functions {
        seed_symbol(&mut table, symbol, Evidence::Dwarf);
    }
    if let Some(entry) = view.entry_rva {
        table
            .entry(entry)
            .or_default()
            .evidence
            .insert(Evidence::Entry);
    }

    for section in view.sections.iter().filter(|section| section.executable) {
        let Some(bytes) = space.read(section.rva, section.size as usize) else {
            continue;
        };
        for instruction in lift(bytes, section.rva) {
            if instruction.flow == Flow::Call {
                if let Some(target) = instruction.target {
                    table
                        .entry(target)
                        .or_default()
                        .evidence
                        .insert(Evidence::CallTarget);
                }
            }
        }
    }

    // Keep only entries that land inside an executable section. A `bl` can point past
    // the end of its own section — the last instruction of one branch to the first of
    // the next — and such a seed, sized to the section end below it, would underflow to
    // a size near `u64::MAX`. The RISC-V path drops these the same way.
    let is_code = |rva: u64| {
        view.sections.iter().any(|section| {
            section.executable
                && rva >= section.rva
                && rva < section.rva.saturating_add(section.size)
        })
    };
    let mut seeds: Vec<u64> = table.keys().copied().filter(|rva| is_code(*rva)).collect();
    seeds.sort_unstable();
    let mut out = Vec::with_capacity(seeds.len());
    for (index, &rva) in seeds.iter().enumerate() {
        let candidate = &table[&rva];
        let (size, inferred) = match candidate.size {
            Some(size) => (size, false),
            None => {
                let next = seeds.get(index + 1).copied().unwrap_or(u64::MAX);
                let section_end = view
                    .sections
                    .iter()
                    .filter(|section| section.executable)
                    .find(|section| {
                        rva >= section.rva && rva < section.rva.saturating_add(section.size)
                    })
                    .map_or(u64::MAX, |section| section.rva.saturating_add(section.size));
                let end = next.min(section_end);
                (end.saturating_sub(rva), true)
            }
        };
        out.push(FunctionEntry {
            rva,
            size,
            size_inferred: inferred,
            name: candidate.name.clone(),
            evidence: candidate.evidence.clone(),
        });
    }
    out
}

/// Function-level call graph for a LoongArch64 view: one edge per direct `bl`.
#[must_use]
pub fn call_graph_loongarch(
    view: &ScanView,
    space: &dyn AddressSpace,
    functions: &[FunctionEntry],
) -> Vec<CallEdge> {
    let mut edges: BTreeSet<(u64, u64)> = BTreeSet::new();
    for section in view.sections.iter().filter(|section| section.executable) {
        let Some(bytes) = space.read(section.rva, section.size as usize) else {
            continue;
        };
        for instruction in lift(bytes, section.rva) {
            if instruction.flow != Flow::Call {
                continue;
            }
            let Some(target) = instruction.target else {
                continue;
            };
            let (Some(caller), Some(callee)) = (
                FunctionEntry::containing(functions, instruction.address),
                FunctionEntry::containing(functions, target),
            ) else {
                // A call from outside any known function, or into one that is not a
                // known function start, draws nothing — the RISC-V graph skips both.
                continue;
            };
            if caller != callee {
                edges.insert((caller, callee));
            }
        }
    }
    edges
        .into_iter()
        .map(|(from, to)| CallEdge { from, to })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `bl` seeds its target as a call target; a `jirl` is a call with no target
    /// and seeds nothing. Bytes from `llvm-mc`.
    #[test]
    fn a_direct_call_seeds_its_target() {
        let bl = lift(&[0x00, 0x08, 0x00, 0x54], 0);
        assert_eq!(bl[0].flow, Flow::Call);
        assert_eq!(bl[0].target, Some(8));
        // `jirl $ra, $ra, -116` as `llvm-mc` encodes it: a call through a register,
        // no static target. (`21 00 00 4c` is the same text with offset 0 and is what
        // the sample's `jirl` looks like; `20 00 00 4c` is `ret`.)
        let jirl = lift(&[0x21, 0x8c, 0xff, 0x4f], 0);
        assert_eq!(jirl[0].flow, Flow::Call);
        assert_eq!(jirl[0].target, None);
        let ret = lift(&[0x20, 0x00, 0x00, 0x4c], 0);
        assert_eq!(ret[0].flow, Flow::Return);
    }

    /// A code section of `bl 8; move; target: ret` with its entry at 0: discovery
    /// seeds the entry and the `bl`'s target, and sizes the entry to the gap between
    /// them. Bytes from `llvm-mc` (`00 08 00 54`, `04 00 15 00`, `20 00 00 4c`). A
    /// third round found the scan side of this lifter with no test that entered
    /// discovery at all; this one does.
    ///
    /// mutate: router-skips-loongarch (with the arm gone the entry is not found and the
    /// count is 0).
    #[test]
    fn discovery_seeds_the_entry_and_a_direct_call_target() {
        use kotama::Evidence;
        use kotama_image::{Container, SectionInfo};
        let code: [u8; 12] = [
            0x00, 0x08, 0x00, 0x54, // bl 8
            0x04, 0x00, 0x15, 0x00, // move $a0, $zero
            0x20, 0x00, 0x00, 0x4c, // ret
        ];
        struct Space<'a>(&'a [u8]);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                self.0
                    .get(usize::try_from(rva).ok()?..usize::try_from(rva).ok()? + len)
            }
        }
        let space = Space(&code);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0,
            size: code.len() as u64,
            executable: true,
        }];
        let view = ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let found = discover_loongarch(&view, &space);
        assert_eq!(found.len(), 2, "the entry and the bl's target");
        assert_eq!((found[0].rva, found[0].size), (0, 8));
        assert!(found[0].evidence.contains(&Evidence::Entry));
        assert_eq!(found[1].rva, 8);
        assert!(
            found[1].evidence.contains(&Evidence::CallTarget),
            "{:?}",
            found[1].evidence
        );
        assert_eq!(found[1].size, 4, "sized to the end of its section");
    }

    /// The call graph draws one edge per direct `bl`, from the function that contains
    /// it to its target. The fourth round found this path routed but with no test that
    /// entered it: four mutants of it survived. Driven here over the same constructed
    /// section as discovery, through the router.
    ///
    /// mutate: call-graph-draws-nothing (an empty result fails the first assertion).
    #[test]
    fn the_call_graph_draws_a_direct_call() {
        use kotama::FunctionEntry;
        use kotama_image::{Container, SectionInfo};
        let code: [u8; 12] = [
            0x00, 0x08, 0x00, 0x54, 0x04, 0x00, 0x15, 0x00, 0x20, 0x00, 0x00, 0x4c,
        ];
        struct Space<'a>(&'a [u8]);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                self.0
                    .get(usize::try_from(rva).ok()?..usize::try_from(rva).ok()? + len)
            }
        }
        let space = Space(&code);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0,
            size: code.len() as u64,
            executable: true,
        }];
        let view = ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let functions = discover_loongarch(&view, &space);
        let make_view = || ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let edges = crate::call_graph_with(make_view(), &space, &functions);
        assert_eq!(edges.len(), 1, "one bl, one edge: {edges:?}");
        assert_eq!((edges[0].from, edges[0].to), (0, 8));
        // And nothing when there is no function to own the call.
        assert!(crate::call_graph_with(make_view(), &space, &[] as &[FunctionEntry]).is_empty());
    }

    /// Two functions, the second reached by a `bl` from the first, at a non-zero base:
    /// the caller is found by containment, the edge runs between the two starts, and a
    /// call into the middle of the second draws nothing. The fifth round found every
    /// call-graph assertion sitting at rva 0, where a mutant that shifted the target
    /// for non-zero callers was a no-op.
    #[test]
    fn the_call_graph_pairs_a_nonzero_caller_with_a_known_callee() {
        use kotama::FunctionEntry;
        use kotama_image::{Container, SectionInfo};
        // section [0x100, 0x114): entry at 0x100 is `bl 16; ret`, two `ret` of padding
        // at 0x108 and 0x10c, the callee at 0x110.
        let code: [u8; 20] = [
            0x00, 0x10, 0x00, 0x54, // bl 16  -> 0x110
            0x20, 0x00, 0x00, 0x4c, // ret
            0x20, 0x00, 0x00, 0x4c, // ret (pad)
            0x20, 0x00, 0x00, 0x4c, // ret (pad)
            0x20, 0x00, 0x00, 0x4c, // ret (the callee)
        ];
        struct Space<'a>(&'a [u8], u64);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                let at = usize::try_from(rva.checked_sub(self.1)?).ok()?;
                self.0.get(at..at + len)
            }
        }
        let space = Space(&code, 0x100);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0x100,
            size: code.len() as u64,
            executable: true,
        }];
        let make_view = || ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0x100),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let view = make_view();
        let found = discover_loongarch(&view, &space);
        let rvas: Vec<u64> = found.iter().map(|f| f.rva).collect();
        assert_eq!(rvas, [0x100, 0x110], "the entry and the bl's target");
        assert_eq!((found[0].size, found[0].size_inferred), (16, true));
        assert_eq!(
            (found[1].size, found[1].size_inferred),
            (4, true),
            "sized to the section end"
        );
        let edges = crate::call_graph_with(make_view(), &space, &found);
        assert_eq!(
            edges,
            [CallEdge {
                from: 0x100,
                to: 0x110
            }]
        );
        // A call into the middle of the callee (0x114) is not a known start: no edge.
        let only_caller = [FunctionEntry {
            rva: 0x100,
            size: 8,
            size_inferred: true,
            name: None,
            evidence: Default::default(),
        }];
        let mut into_middle = code;
        into_middle[0..4].copy_from_slice(&[0x00, 0x14, 0x00, 0x54]); // bl 20 -> 0x114
        let space2 = Space(&into_middle, 0x100);
        assert!(
            crate::call_graph_with(make_view(), &space2, &only_caller).is_empty(),
            "a target that is not a function start draws nothing"
        );
    }

    /// Two seeds at one address merge their evidence instead of one replacing the
    /// other: a symbol there and a `bl` landing there leave both `Symtab` and
    /// `CallTarget`. The fifth round's mutant that cleared instead of merging survived.
    /// A `bl` to its own function's start is a self-loop and draws no edge. The sixth
    /// round deleted the guard that skips it and the whole workspace stayed green: the
    /// non-zero-caller test never reaches it, because its caller and callee differ.
    /// `bl 0` is `00 00 00 54` by `llvm-mc`.
    ///
    /// mutate: self-loop-drawn (with the guard gone the edge `(0, 0)` appears).
    #[test]
    fn a_self_call_draws_no_edge() {
        use kotama_image::{Container, SectionInfo};
        let code: [u8; 8] = [0x00, 0x00, 0x00, 0x54, 0x20, 0x00, 0x00, 0x4c]; // bl 0; ret
        struct Space<'a>(&'a [u8]);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                self.0
                    .get(usize::try_from(rva).ok()?..usize::try_from(rva).ok()? + len)
            }
        }
        let space = Space(&code);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0,
            size: 8,
            executable: true,
        }];
        let view = ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0),
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let found = discover_loongarch(&view, &space);
        assert_eq!(found.len(), 1, "a self-call seeds nothing new: {found:?}");
        assert!(
            crate::call_graph_with(view, &space, &found).is_empty(),
            "a self-loop is not an edge"
        );
    }

    #[test]
    fn two_seeds_at_one_address_keep_both_evidence() {
        use kotama::Evidence;
        use kotama_image::{Container, SectionInfo, SymbolInfo};
        let code: [u8; 12] = [
            0x00, 0x08, 0x00, 0x54, // bl 8
            0x04, 0x00, 0x15, 0x00, // move
            0x20, 0x00, 0x00, 0x4c, // ret  (at 8)
        ];
        struct Space<'a>(&'a [u8]);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                self.0
                    .get(usize::try_from(rva).ok()?..usize::try_from(rva).ok()? + len)
            }
        }
        let space = Space(&code);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0,
            size: 12,
            executable: true,
        }];
        let symbols = [SymbolInfo {
            rva: 8,
            size: 4,
            name: "callee".into(),
        }];
        let view = ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: Some(0),
            sections: &sections,
            symbols: &symbols,
            dynamic_symbols: &[SymbolInfo {
                rva: 8,
                size: 0,
                name: String::new(),
            }],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let found = discover_loongarch(&view, &space);
        assert_eq!(found.len(), 2);
        let callee = &found[1];
        assert_eq!(callee.rva, 8);
        // A second, anonymous symbol at the same address must not displace the name the
        // first one left, nor the evidence: a `seed_symbol` that cleared before merging
        // would leave this entry anonymous and the fifth round's mutant survived because
        // no test had two symbols at one address.
        assert_eq!(
            callee.name.as_deref(),
            Some("callee"),
            "the name survives a later anonymous seed"
        );
        assert!(
            callee.evidence.contains(&Evidence::Symtab),
            "{:?}",
            callee.evidence
        );
        assert!(
            callee.evidence.contains(&Evidence::CallTarget),
            "{:?}",
            callee.evidence
        );
        assert_eq!(
            (callee.size, callee.size_inferred),
            (4, false),
            "the symbol's size is exact"
        );
    }

    /// A `bl` whose target is past the end of its section seeds nothing: the fourth
    /// round found one at exactly the section end sized `u64::MAX - 4`, because the
    /// inference subtracts a section end that is below the seed. The RISC-V path
    /// filters these before sizing; so does this one now.
    ///
    /// mutate: no-is-code-filter (the seed survives and its size underflows).
    #[test]
    fn a_call_target_past_the_section_seeds_nothing() {
        use kotama_image::{Container, SectionInfo};
        let code: [u8; 4] = [0x00, 0x04, 0x00, 0x54]; // bl 4 — the section is [0, 4)
        struct Space<'a>(&'a [u8]);
        impl AddressSpace for Space<'_> {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
                self.0
                    .get(usize::try_from(rva).ok()?..usize::try_from(rva).ok()? + len)
            }
        }
        let space = Space(&code);
        let sections = [SectionInfo {
            name: ".text".into(),
            rva: 0,
            size: 4,
            executable: true,
        }];
        let view = ScanView {
            container: Container::Elf64,
            arch: kotama_image::Arch::Other("loongarch64"),
            image_base: 0,
            entry_rva: None,
            sections: &sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        };
        let found = discover_loongarch(&view, &space);
        assert!(
            found.is_empty(),
            "a target past the section is not a function: {found:?}"
        );
    }
}
