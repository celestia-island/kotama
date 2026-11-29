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
use kotama_lift_loongarch::{block_ends, lift, Flow};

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

    // A function with no size from a symbol ends at the next seed or at the end of its
    // section, whichever is first — the same inference the RISC-V path makes.
    let mut seeds: Vec<u64> = table.keys().copied().collect();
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
            let Some(caller) = functions.iter().find(|f| {
                instruction.address >= f.rva && instruction.address < f.rva.saturating_add(f.size)
            }) else {
                continue;
            };
            edges.insert((caller.rva, target));
        }
    }
    edges
        .into_iter()
        .map(|(from, to)| CallEdge { from, to })
        .collect()
}

/// Where the basic blocks of a section end, for a caller that wants block-level facts.
#[must_use]
pub fn block_boundaries(bytes: &[u8], address: u64) -> Vec<u64> {
    block_ends(&lift(bytes, address))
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
}
