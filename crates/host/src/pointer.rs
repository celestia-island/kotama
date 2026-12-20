//! 指针扫描（host 侧）：从目标地址反推「谁指向它」，一路走到静态模块锚。
//!
//! 设计口径（设计案 §5.3 的 pointer 能力、CE 的 Pointer Scan）：
//! - 指针槽一律按 **8 字节绝对地址对齐**读；只看落在**可读区间**里的值——那才可能是指针；
//! - **静态锚 = 模块内的槽位**（含 .data / .rodata 这似的数据映射，按路径归组）；
//!   链根不在模块里就不返回——CE 的扫描也是「静态基址 + 偏移」这一条形态；
//! - `offsets` 语义：`p = 模块基址 + module_offset`；然后对每段偏移
//!   `p = read_u64(p) + o`，结束时 `p == target`——最后一段就是「字段偏移」，与 CE 同义；
//! - 一切遍历都带 `visited`，环不会把 BFS 挂住；候选与结果都设上限，撞上就标 `truncated`。
//!
//! 确定性：结果按（深度，模块路径，模块偏移，offsets）升序——同一内存两次输出逐字节相同。

use std::collections::{BTreeMap, HashSet, VecDeque};

use crate::scanner::Region;
use crate::{HostError, TargetProcess};

/// 单区域读取上限（与快照共用同一根保险丝）。
const MAX_REGION_READ: u64 = 64 * 1024 * 1024;

/// 指针扫描参数。
#[derive(Clone, Debug)]
pub struct PointerScanOptions {
    /// 链的最大层数（1 = 静态槽直接指向目标附近）。
    pub max_depth: usize,
    /// 指针值可以落在目标之前的多少字节内（「字段偏移」的搜索宽度）。
    pub max_offset: u64,
    /// 索引的槽数上限——撞上即停并标 `truncated`。
    pub max_slots: usize,
    /// 返回链的条数上限。
    pub max_chains: usize,
}

impl Default for PointerScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_offset: 0x1000,
            max_slots: 2_000_000,
            max_chains: 256,
        }
    }
}

/// 链的静态锚：模块 + 模块内偏移。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StaticAnchor {
    /// 模块路径（Linux maps 的映射文件；Windows 映像全路径）。
    pub module_path: String,
    /// 模块基址。
    pub module_base: u64,
    /// 静态槽在模块内的偏移。
    pub module_offset: u64,
}

/// 一条链：静态槽 + 一串偏移。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PointerChain {
    /// 静态锚。
    pub anchor: StaticAnchor,
    /// 偏移序列；语义见模块文档。
    pub offsets: Vec<u64>,
}

/// 一次扫描的结果。
#[derive(Clone, Debug, Default)]
pub struct PointerScan {
    /// 找到的链（已排序）。
    pub chains: Vec<PointerChain>,
    /// 索引过的 8 字节槽数。
    pub slots_scanned: usize,
    /// 索引过的「像指针的值」条数。
    pub slots_indexed: usize,
    /// 索引是否被 `max_slots` 截断——候选集不完整。
    pub truncated: bool,
}

/// 内存读数回调：失败 = 该区间读不到（读竞争 / 区域消失属常态）。
pub type Reader<'a> = &'a dyn Fn(u64, usize) -> Option<Vec<u8>>;

/// 指针扫描：把目标地址反推到静态锚。
///
/// # Errors
/// 区域枚举失败（maps / VirtualQueryEx）。
pub fn pointer_scan(
    process: &TargetProcess,
    target: u64,
    options: &PointerScanOptions,
) -> Result<PointerScan, HostError> {
    let regions = crate::scanner::readable_regions(process)?;
    let read = |address: u64, length: usize| process.read_absolute(address, length).ok();
    let modules = module_ranges(process);
    Ok(scan_in(&regions, &read, &modules, target, options))
}

/// 在给出的区间上跑一遍：建索引 → 反推链。读不进（`None`）的区间跳过。
#[must_use]
pub fn scan_in(
    regions: &[Region],
    read: Reader<'_>,
    modules: &[(u64, u64, String)],
    target: u64,
    options: &PointerScanOptions,
) -> PointerScan {
    let mut scan = PointerScan::default();
    let index = build_index(regions, read, options, &mut scan);
    scan.chains = find_chains(&index, modules, target, options);
    scan
}

/// 建成「指针值 → 槽列表」的反向索引。
///
/// 只有值落在某个可读区间里的槽才进索引（那才可能是指针）；同值多槽全部留存。
/// 建索引是整条车道里唯一一次全量读，之后的反推只在索引上走。
#[must_use]
pub fn build_index(
    regions: &[Region],
    read: Reader<'_>,
    options: &PointerScanOptions,
    scan: &mut PointerScan,
) -> BTreeMap<u64, Vec<u64>> {
    let mut index: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for region in regions {
        let size = usize::try_from(region.size().min(MAX_REGION_READ)).unwrap_or(usize::MAX);
        let Some(bytes) = read(region.start, size) else {
            continue;
        };
        let mut offset = 0usize;
        while let Some(window) = bytes.get(offset..offset.saturating_add(8)) {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(window);
            let value = u64::from_le_bytes(raw);
            let slot = region.start + offset as u64;
            scan.slots_scanned += 1;
            if in_regions(regions, value, 1) {
                index.entry(value).or_default().push(slot);
                scan.slots_indexed += 1;
            }
            if scan.slots_scanned >= options.max_slots {
                scan.truncated = true;
                return index;
            }
            offset += 8;
        }
    }
    index
}

/// 在索引上反推链：从 `target` 出发，逐层找「指向它（±max_offset）」的槽。
///
/// 静态槽直接成链；非静态槽进入下一层。`visited` 挡住环，层数到顶即收。
#[must_use]
pub fn find_chains(
    index: &BTreeMap<u64, Vec<u64>>,
    modules: &[(u64, u64, String)],
    target: u64,
    options: &PointerScanOptions,
) -> Vec<PointerChain> {
    let mut chains: Vec<PointerChain> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut frontier: VecDeque<(u64, Vec<u64>)> = VecDeque::new();
    frontier.push_back((target, Vec::new()));
    visited.insert(target);
    let mut depth = 0usize;
    while !frontier.is_empty() && depth < options.max_depth {
        let mut next: VecDeque<(u64, Vec<u64>)> = VecDeque::new();
        while let Some((address, tail)) = frontier.pop_front() {
            let low = address.saturating_sub(options.max_offset);
            for (&value, slots) in index.range(low..=address) {
                let offset = address - value;
                for &slot in slots {
                    if !visited.insert(slot) {
                        continue;
                    }
                    let mut offsets = Vec::with_capacity(tail.len() + 1);
                    offsets.push(offset);
                    offsets.extend_from_slice(&tail);
                    if let Some((base, path)) = module_of(modules, slot) {
                        chains.push(PointerChain {
                            anchor: StaticAnchor {
                                module_path: path.clone(),
                                module_base: base,
                                module_offset: slot - base,
                            },
                            offsets,
                        });
                        if chains.len() >= options.max_chains {
                            sort_chains(&mut chains);
                            return chains;
                        }
                    } else {
                        // The loop bound is the only depth guard; enqueuing one
                        // level too deep is harmless because the loop stops.
                        next.push_back((slot, offsets));
                    }
                }
            }
        }
        frontier = next;
        depth += 1;
    }
    sort_chains(&mut chains);
    chains
}

/// 模块区间（Linux：按路径归组全部可读映射；Windows：映像 base/size）。
#[cfg(target_os = "linux")]
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, String)> {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())) else {
        return Vec::new();
    };
    let mut groups: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for entry in crate::parse_maps(&maps) {
        // [vdso] / [stack] / [heap] are pseudo-mappings, not modules: their
        // addresses are not stable across runs, which is the whole point of an
        // anchor.
        if entry.path.is_empty() || entry.path.starts_with('[') {
            continue;
        }
        let slot = groups
            .entry(entry.path.clone())
            .or_insert((entry.start, entry.end));
        slot.0 = slot.0.min(entry.start);
        slot.1 = slot.1.max(entry.end);
    }
    groups
        .into_iter()
        .map(|(path, (base, end))| (base, end, path))
        .collect()
}

#[cfg(target_os = "windows")]
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, String)> {
    process
        .modules()
        .map(|modules| {
            modules
                .into_iter()
                .map(|m| (m.base, m.base.saturating_add(m.size), m.path))
                .collect()
        })
        .unwrap_or_default()
}

/// 地址是否落在某个区间里。
fn in_regions(regions: &[Region], address: u64, width: u64) -> bool {
    regions
        .iter()
        .any(|region| region.start <= address && address.saturating_add(width) <= region.end)
}

/// 槽落在哪个模块里（返回模块基址与路径）。
fn module_of(modules: &[(u64, u64, String)], slot: u64) -> Option<(u64, &String)> {
    modules
        .iter()
        .find(|(base, end, _)| *base <= slot && slot < *end)
        .map(|(base, _, path)| (*base, path))
}

fn sort_chains(chains: &mut [PointerChain]) {
    chains.sort_by(|a, b| {
        (
            a.offsets.len(),
            &a.anchor.module_path,
            a.anchor.module_offset,
            &a.offsets,
        )
            .cmp(&(
                b.offsets.len(),
                &b.anchor.module_path,
                b.anchor.module_offset,
                &b.offsets,
            ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(start: u64, len: usize, slots: &[(u64, u64)]) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        for (slot, value) in slots {
            let offset = usize::try_from(slot - start).unwrap();
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    fn scan_mem(
        memory: &[(u64, Vec<u8>)],
        modules: &[(u64, u64, String)],
        target: u64,
        options: &PointerScanOptions,
    ) -> PointerScan {
        let regions: Vec<Region> = memory
            .iter()
            .map(|(start, bytes)| Region {
                start: *start,
                end: *start + bytes.len() as u64,
            })
            .collect();
        let read = |address: u64, length: usize| -> Option<Vec<u8>> {
            memory
                .iter()
                .find(|(start, bytes)| *start == address && bytes.len() >= length)
                .map(|(_, bytes)| bytes[..length].to_vec())
        };
        scan_in(&regions, &read, modules, target, options)
    }

    fn module() -> Vec<(u64, u64, String)> {
        vec![(0x400000, 0x401000, "/bin/x".to_string())]
    }

    /// 静态槽直接存目标地址：一层链、偏移 0。
    ///
    /// mutate: M1 (the static anchor is no longer recognised).
    #[test]
    fn a_static_slot_holding_the_target_is_a_one_level_chain() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let scan = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        let chain = &scan.chains[0];
        assert_eq!(chain.anchor.module_path, "/bin/x");
        assert_eq!(chain.anchor.module_offset, 0x100);
        assert_eq!(chain.offsets, vec![0]);
    }

    /// 两级：静态槽 → 堆槽 → 字段偏移 → 目标；offsets 从外到内。
    ///
    /// mutate: M2 (the offsets are not prepended, reversing the chain).
    #[test]
    fn a_two_level_chain_carries_both_offsets_outer_first() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[(0x200000, 0x002f_fff0)])),
            (0x2ff000, block(0x2ff000, 0x1000, &[])),
            (0x300000, block(0x300000, 0x40, &[])),
        ];
        let scan = scan_mem(&memory, &module(), 0x300000, &PointerScanOptions::default());
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].offsets, vec![0, 0x10]);
    }

    /// 链根不在模块里就不返回——CE 的链形态是「静态基址 + 偏移」。
    ///
    /// mutate: M3 (any slot becomes a chain root).
    #[test]
    fn a_chain_rooted_outside_a_module_is_not_returned() {
        let memory = vec![
            (0x200000, block(0x200000, 0x100, &[(0x200000, 0x200080)])),
            (0x200100, block(0x200100, 0x40, &[])),
        ];
        let scan = scan_mem(&memory, &module(), 0x200100, &PointerScanOptions::default());
        assert!(scan.chains.is_empty(), "{:?}", scan);
    }

    /// 层数到顶就收：三级链（静态 → h1 → h2 → 目标）在 max_depth 2 时找不到。
    ///
    /// mutate: M4 (the depth bound is inclusive, so one extra level runs).
    #[test]
    fn max_depth_bounds_the_walk() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[(0x200000, 0x210000)])),
            (0x210000, block(0x210000, 0x40, &[(0x210000, 0x002f_fff0)])),
            (0x2ff000, block(0x2ff000, 0x1000, &[])),
            (0x300000, block(0x300000, 0x40, &[])),
        ];
        let options = PointerScanOptions {
            max_depth: 2,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x300000, &options);
        assert!(scan.chains.is_empty(), "{:?}", scan);
        let deep = PointerScanOptions {
            max_depth: 3,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x300000, &deep);
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].offsets, vec![0, 0, 0x10]);
    }
    /// 偏移宽度是硬闸：超出 max_offset 的指针不算指向。
    ///
    /// mutate: M5 (the offset window is ignored).
    #[test]
    fn max_offset_bounds_the_pointer_window() {
        // 静态槽存 0x1fff00——距目标 0x200000 有 0x100：窄窗（0x40）找不到，宽窗（默认 0x1000）找到。
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x1fff00)])),
            (0x1ff000, block(0x1ff000, 0x1000, &[])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let narrow = PointerScanOptions {
            max_offset: 0x40,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &narrow);
        assert!(scan.chains.is_empty(), "{:?}", scan);
        let scan = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].offsets, vec![0x100]);
    }
    /// 环（A → B → A）在层数上限内收敛：不会重复展开，也不会挂住。
    #[test]
    fn cycles_terminate() {
        let memory = vec![(
            0x200000,
            block(
                0x200000,
                0x1000,
                &[(0x200000, 0x200800), (0x200800, 0x200000)],
            ),
        )];
        let started = std::time::Instant::now();
        let scan = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(scan.chains.is_empty(), "{:?}", scan);
    }

    /// 多槽 = 多条链，按（深度，模块路径，模块偏移）升序；max_chains 截断。
    ///
    /// mutate: M7 (the final sort is skipped).
    #[test]
    fn chains_are_sorted_and_capped() {
        // 地址低的是 /b/x，地址高的是 /a/x：按地址扫出来是 /b 在前，排序后 /a 在前。
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400800, 0x200000)])),
            (0x600000, block(0x600000, 0x1000, &[(0x600100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let modules = vec![
            (0x400000, 0x401000, "/b/x".to_string()),
            (0x600000, 0x601000, "/a/x".to_string()),
        ];
        let scan = scan_mem(&memory, &modules, 0x200000, &PointerScanOptions::default());
        let paths: Vec<&str> = scan
            .chains
            .iter()
            .map(|chain| chain.anchor.module_path.as_str())
            .collect();
        assert_eq!(paths, vec!["/a/x", "/b/x"]);
        let options = PointerScanOptions {
            max_chains: 1,
            ..PointerScanOptions::default()
        };
        let capped = scan_mem(&memory, &modules, 0x200000, &options);
        // The cap is a fuse, not a promise of which chain survives.
        assert_eq!(capped.chains.len(), 1);
    }
    /// 保险丝撞上要说：索引被截断 = 候选集不完整。
    ///
    /// mutate: M8 (the truncation flag is never set).
    #[test]
    fn a_small_slot_budget_is_reported_as_truncated() {
        let memory = vec![(0x200000, block(0x200000, 0x100, &[]))];
        let options = PointerScanOptions {
            max_slots: 4,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &options);
        assert!(scan.truncated);
        assert_eq!(scan.slots_scanned, 4);
        assert!(!scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default()).truncated);
    }

    /// 索引只收「值落在可读区间里」的槽——普通数据（0xdeadbeef）不进索引。
    ///
    /// mutate: M9 (every 8-byte word is indexed).
    #[test]
    fn only_plausible_pointers_are_indexed() {
        let memory = vec![(
            0x200000,
            block(
                0x200000,
                0x40,
                &[(0x200000, 0xdead_beef), (0x200008, 0x200000)],
            ),
        )];
        let scan = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert_eq!(scan.slots_scanned, 8);
        assert_eq!(scan.slots_indexed, 1);
    }
}
