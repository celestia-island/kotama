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

use std::collections::{BTreeMap, HashSet};

use crate::scanner::Region;
use crate::{HostError, TargetProcess};

/// 指针扫描参数。
#[derive(Clone, Debug)]
pub struct PointerScanOptions {
    /// 链的最大层数（1 = 静态槽直接指向目标附近；实现上限 64）。
    pub max_depth: usize,
    /// 指针值可以落在目标之前的多少字节内（「字段偏移」的搜索宽度）。
    pub max_offset: u64,
    /// 索引的槽数上限——撞上即停并标 `truncated`。
    pub max_slots: usize,
    /// 返回链的条数上限。
    pub max_chains: usize,
    /// 指针槽宽度：8 = 64 位目标，4 = 32 位目标；0 = 自动探测。
    ///
    /// 32 位目标（ELF class 1 / WOW64）的指针只占 4 字节，按 8 字节扫会漏链。
    pub slot_width: usize,
    /// 单次读取的块大小——区间按块读，大区不再被整块丢弃。
    pub chunk_bytes: usize,
}

impl Default for PointerScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_offset: 0x1000,
            max_slots: 100_000_000,
            max_chains: 256,
            slot_width: 0,
            chunk_bytes: 64 * 1024 * 1024,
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
    let mut options = options.clone();
    if options.slot_width != 4 && options.slot_width != 8 {
        options.slot_width = detect_slot_width(process);
    }
    Ok(scan_in(&regions, &read, &modules, target, &options))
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
    let width = if options.slot_width == 4 { 4 } else { 8 };
    let chunk = options.chunk_bytes.max(width);
    let mut index: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for region in regions {
        let size = usize::try_from(region.size()).unwrap_or(usize::MAX);
        let mut offset = 0usize;
        while offset < size {
            let take = chunk.min(size - offset);
            let start = region.start + offset as u64;
            // A failed chunk is skipped (region vanished or unreadable); the rest
            // of the region is still tried in the next chunk.
            let Some(bytes) = read(start, take) else {
                offset += take;
                continue;
            };
            let mut inner = 0usize;
            while let Some(window) = bytes.get(inner..inner.saturating_add(width)) {
                if scan.slots_scanned >= options.max_slots {
                    scan.truncated = true;
                    return index;
                }
                let value = if width == 4 {
                    let mut raw = [0u8; 4];
                    raw.copy_from_slice(window);
                    u64::from(u32::from_le_bytes(raw))
                } else {
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(window);
                    u64::from_le_bytes(raw)
                };
                let slot = start + inner as u64;
                scan.slots_scanned += 1;
                if in_regions(regions, value, 1) {
                    index.entry(value).or_default().push(slot);
                    scan.slots_indexed += 1;
                }
                inner += width;
            }
            offset += take;
        }
    }
    index
}

/// 在索引上反推链：从 `target` 出发，逐层找「指向它（±max_offset）」的槽。
///
/// 深度优先，**只带当前路径的祖先集**：环被祖先挡住，汇合路径（同一槽经两条不同
/// 路线到达）各自成链。层数到 `max_depth` 即收（上限 64，防递归过深）。
///
/// `max_chains` 是硬闸：撞上就停，结果仍按（深度，模块路径，模块偏移，offsets）排序。
#[must_use]
pub fn find_chains(
    index: &BTreeMap<u64, Vec<u64>>,
    modules: &[(u64, u64, String)],
    target: u64,
    options: &PointerScanOptions,
) -> Vec<PointerChain> {
    let mut chains: Vec<PointerChain> = Vec::new();
    let mut ancestors: HashSet<u64> = HashSet::new();
    ancestors.insert(target);
    let mut tail: Vec<u64> = Vec::new();
    let depth_cap = options.max_depth.min(64);
    walk(
        index,
        modules,
        target,
        0,
        depth_cap,
        &mut tail,
        &mut ancestors,
        options.max_offset,
        options.max_chains,
        &mut chains,
    );
    sort_chains(&mut chains);
    chains
}

#[allow(clippy::too_many_arguments)]
fn walk(
    index: &BTreeMap<u64, Vec<u64>>,
    modules: &[(u64, u64, String)],
    address: u64,
    depth: usize,
    depth_cap: usize,
    tail: &mut Vec<u64>,
    ancestors: &mut HashSet<u64>,
    max_offset: u64,
    max_chains: usize,
    chains: &mut Vec<PointerChain>,
) {
    if depth >= depth_cap || chains.len() >= max_chains {
        return;
    }
    let low = address.saturating_sub(max_offset);
    for (&value, slots) in index.range(low..=address) {
        let offset = address - value;
        for &slot in slots {
            if ancestors.contains(&slot) {
                continue;
            }
            tail.insert(0, offset);
            if let Some((base, path)) = module_of(modules, slot) {
                if chains.len() < max_chains {
                    chains.push(PointerChain {
                        anchor: StaticAnchor {
                            module_path: path.clone(),
                            module_base: base,
                            module_offset: slot - base,
                        },
                        offsets: tail.clone(),
                    });
                }
            } else {
                ancestors.insert(slot);
                walk(
                    index,
                    modules,
                    slot,
                    depth + 1,
                    depth_cap,
                    tail,
                    ancestors,
                    max_offset,
                    max_chains,
                    chains,
                );
                ancestors.remove(&slot);
            }
            tail.remove(0);
        }
        if chains.len() >= max_chains {
            return;
        }
    }
}
/// 模块区间（Linux：**每条真实文件的映射**，相邻同路径合并；Windows：映像 base/size）。
///
/// 不用同路径的 min..max 包络：包络会把夹在两次映射之间的堆包进来，把堆上的槽
/// 说成模块锚（一个进程的 [heap] 就落在主映像两次映射之间）。memfd / deleted /
/// anon_inode / socket / 设备这类没有稳定身份或不是普通文件的映射也不算模块。
#[cfg(target_os = "linux")]
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, String)> {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())) else {
        return Vec::new();
    };
    module_ranges_from_maps(&maps)
}

/// 从 maps 文本算模块区间（纯函数，便于用合成 maps 钉住「按映射而非包络」）。
///
/// 一个路径只有在**有一段可执行映射**时才算模块：否则 mmap 出来的数据文件
/// （locale-archive、gconv-modules.cache 这类）会被当成静态锚的家。
#[cfg(target_os = "linux")]
#[must_use]
pub fn module_ranges_from_maps(maps_text: &str) -> Vec<(u64, u64, String)> {
    let entries = crate::parse_maps(maps_text);
    let executable_paths: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter(|entry| entry.executable && !entry.path.is_empty())
        .map(|entry| entry.path.as_str())
        .collect();
    let mut out: Vec<(u64, u64, String)> = Vec::new();
    for entry in &entries {
        let path = entry.path.as_str();
        // [vdso] / [stack] / [heap] are pseudo-mappings with no stable identity.
        if path.is_empty() || path.starts_with('[') || !executable_paths.contains(path) {
            continue;
        }
        // Only a real file is a module: memfd:, anon_inode:, socket:, deleted
        // files and devices all fail this check.
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        match out.last_mut() {
            Some(last) if last.2 == path && last.1 == entry.start => last.1 = entry.end,
            _ => out.push((entry.start, entry.end, path.to_string())),
        }
    }
    out
}

/// 目标进程的指针宽度：Linux 读主映像的 ELF class（1 = 32 位，2 = 64 位）；
/// 读不到或者 Windows 一律 8。
#[cfg(target_os = "linux")]
fn detect_slot_width(process: &TargetProcess) -> usize {
    use std::io::Read;
    let mut header = [0u8; 5];
    let Ok(mut file) = std::fs::File::open(format!("/proc/{}/exe", process.pid())) else {
        return 8;
    };
    if file.read_exact(&mut header).is_err() || &header[..4] != b"\x7fELF" {
        return 8;
    }
    if header[4] == 1 {
        4
    } else {
        8
    }
}

#[cfg(target_os = "windows")]
fn detect_slot_width(_process: &TargetProcess) -> usize {
    8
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
                .find(|(start, bytes)| {
                    *start <= address
                        && address.saturating_add(length as u64) <= *start + bytes.len() as u64
                })
                .map(|(start, bytes)| {
                    let offset = usize::try_from(address - start).unwrap();
                    bytes[offset..offset + length].to_vec()
                })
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

    /// 模块的结束地址不属于模块（`slot < end`）：末址上的槽不是静态锚。
    ///
    /// mutate: M14 (the module end is treated as inside).
    #[test]
    fn a_slot_at_the_module_end_is_not_an_anchor() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[])),
            (0x401000, block(0x401000, 0x40, &[(0x401000, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let scan = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert!(scan.chains.is_empty(), "{:?}", scan);
    }

    /// 指针指向区域尾部附近（值在区内，但值+8 出界）仍是合法候选：
    /// 索引只要求「值本身落在可读区里」。
    ///
    /// mutate: M13 (the width is added to the containment check).
    #[test]
    fn a_pointer_near_a_region_end_is_still_indexed() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x20000c)])),
            (0x200000, block(0x200000, 0x10, &[])),
        ];
        let scan = scan_mem(&memory, &module(), 0x20000c, &PointerScanOptions::default());
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].offsets, vec![0]);
    }

    /// 环路里的同一个槽只展开一次：链不会因遍历路径不同而重复。
    ///
    /// mutate: M6 (the visited set is not consulted).
    #[test]
    fn cycles_do_not_duplicate_chains() {
        // S -> H1 <-> H2，target 是 H2；只有 S 是静态锚。
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x200000)])),
            (
                0x200000,
                block(
                    0x200000,
                    0x40,
                    &[(0x200000, 0x200010), (0x200010, 0x200000)],
                ),
            ),
        ];
        let options = PointerScanOptions {
            max_offset: 0,
            max_depth: 4,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200010, &options);
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].offsets, vec![0, 0]);
    }

    /// 阈值为 0 就是 0：链数上限与槽预算在 0 处也得守（检查在计数/入列之前）。
    ///
    /// mutate: M15 (the slot budget is off by one) / M16 (the chain cap is off by one).
    #[test]
    fn zero_budgets_are_honoured() {
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let no_chains = PointerScanOptions {
            max_chains: 0,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &no_chains);
        assert!(scan.chains.is_empty(), "{:?}", scan);
        let no_slots = PointerScanOptions {
            max_slots: 0,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &no_slots);
        assert_eq!(scan.slots_scanned, 0);
        assert!(scan.truncated);
        assert!(scan.chains.is_empty());
    }

    /// 模块区间是**每条映射**，不是同路径的 min..max 包络：夹在两次映射之间的堆
    /// 不是模块。
    ///
    /// mutate: M20 (same-path mappings are merged into one envelope) / M24 (any
    /// mapping of a real file counts, executable or not).
    #[cfg(target_os = "linux")]
    #[test]
    fn module_ranges_are_per_mapping_not_per_path_envelope() {
        // 主映像两段（可执行 + 数据），中间是一条匿名映射（堆），再来一段远端映射。
        let maps = "00400000-00400800 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    00400800-00401000 r--p 00001000 08:01 1 /proc/self/exe\n\
                    00401000-00402000 rw-p 00000000 00:00 0\n\
                    00402000-00403000 r--p 00002000 08:01 1 /proc/self/exe\n\
                    00500000-00501000 r--p 00000000 08:01 2 /proc/self/cmdline\n";
        let ranges = module_ranges_from_maps(maps);
        let covered = |address: u64| {
            ranges
                .iter()
                .any(|(start, end, _)| *start <= address && address < *end)
        };
        assert!(
            covered(0x400010),
            "the image mapping is a module: {ranges:?}"
        );
        assert!(
            !covered(0x401000),
            "the anonymous gap must not be: {ranges:?}"
        );
        assert!(
            covered(0x402010),
            "the far mapping is still that module: {ranges:?}"
        );
        assert!(
            !covered(0x500000),
            "a non-executable data mmap is not a module: {ranges:?}"
        );
    }

    /// 32 位目标用 4 字节槽：8 字节读会把两个相邻 32 位值粘成一个不存在的指针。
    ///
    /// mutate: M21 (the slot width is ignored).
    #[test]
    fn a_32_bit_target_uses_four_byte_slots() {
        let memory = vec![
            (0x400000, block(0x400000, 0x10, &[(0x400004, 0x20_0008)])),
            (0x200000, block(0x200000, 0x10, &[])),
        ];
        let narrow = PointerScanOptions {
            slot_width: 4,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200008, &narrow);
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].anchor.module_offset, 4);
        assert_eq!(scan.chains[0].offsets, vec![0]);
        let wide = PointerScanOptions::default();
        assert!(
            scan_mem(&memory, &module(), 0x2000_0008, &wide)
                .chains
                .is_empty(),
            "8-byte slots cannot see the 4-byte pointer"
        );
    }

    /// 大区按块读：一整段 64 字节的区域被切成 4 块，8 个槽一个不漏。
    ///
    /// mutate: M22 (only the first chunk of a region is read).
    #[test]
    fn a_region_is_read_in_chunks() {
        let memory = vec![(0x200000, block(0x200000, 64, &[]))];
        let options = PointerScanOptions {
            chunk_bytes: 16,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &options);
        assert_eq!(scan.slots_scanned, 8);
        assert!(!scan.truncated);
    }

    /// 同一个槽经两条不同地址到达时，两条链都成立：祖先集只挡环，不剪汇合。
    ///
    #[test]
    fn convergent_chains_are_not_pruned() {
        // S -> B1；B1 存 T-0x20（链 [0,0x20]），B2=B1+8 存 T-0x10（链 [8,0x10]）。
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &[(0x400100, 0x20_0000)])),
            (
                0x200000,
                block(
                    0x200000,
                    0x40,
                    &[(0x200000, 0x2f_ffe0), (0x200008, 0x2f_fff0)],
                ),
            ),
            (0x2ff000, block(0x2ff000, 0x1000, &[])),
            (0x300000, block(0x300000, 0x40, &[])),
        ];
        let options = PointerScanOptions {
            max_offset: 0x20,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x300000, &options);
        let offsets: Vec<Vec<u64>> = scan.chains.iter().map(|c| c.offsets.clone()).collect();
        assert!(
            offsets.contains(&vec![0, 0x20]) && offsets.contains(&vec![8, 0x10]),
            "both convergent chains must be returned, got {offsets:?}"
        );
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
