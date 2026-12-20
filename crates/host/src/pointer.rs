//! 指针扫描（host 侧）：从目标地址反推「谁指向它」，一路走到静态模块锚。
//!
//! 设计口径（设计案 §5.3 的 pointer 能力、CE 的 Pointer Scan）：
//! - 指针槽按目标自身宽度（64 位 = 8 字节、32 位 = 4 字节）步进读；只看落在**可读区间**里的值——那才可能是指针；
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
    /// 32 位目标（ELF class 1 / PE32，含 WOW64）的指针只占 4 字节，按 8 字节扫会漏链。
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
    /// 索引过的槽数（宽度见 `PointerScanOptions::slot_width`）。
    pub slots_scanned: usize,
    /// 索引过的「像指针的值」条数。
    pub slots_indexed: usize,
    /// 候选集不完整：撞了 `max_slots`，或有区间读不进来（`[vvar]` 这类内核页）。
    pub truncated: bool,
    /// 读失败被跳过的块数（区域消失、内核页 EIO）；`truncated` 因它们置位时看这里。
    pub unreadable_chunks: usize,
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
    modules: &[(u64, u64, u64, String)],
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
                scan.unreadable_chunks += 1;
                // Skipping a chunk loses its slots: the candidate set is incomplete.
                scan.truncated = true;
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

/// 在索引上反推链：从 `target` 出发，逐层找「值落在 `[address - max_offset, address]` 里」
/// 的槽（单侧窗口：指针值 ≤ 当前地址；CE 允许的负偏移这里不搜）。
///
/// 深度优先，**只带当前路径的祖先集**：环被祖先挡住，汇合路径（同一槽经两条不同
/// 路线到达）各自成链。层数到 `max_depth` 即收（上限 64，防递归过深）。
///
/// `max_chains` 是硬闸：撞上就停，结果仍按（深度，模块路径，模块偏移，offsets）排序。
#[must_use]
pub fn find_chains(
    index: &BTreeMap<u64, Vec<u64>>,
    modules: &[(u64, u64, u64, String)],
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
    modules: &[(u64, u64, u64, String)],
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
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, u64, String)> {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())) else {
        return Vec::new();
    };
    module_mappings_from_maps(&maps)
        .into_iter()
        .map(|m| (m.start, m.end, m.base, m.path))
        .collect()
}

/// 一个模块簇：连续映射的区间 + 该簇的起点。
///
/// 链的锚偏移相对**该路径所有簇里最低的起点**算（见 `module_of`），
/// 不是相对槽所在的簇——同一个模块的偏移必须有一种写法。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModuleMapping {
    /// 映射起点。
    pub start: u64,
    /// 映射结束（不含）。
    pub end: u64,
    /// 模块 load base（`start - file_offset`）。
    pub base: u64,
    /// 文件路径。
    pub path: String,
}

/// 从 maps 文本算模块映射（纯函数，便于用合成 maps 钉住「load bias + 连续簇」）。
///
/// 判据：① 路径是普通文件（memfd/anon_inode/deleted/设备不算）；② 映射的 load bias
/// `start - offset` 与该路径可执行映射的 bias **相差不超过八页**——真映像各段的 bias
/// 只差段间对齐填充（几页）；把自身映像 `MAP_PRIVATE` 重映射
/// （哪怕再 `mprotect` 成可执行）到远地址的副本 bias 是天文数字，不是模块的一部分。
/// 每个可执行映射各起一簇（大程序可以有多个可执行段——Node 的主映像与它的代码段
/// 都带执行位），簇只向连续相邻的同路径映射生长、相触的簇合并。
#[cfg(target_os = "linux")]
#[must_use]
pub fn module_mappings_from_maps(maps_text: &str) -> Vec<ModuleMapping> {
    // Segment alignment padding in a real ELF puts a segment's load bias a few
    // pages off the image's (a cargo test binary's .bss sits three pages out);
    // a private re-map at a far address is off by gigabytes. Eight pages of
    // slack tell the two apart.
    const BIAS_SLACK: u64 = 8 * 0x1000;
    let entries = crate::parse_maps(maps_text);
    let bias_of = |entry: &crate::MapEntry| entry.start.saturating_sub(entry.offset);
    // Seed one span per executable mapping; a same-path mapping joins a span
    // when its bias is within a page of the span's executable bias and it is
    // adjacent (or inside).
    // The image's own bias per path = the bias that explains the most mappings of
    // that file, data segments included (ties go to the lowest address). A private
    // re-map of the image is one mapping with a bias of its own; the loaded image
    // has all its segments, which agree. Taking the minimum instead would let a copy at
    // a lower address hijack the image's bias and drop every real anchor.
    let mut image_bias: BTreeMap<&str, u64> = BTreeMap::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.executable && !entry.path.is_empty())
    {
        let bias = bias_of(entry);
        // Every mapping of the file near this bias votes, data segments included:
        // the loaded image has several, a private re-map has one.
        let peers = entries
            .iter()
            .filter(|other| other.path == entry.path)
            .filter(|other| bias_of(other).abs_diff(bias) <= BIAS_SLACK)
            .count();
        let candidate = (peers, entry.start);
        match image_bias.get_mut(entry.path.as_str()) {
            Some(kept) => {
                // Recompute the incumbent's score to compare like with like.
                let incumbent_bias = *kept;
                let incumbent_peers = entries
                    .iter()
                    .filter(|other| other.path == entry.path)
                    .filter(|other| bias_of(other).abs_diff(incumbent_bias) <= BIAS_SLACK)
                    .count();
                let incumbent_start = entries
                    .iter()
                    .find(|other| {
                        other.executable
                            && other.path == entry.path
                            && bias_of(other) == incumbent_bias
                    })
                    .map_or(0, |other| other.start);
                // More peers wins; on a tie the lower address wins.
                if candidate.0 > incumbent_peers
                    || (candidate.0 == incumbent_peers && entry.start < incumbent_start)
                {
                    *kept = bias;
                }
            }
            None => {
                image_bias.insert(entry.path.as_str(), bias);
            }
        }
    }
    // Every executable mapping seeds a span, but only when its load bias is the
    // image's (within a page): a private re-map of the image at a far address,
    // even made executable, has a bias of its own and is not the image.
    let mut spans: Vec<(&str, u64, u64, u64)> = entries
        .iter()
        .filter(|entry| entry.executable && !entry.path.is_empty())
        .filter(|entry| {
            image_bias
                .get(entry.path.as_str())
                .is_some_and(|kept| bias_of(entry).abs_diff(*kept) <= BIAS_SLACK)
        })
        .map(|entry| (entry.path.as_str(), entry.start, entry.end, bias_of(entry)))
        .collect();
    loop {
        let mut grew = false;
        for entry in &entries {
            if entry.path.is_empty() {
                continue;
            }
            let bias = bias_of(entry);
            for span in spans.iter_mut() {
                if span.0 != entry.path || entry.start > span.2 || entry.end < span.1 {
                    continue;
                }
                if bias.abs_diff(span.3) > BIAS_SLACK {
                    continue;
                }
                let new = (span.1.min(entry.start), span.2.max(entry.end));
                if new != (span.1, span.2) {
                    (span.1, span.2) = new;
                    grew = true;
                }
            }
        }
        // Merge spans of one path that now touch or overlap and share a bias.
        let mut merged: Vec<(&str, u64, u64, u64)> = Vec::with_capacity(spans.len());
        for span in spans.iter() {
            match merged.iter_mut().find(|m| {
                m.0 == span.0
                    && span.1 <= m.2
                    && span.2 >= m.1
                    && m.3.abs_diff(span.3) <= BIAS_SLACK
            }) {
                Some(m) => {
                    let new = (m.1.min(span.1), m.2.max(span.2));
                    if new != (m.1, m.2) {
                        (m.1, m.2) = new;
                        grew = true;
                    }
                }
                None => merged.push(*span),
            }
        }
        spans = merged;
        if !grew {
            break;
        }
    }
    spans.sort_by_key(|(path, start, _, _)| (*path, *start));
    let mut out: Vec<ModuleMapping> = Vec::new();
    for (path, start, end, _) in spans {
        // Only a real file is a module: memfd:, anon_inode:, socket:, deleted
        // files and devices all fail this check.
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        out.push(ModuleMapping {
            start,
            end,
            base: start,
            path: path.to_string(),
        });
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

/// 目标进程的指针宽度（Windows）：读第一个模块的 PE 头——`PE32`（Magic `0x10b`）= 32 位
/// （含 WOW64 目标），`PE32+` = 64 位；读不到一律 8。
#[cfg(target_os = "windows")]
fn detect_slot_width(process: &TargetProcess) -> usize {
    let Ok(modules) = process.modules() else {
        return 8;
    };
    for module in &modules {
        let Ok(dos) = process.read_absolute(module.base, 0x40) else {
            continue;
        };
        if dos.get(..2) != Some(b"MZ") {
            continue;
        }
        let Some(pe_offset) = dos.get(0x3c..0x40) else {
            continue;
        };
        let pe_offset =
            u32::from_le_bytes([pe_offset[0], pe_offset[1], pe_offset[2], pe_offset[3]]);
        let Ok(pe) = process.read_absolute(module.base + u64::from(pe_offset), 6) else {
            continue;
        };
        if pe.get(..4) != Some(b"PE\0\0") {
            continue;
        }
        return match pe.get(4..6) {
            Some([0x0b, 0x01]) => 4, // PE32
            _ => 8,                  // PE32+
        };
    }
    8
}

#[cfg(target_os = "windows")]
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, u64, String)> {
    process
        .modules()
        .map(|modules| {
            modules
                .into_iter()
                .map(|m| (m.base, m.base.saturating_add(m.size), m.base, m.path))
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
fn module_of(modules: &[(u64, u64, u64, String)], slot: u64) -> Option<(u64, &String)> {
    let found = modules
        .iter()
        .find(|(start, end, _, _)| *start <= slot && slot < *end)?;
    // The anchor's base is the module's load base (the lowest cluster of that
    // path), not the cluster the slot sits in: offsets stay stable per module.
    let base = modules
        .iter()
        .filter(|(_, _, _, path)| path == &found.3)
        .map(|(_, _, base, _)| *base)
        .min()
        .unwrap_or(found.2);
    Some((base, &found.3))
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
        modules: &[(u64, u64, u64, String)],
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

    fn module() -> Vec<(u64, u64, u64, String)> {
        vec![(0x400000, 0x401000, 0x400000, "/bin/x".to_string())]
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
            (0x400000, 0x401000, 0x400000, "/b/x".to_string()),
            (0x600000, 0x601000, 0x600000, "/a/x".to_string()),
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

    /// 模块映射是**与可执行段连续相邻的同路径簇**，不是同路径的 min..max 包络：
    /// 夹在中间的匿名页把簇截断（簇外的那段不是模块），远地址的私有重映射副本
    /// 不是模块，没有执行映射的数据 mmap 不是模块。
    ///
    /// mutate: M20 (same-path mappings are merged into one envelope) / M24 (the
    /// cluster starts from any mapping, not only an executable one) / M26 (the
    /// load-bias check is dropped, so a far executable re-map becomes a module).
    #[cfg(target_os = "linux")]
    #[test]
    fn module_mappings_follow_the_load_bias() {
        // 主映像四段连续（bash 形态：r-- r-x r-- rw-，.bss 紧贴数据段）；中间一条匿名
        // 映射把它隔开；远地址一条同路径私有映射（隔得更远）；一条无执行映射的数据文件。
        let maps = "00400000-00400800 r--p 00000000 08:01 1 /proc/self/exe\n\
                    00400800-00401000 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    00401000-00401800 r--p 00000800 08:01 1 /proc/self/exe\n\
                    00401800-00402000 rw-p 00001000 08:01 1 /proc/self/exe\n\
                    00402000-00403000 rw-p 0ff00000 08:01 1 /proc/self/exe\n\
                    00403000-00404000 rw-p 00000000 00:00 0\n\
                    00404000-00405000 r--p 00003000 08:01 1 /proc/self/exe\n\
                    7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    7f1000000000-7f1000010000 r--p 00000000 08:01 2 /etc/ld.so.cache\n";
        let mappings = module_mappings_from_maps(maps);
        let covered = |address: u64| {
            mappings
                .iter()
                .any(|m| m.start <= address && address < m.end)
        };
        assert!(
            covered(0x400010) && covered(0x401c10),
            "the image (text + data) is one cluster: {mappings:?}"
        );
        assert!(
            !covered(0x402010),
            "an adjacent same-path mapping with a foreign load bias is not the module: {mappings:?}"
        );
        assert!(
            !covered(0x403010),
            "the anonymous gap is not the module: {mappings:?}"
        );
        assert!(
            !covered(0x404010),
            "a same-path mapping beyond the gap is not the module: {mappings:?}"
        );
        assert!(
            !covered(0x7f0000000000),
            "a far private re-map made executable is not the module: {mappings:?}"
        );
        assert!(
            !covered(0x7f1000000000),
            "a data mmap without an executable mapping is not a module: {mappings:?}"
        );
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        assert_eq!(
            mappings[0].base, 0x400000,
            "load base is the image's lowest page"
        );
    }

    /// 映像 bias 是**大多数可执行映射共享的那个**，不是最低地址的：把自身映像私有重映射
    /// 到**更低**地址并 mprotect 成可执行的副本只有一条映射，不能劫持映像 bias 把主映像
    /// 的 `.bss` 锚全部滤掉。
    ///
    /// mutate: M31 (the image bias is the lowest address instead of the majority).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_low_address_executable_copy_cannot_hijack_the_image_bias() {
        // 主映像在 0x55…（两段可执行、bias 一致）；低地址副本在 0x100000 只有一条 r-xp。
        let maps = "00100000-00101000 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    555555554000-555555555000 r--p 00000000 08:01 1 /proc/self/exe\n\
                    555555555000-555555556000 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    555555556000-555555557000 r--p 00001000 08:01 1 /proc/self/exe\n\
                    555555557000-555555558000 rw-p 00002000 08:01 1 /proc/self/exe\n";
        let mappings = module_mappings_from_maps(maps);
        let covered = |address: u64| {
            mappings
                .iter()
                .any(|m| m.start <= address && address < m.end)
        };
        assert!(
            covered(0x555555557100),
            "the image's data segment must stay a module: {mappings:?}"
        );
        assert!(
            !covered(0x1000100),
            "the low-address executable copy must not be a module: {mappings:?}"
        );
    }

    /// 大程序有**多个可执行簇**（Node 的主映像、它的代码段都带执行位，且 load bias
    /// 全部一致）：每个簇各带自己的数据段；簇之间被匿名页隔开，互不吞并。锚的 base 是
    /// 该路径所有簇里最低的。
    ///
    /// mutate: M28 (only the first executable cluster is kept).
    #[cfg(target_os = "linux")]
    #[test]
    fn every_executable_cluster_keeps_its_own_data() {
        // `/proc/self/exe` stands in for the image: a real file, so the metadata
        // check passes; the shape is Node's (two executable clusters, each with data).
        let maps = "00400000-00401000 r-xp 00000000 08:01 1 /proc/self/exe\n\
                    00401000-00402000 rw-p 00001000 08:01 1 /proc/self/exe\n\
                    00410000-00420000 rw-p 00000000 00:00 0\n\
                    00600000-00680000 r-xp 00200000 08:01 1 /proc/self/exe\n\
                    00680000-006b90000 r--p 00280000 08:01 1 /proc/self/exe\n\
                    006b90000-006ba0000 rw-p 006790000 08:01 1 /proc/self/exe\n";
        let mappings = module_mappings_from_maps(maps);
        let covered = |address: u64| {
            mappings
                .iter()
                .any(|m| m.start <= address && address < m.end)
        };
        assert!(
            covered(0x400100) && covered(0x401100),
            "cluster 1 + its data"
        );
        assert!(
            covered(0x600100) && covered(0x681000) && covered(0x6b95000),
            "cluster 2 + its data: {mappings:?}"
        );
        assert!(!covered(0x415000), "the anonymous gap belongs to neither");
        // Each cluster carries its own start as base; `module_of` resolves an
        // anchor's base to the lowest cluster of that path.
        let slot = 0x6b95000;
        let tuples: Vec<(u64, u64, u64, String)> = mappings
            .iter()
            .map(|m| (m.start, m.end, m.base, m.path.clone()))
            .collect();
        let (base, path) = module_of(&tuples, slot).unwrap();
        assert_eq!(
            base, 0x400000,
            "anchors are relative to the image's load base"
        );
        assert!(path.ends_with("exe"));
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

    /// 读不进来的块（`[vvar]` 这类内核页、被 munmap 的区）被**计数并置 `truncated`**：
    /// 候选集确实不完整，调用方必须看得到。
    ///
    /// mutate: M29 (an unreadable chunk is not counted) / M30 (it does not truncate).
    #[test]
    fn an_unreadable_chunk_is_counted_and_truncates() {
        let memory = [
            (0x200000, block(0x200000, 0x40, &[])),
            (0x300000, block(0x300000, 0x40, &[])),
        ];
        let regions: Vec<Region> = memory
            .iter()
            .map(|(start, bytes)| Region {
                start: *start,
                end: *start + bytes.len() as u64,
            })
            .collect();
        // The second block reads as None, like [vvar] does.
        let read = |address: u64, length: usize| -> Option<Vec<u8>> {
            memory
                .iter()
                .find(|(start, bytes)| {
                    *start == address && bytes.len() >= length && *start != 0x300000
                })
                .map(|(_, bytes)| bytes[..length].to_vec())
        };
        let options = PointerScanOptions {
            chunk_bytes: 0x40,
            ..PointerScanOptions::default()
        };
        let scan = scan_in(&regions, &read, &[], 0x200000, &options);
        assert_eq!(scan.slots_scanned, 8, "the readable block is still scanned");
        assert_eq!(scan.unreadable_chunks, 1);
        assert!(scan.truncated);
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

    /// 锚的 `module_offset` 相对模块 **load base**，不是所在映射的起点：
    /// 数据段映射从 load base + 0x1000 起，里面的槽偏移要算上这 0x1000。
    ///
    /// mutate: M27 (the anchor base is the mapping start instead of the load base).
    #[test]
    fn anchor_offsets_are_relative_to_the_load_base() {
        let modules = vec![(0x401000, 0x402000, 0x400000, "/bin/x".to_string())];
        let memory = vec![
            (0x401000, block(0x401000, 0x1000, &[(0x401100, 0x200000)])),
            (0x200000, block(0x200000, 0x40, &[])),
        ];
        let scan = scan_mem(&memory, &modules, 0x200000, &PointerScanOptions::default());
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].anchor.module_base, 0x400000);
        assert_eq!(scan.chains[0].anchor.module_offset, 0x1100);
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
