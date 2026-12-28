//! 指针扫描（host 侧）：从目标地址反推「谁指向它」，一路走到静态模块锚。
//!
//! 设计口径（设计案 §5.3 的 pointer 能力、CE 的 Pointer Scan）：
//! - 指针槽按目标自身宽度（64 位 = 8 字节、32 位 = 4 字节）步进读；只看落在**可读区间**里的值——那才可能是指针；
//! - **静态锚 = 模块内的槽位**（含 .data / .rodata 这似的数据映射，按路径归组）；
//!   链根不在模块里就不返回——CE 的扫描也是「静态基址 + 偏移」这一条形态；
//! - `offsets` 语义：`p = 模块基址 + module_offset`；然后对每段偏移
//!   `p = read_u64(p) + o`，结束时 `p == target`——最后一段就是「字段偏移」，与 CE 同义；
//! - 一切遍历都带 `visited`，环不会把 BFS 挂住；候选与结果都设上限，撞上就把原因位置上去（`slots_truncated` / `visits_truncated` / `unreadable_pages`），`truncated` 是它们的或。
//!
//! 确定性：结果按（深度，模块路径，模块偏移，offsets）升序——同一内存两次输出逐字节相同。

use std::collections::BTreeMap;

use crate::scanner::Region;
use crate::{HostError, TargetProcess};

/// 页级重试的单位：块读失败时按页读，洞只丢洞那几页（与扫描同一规则）。
const PAGE_BYTES: usize = 4096;

/// 指针扫描参数。
#[derive(Clone, Debug)]
pub struct PointerScanOptions {
    /// 链的最大层数（1 = 静态槽直接指向目标附近；实现上限 64）。
    pub max_depth: usize,
    /// 指针值可以落在目标之前的多少字节内（「字段偏移」的搜索宽度）。
    pub max_offset: u64,
    /// 索引的槽数上限——撞上即停并置 `slots_truncated`。
    pub max_slots: usize,
    /// 返回链的条数上限。
    pub max_chains: usize,
    /// 指针槽宽度：8 = 64 位目标，4 = 32 位目标；0 = 自动探测。
    ///
    /// 32 位目标（ELF class 1 / PE32，含 WOW64）的指针只占 4 字节，按 8 字节扫会漏链。
    pub slot_width: usize,
    /// 单次读取的块大小——区间按块读（块读失败按页重试，见 `build_index`），大区不再被整块丢弃。
    pub chunk_bytes: usize,
    /// 反推时最多展开多少个「地址 × 指向它的槽」对——撞上就停并置 `visits_truncated`。
    ///
    /// 大堆上的指针图是指数宽的：一个 20M 槽的 Node 进程能走出亿万条路径，
    /// `max_chains` 挡在「找到足够多」之后，这个挡在「找了太久」之前。
    pub max_visits: usize,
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
            max_visits: 2_000_000,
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
    /// 候选集不完整：**任一种原因**置位（`slots_truncated` / `visits_truncated` /
    /// `unreadable_pages > 0`）——就是它们的或；看原因位，别把这个旗当成唯一线索。
    pub truncated: bool,
    /// 索引撞了 `max_slots`：槽数到上限就停（`slots_scanned` 是量到的槽数）。
    pub slots_truncated: bool,
    /// 反推撞了 `max_visits`：展开到上限就停（`visits` 是展开数）。
    pub visits_truncated: bool,
    /// 读失败被跳过的**页**数：整块读失败后按页重试，读不进的那几页记在这里（区域消失、
    /// 内核页 EIO 都是这种）；`truncated` 因它们置位时看这里。
    pub unreadable_pages: usize,
    /// 反推时展开的「地址 × 槽」对数。
    pub visits: usize,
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

/// 在给出的区间上跑一遍：建索引 → 反推链。整块读失败就按页重试，读不进的页被计数
/// （`unreadable_pages`，`truncated` 是它 > 0 的或；不跳过整块）。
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
    let (chains, visits, budget_hit) = find_chains(&index, modules, target, options);
    scan.chains = chains;
    scan.visits = visits;
    if budget_hit {
        scan.visits_truncated = true;
    }
    // One aggregate for callers that only ask whether the answer is complete, derived
    // from the causes so no branch can set one and forget the other.
    scan.truncated = scan.slots_truncated || scan.visits_truncated || scan.unreadable_pages > 0;
    scan
}

/// 建成「指针值 → 槽列表」的反向索引。
///
/// 只有值落在某个可读区间里的槽才进索引（那才可能是指针）；同值多槽全部留存。
/// 建索引是整条车道里唯一一次全量读，之后的反推只在索引上走。
///
/// `scan_in` 的两步之一：两步都只置**原因位**，聚合的 `truncated` 由 `scan_in` 结算。
#[must_use]
pub(crate) fn build_index(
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
            if let Some(bytes) = read(start, take) {
                if index_chunk(&mut index, regions, start, &bytes, width, options, scan) {
                    return index;
                }
                offset += take;
                continue;
            }
            // A chunk can span a hole (a page that is gone inside a merged mapping, or a
            // kernel page): retry page by page, so only the hole's pages are lost - the
            // same rule the scanner follows. A chunk lost whole was the candidate set
            // lying about its own completeness.
            //
            // Pages start on page boundaries and the slot width divides a page (4 and 8 both
            // divide 4096), so the page retry indexes exactly the slots a whole-chunk read
            // would have. A `chunk_bytes` that is not a page multiple would start its page
            // slices off the OS page boundaries, which can only make reads fail more; the
            // slot grid itself is unaffected. The default chunk (64 MiB) is a page multiple.
            let mut page = 0usize;
            while page < take {
                let at = start + page as u64;
                let len = (take - page).min(PAGE_BYTES);
                match read(at, len) {
                    Some(bytes) => {
                        if index_chunk(&mut index, regions, at, &bytes, width, options, scan) {
                            return index;
                        }
                    }
                    None => {
                        // Losing a page still loses its slots: the count is what sets `truncated`.
                        scan.unreadable_pages += 1;
                    }
                }
                page += len;
            }
            offset += take;
        }
    }
    index
}

/// Index one readable piece of memory; `true` when the slot budget is hit (stop scanning).
fn index_chunk(
    index: &mut BTreeMap<u64, Vec<u64>>,
    regions: &[Region],
    start: u64,
    bytes: &[u8],
    width: usize,
    options: &PointerScanOptions,
    scan: &mut PointerScan,
) -> bool {
    let mut inner = 0usize;
    while let Some(window) = bytes.get(inner..inner.saturating_add(width)) {
        if scan.slots_scanned >= options.max_slots {
            scan.slots_truncated = true;
            return true;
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
    false
}

/// 在索引上反推链：从 `target` 出发，逐层找「值落在 `[address - max_offset, address]` 里」
/// 的槽（单侧窗口：指针值 ≤ 当前地址；CE 允许的负偏移这里不搜）。
///
/// 广度优先（浅链先出），每个前沿节点**只带自己的祖先集**：环被祖先挡住，汇合
/// 路径（同一槽经两条不同路线到达）各自成链。层数到 `max_depth` 即收（上限 64），
/// 展开量到 `max_visits` 即停并置 `visits_truncated`。
///
/// `max_chains` 是硬闸：撞上就停，结果仍按（深度，模块路径，模块偏移，offsets）排序。
///
/// `scan_in` 的两步之一：返回的 `budget_hit` 由 `scan_in` 折成 `visits_truncated`。
#[must_use]
pub(crate) fn find_chains(
    index: &BTreeMap<u64, Vec<u64>>,
    modules: &[(u64, u64, u64, String)],
    target: u64,
    options: &PointerScanOptions,
) -> (Vec<PointerChain>, usize, bool) {
    // Breadth-first over (address, offsets, ancestors): every one-level chain
    // comes out before any two-level walk starts, so the budget is spent where
    // chains are cheapest; each frontier node carries its own ancestors, so a
    // cycle is cut while a convergent path is kept.
    let depth_cap = options.max_depth.min(64);
    let mut chains: Vec<PointerChain> = Vec::new();
    let mut visits = 0usize;
    let mut frontier: Vec<(u64, Vec<u64>, Vec<u64>)> = vec![(target, Vec::new(), vec![target])];
    for _depth in 0..depth_cap {
        if frontier.is_empty() || chains.len() >= options.max_chains {
            break;
        }
        let mut next: Vec<(u64, Vec<u64>, Vec<u64>)> = Vec::new();
        for (address, tail, ancestors) in &frontier {
            let address = *address;
            let low = address.saturating_sub(options.max_offset);
            for (&value, slots) in index.range(low..=address) {
                let offset = address - value;
                for &slot in slots {
                    if visits >= options.max_visits {
                        sort_chains(&mut chains);
                        return (chains, visits, true);
                    }
                    visits += 1;
                    if ancestors.contains(&slot) {
                        continue;
                    }
                    let mut offsets = Vec::with_capacity(tail.len() + 1);
                    offsets.push(offset);
                    offsets.extend_from_slice(tail);
                    match module_of(modules, slot) {
                        Some((base, path)) => {
                            // The cap is checked BEFORE recording: `--limit 0` means
                            // zero chains, not one.
                            if chains.len() >= options.max_chains {
                                sort_chains(&mut chains);
                                return (chains, visits, false);
                            }
                            chains.push(PointerChain {
                                anchor: StaticAnchor {
                                    module_path: path.clone(),
                                    module_base: base,
                                    module_offset: slot - base,
                                },
                                offsets,
                            });
                        }
                        None => {
                            let mut branch = ancestors.clone();
                            branch.push(slot);
                            next.push((slot, offsets, branch));
                        }
                    }
                }
            }
        }
        frontier = next;
    }
    sort_chains(&mut chains);
    (chains, visits, false)
}

/// 模块区间（Linux：**每条真实文件的映射**，相邻同路径合并；Windows：映像 base/size）。
///
/// 不用同路径的 min..max 包络：包络会把夹在两次映射之间的堆包进来，把堆上的槽
/// 说成模块锚（一个进程的 [heap] 就落在主映像两次映射之间）。memfd / deleted /
/// anon_inode / socket / 设备这类没有稳定身份或不是普通文件的映射也不算模块。
#[cfg(target_os = "linux")]
fn module_ranges(process: &TargetProcess) -> Vec<(u64, u64, u64, String)> {
    let Ok(maps) = process.maps_text() else {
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
    /// 映像 base = 最低映射地址（PIE 与 ET_EXEC 同一条规则；不是 `start - p_vaddr`，
    /// 那对 ET_EXEC 会减成 0）。
    pub base: u64,
    /// 文件路径。
    pub path: String,
}

/// 一个 ELF 的程序头给出的 PT_LOAD 布局：各段 `(vaddr, filesz, memsz)`。
///
/// 映射归属**由文件回答，不由 maps 启发式回答**：真映像的 maps 必须恰好覆盖这些段
/// （按 bias 平移、允许相邻合并）；把同一文件再映射一遍——哪怕按段精确映射——
/// 它的区间集合与 PT_LOAD 对不上（多页/少页/错位），就不是模块。
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfLoads {
    /// PT_LOAD 段的 `(p_vaddr, p_offset, p_filesz, p_memsz, p_flags)`，按 vaddr 升序。
    ///
    /// 覆盖校验看 `p_filesz`：`.bss` 在 `p_memsz` 里但不在任何文件映射里（它是紧随
    /// 其后的匿名页），拿 memsz 去对 maps 会永远多出一截。`p_memsz` 用来把锚区间
    /// 延伸到 `.bss` 尾——那里的静态变量也是锚。`p_offset` 用来核对映射的文件偏移，
    /// `p_flags`（PF_X = 1）确认一条映射不跨过保护不同的段。
    pub segments: Vec<Segment>,
}

/// 程序头表读取上限：真实 ELF 的 phdr 表只有几百字节；上限只防畸形头部
/// （`e_phoff` 与表长都受它约束）。
#[cfg(target_os = "linux")]
const MAX_PHDR_BYTES: u64 = 1024 * 1024;

/// 从 ELF 文件字节读出 PT_LOAD 布局（ELF32/ELF64 都认；不是 ELF 返回 `None`）。
#[cfg(target_os = "linux")]
#[must_use]
pub fn elf_loads(bytes: &[u8]) -> Option<ElfLoads> {
    if bytes.get(..4) != Some(b"\x7fELF") {
        return None;
    }
    let class = bytes[4];
    let little = bytes.get(5) == Some(&1);
    let (phoff, phentsize, phnum) = header_fields(bytes, class, little)?;
    let table_len = u64::from(phentsize) * u64::from(phnum);
    let start = usize::try_from(phoff).ok()?;
    let end = start.checked_add(usize::try_from(table_len).ok()?)?;
    let table = bytes.get(start..end)?;
    Some(ElfLoads {
        segments: parse_segments(class, little, table, phentsize, phnum)?,
    })
}

/// 从**文件**读 PT_LOAD 布局：只读 ehdr 与程序头表，绝不整读文件。
///
/// 映像文件可能有数 GiB（资源包、数据库、日志），整读一次就会把工具喂成 OOM；
/// 而 `elf_loads` 只需要 `e_phoff` 处的那张表。
#[cfg(target_os = "linux")]
#[must_use]
pub fn elf_loads_from_path(path: &str) -> Option<ElfLoads> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 64];
    let read = file.read(&mut header).ok()?;
    if read < 64 || &header[..4] != b"\x7fELF" {
        return None;
    }
    let class = header[4];
    let little = header[5] == 1;
    let (phoff, phentsize, phnum) = header_fields(&header, class, little)?;
    let table_len = u64::from(phentsize) * u64::from(phnum);
    if table_len == 0 || table_len > MAX_PHDR_BYTES || phoff > MAX_PHDR_BYTES {
        return None;
    }
    // The offset must be inside the file and bounded: allocating `phoff + len`
    // on a header-controlled offset is an allocation of whatever the header
    // says.
    let file_len = file.metadata().ok()?.len();
    if phoff.checked_add(table_len)? > file_len {
        return None;
    }
    let mut table = vec![0u8; usize::try_from(table_len).ok()?];
    file.seek(SeekFrom::Start(phoff)).ok()?;
    file.read_exact(&mut table).ok()?;
    Some(ElfLoads {
        segments: parse_segments(class, little, &table, phentsize, phnum)?,
    })
}

/// ehdr 的三个字段：程序头表位置、条目大小、条目数。
#[cfg(target_os = "linux")]
fn header_fields(bytes: &[u8], class: u8, little: bool) -> Option<(u64, u16, u16)> {
    let u16_at = |offset: usize| -> Option<u16> {
        let raw = bytes.get(offset..offset + 2)?;
        Some(if little {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            u16::from_be_bytes([raw[0], raw[1]])
        })
    };
    let u32_at = |offset: usize| -> Option<u32> {
        let raw = bytes.get(offset..offset + 4)?;
        Some(if little {
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        } else {
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
        })
    };
    let u64_at = |offset: usize| -> Option<u64> {
        let raw = bytes.get(offset..offset + 8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(raw);
        Some(if little {
            u64::from_le_bytes(array)
        } else {
            u64::from_be_bytes(array)
        })
    };
    match class {
        1 => Some((u64::from(u32_at(0x1c)?), u16_at(0x2a)?, u16_at(0x2c)?)),
        2 => Some((u64_at(0x20)?, u16_at(0x36)?, u16_at(0x38)?)),
        _ => None,
    }
}

/// 一个 PT_LOAD 段：`(p_vaddr, p_offset, p_filesz, p_memsz, p_flags)`。
#[cfg(target_os = "linux")]
type Segment = (u64, u64, u64, u64, u32);

/// 从程序头表字节里取 PT_LOAD 段（`table` 从 `e_phoff` 开始）。
#[cfg(target_os = "linux")]
fn parse_segments(
    class: u8,
    little: bool,
    table: &[u8],
    phentsize: u16,
    phnum: u16,
) -> Option<Vec<Segment>> {
    let u32_at = |offset: usize| -> Option<u32> {
        let raw = table.get(offset..offset + 4)?;
        Some(if little {
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        } else {
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
        })
    };
    let u64_at = |offset: usize| -> Option<u64> {
        let raw = table.get(offset..offset + 8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(raw);
        Some(if little {
            u64::from_le_bytes(array)
        } else {
            u64::from_be_bytes(array)
        })
    };
    let mut segments = Vec::new();
    for index in 0..u64::from(phnum) {
        let header = usize::try_from(index * u64::from(phentsize)).ok()?;
        if u32_at(header)? != 1 {
            continue; // PT_LOAD
        }
        // p_filesz, never p_memsz: the .bss tail is anonymous (no file mapping).
        let (vaddr, offset, filesz, memsz, flags) = if class == 1 {
            (
                u64::from(u32_at(header + 0x8)?),
                u64::from(u32_at(header + 0x4)?),
                u64::from(u32_at(header + 0x10)?),
                u64::from(u32_at(header + 0x14)?),
                u32_at(header + 0x18)?,
            )
        } else {
            (
                u64_at(header + 0x10)?,
                u64_at(header + 0x8)?,
                u64_at(header + 0x20)?,
                u64_at(header + 0x28)?,
                u32_at(header + 0x4)?,
            )
        };
        segments.push((vaddr, offset, filesz, memsz, flags));
    }
    segments.sort_by_key(|(vaddr, _, _, _, _)| *vaddr);
    Some(segments)
}
/// 把区间按页对齐、相邻合并——maps 的样子。
#[cfg(target_os = "linux")]
fn page_merge(spans: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = spans
        .iter()
        // Saturating on both ends: a malformed header can put a segment's end past
        // the address space, and the rounding must not panic on it.
        .map(|(start, end)| (start & !0xfff, end.saturating_add(0xfff) & !0xfff))
        .collect();
    sorted.sort_by_key(|(start, _)| *start);
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for span in sorted {
        match merged.last_mut() {
            Some(last) if span.0 <= last.1 => last.1 = last.1.max(span.1),
            _ => merged.push(span),
        }
    }
    merged
}
/// maps 里一组区间是否就是 PT_LOAD 布局（按 bias 平移）。
///
/// **精确的 page-merged 相等**，不是「每段都在某个区间里」：整文件一条私有重映射
/// 会把全部段都盖住、通过覆盖式校验，然后在随机地址上冒充静态锚；真映像有每条
/// PT_LOAD 一条区间，段之间有 loader 的对齐空隙，整块副本没有这些空隙。
#[cfg(target_os = "linux")]
#[must_use]
pub fn matches_elf_loads(loads: &ElfLoads, entries: &[&crate::MapEntry], bias: u64) -> bool {
    // ① Exact page-merged equality: a real image has one span per PT_LOAD file
    // range with the loader's alignment gaps.
    let expected: Vec<(u64, u64)> = loads
        .segments
        .iter()
        // Saturating: a malformed header can put p_vaddr+p_filesz past the end of
        // the address space, and a matcher must reject that rather than panic.
        .map(|(vaddr, _offset, filesz, _memsz, _flags)| {
            (
                bias.saturating_add(*vaddr),
                bias.saturating_add(*vaddr).saturating_add(*filesz),
            )
        })
        .collect();
    let spans: Vec<(u64, u64)> = entries.iter().map(|e| (e.start, e.end)).collect();
    if page_merge(&spans) != page_merge(&expected) {
        return false;
    }
    // ② A single mapping must not cross segments with different p_flags, and its
    // executable bit must match the segments it covers. The loader only ever
    // merges areas that share protection; a whole-file private copy (even of a
    // page-contiguous image) is one mapping over the whole flag mix.
    //
    // ③ The mapping's file offset must line up with the segment it covers:
    // address `A` in the image corresponds to file offset `A - bias - p_vaddr +
    // p_offset`. A copy that maps pages at offsets of its own choosing (e.g. page
    // at 0x3000 mapped from 0x3000 where the segment says 0x2000) is not the
    // loader's mapping of that image. NOTE: a copy that gets every page's offset
    // and protection right is indistinguishable from a second, private load of
    // the same file at the maps level — the scan does not claim to tell those
    // apart; it claims only that the *shape* matches the ELF's own layout.
    for entry in entries {
        // ②+③ Per page: the page must belong to a PT_LOAD segment of the same
        // `p_flags` as every other page of this mapping, and its file offset must
        // be the one that segment prescribes: `A - bias - p_vaddr + p_offset`.
        // The loader only merges areas with the same protection and continuous
        // file offsets; a copy that splits the file per segment but invents an
        // offset for a later page is not the loader's mapping of that image.
        let mut seen_flags: Option<u32> = None;
        let mut page = entry.start & !0xfff;
        while page < entry.end {
            let Some(image_addr) = page.checked_sub(bias) else {
                return false;
            };
            let mut matched: Option<(u64, u64, u32)> = None;
            for (vaddr, offset, filesz, _memsz, flags) in &loads.segments {
                let seg_start = bias.saturating_add(*vaddr) & !0xfff;
                let seg_end = bias
                    .saturating_add(*vaddr)
                    .saturating_add(*filesz)
                    .saturating_add(0xfff)
                    & !0xfff;
                if page >= seg_start && page < seg_end {
                    matched = Some((*vaddr, *offset, *flags));
                    break;
                }
            }
            let Some((vaddr, offset, flags)) = matched else {
                return false;
            };
            match seen_flags {
                Some(previous) if previous != flags => return false,
                _ => seen_flags = Some(flags),
            }
            let expected = image_addr.wrapping_sub(vaddr).wrapping_add(offset) & !0xfff;
            let actual = entry.offset.wrapping_add(page.wrapping_sub(entry.start)) & !0xfff;
            if actual != expected {
                return false;
            }
            page += 0x1000;
        }
        let Some(flags) = seen_flags else {
            return false;
        };
        if entry.executable != (flags & 1 != 0) {
            return false;
        }
    }

    true
}
/// 目标进程（真实文件）的模块映射：每条模块一条，见 [`module_mappings_with`]。
///
/// 判据：路径是普通文件且能读出 ELF 头；候选 bias 从段表反推（每个映射起点都是
/// 某个段的页对齐 vaddr 加上 bias），只有 **maps 区间集合等于该文件的 PT_LOAD 布局**
/// 的候选是模块——把同一文件再映射
/// 路径（脚本、数据文件、wine 下的 PE）按旧口径：有可执行映射。
#[cfg(target_os = "linux")]
#[must_use]
pub fn module_mappings_from_maps(maps_text: &str) -> Vec<ModuleMapping> {
    module_mappings_with(maps_text, &|path| {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(elf_loads_from_path(path))
    })
}

/// 纯版本（不碰真实文件）：`probe` 返回 `None` = 不是普通文件（不是模块）；`Some(None)` = 是文件但不是 ELF
/// （wine 下的 PE、脚本——按旧口径：有一条可执行映射即算）；`Some(Some(loads))` = ELF。
#[cfg(target_os = "linux")]
#[must_use]
pub fn module_mappings_with(
    maps_text: &str,
    probe: &dyn Fn(&str) -> Option<Option<ElfLoads>>,
) -> Vec<ModuleMapping> {
    let entries = crate::parse_maps(maps_text);
    let bias_of = |entry: &crate::MapEntry| entry.start.saturating_sub(entry.offset);
    let paths: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter(|entry| !entry.path.is_empty() && !entry.path.starts_with('['))
        .map(|entry| entry.path.as_str())
        .collect();
    let mut out: Vec<ModuleMapping> = Vec::new();
    for path in paths {
        let Some(loads) = probe(path) else {
            continue;
        };
        let same_path: Vec<&crate::MapEntry> =
            entries.iter().filter(|entry| entry.path == path).collect();
        let Some(loads) = loads else {
            // Non-ELF images (wine PE, scripts) have no PT_LOAD table; they are
            // grouped by proximity and accepted on having an executable mapping.
            for (bias, members) in buckets_of(&same_path, bias_of) {
                if !members.iter().any(|entry| entry.executable) {
                    continue;
                }
                let start = members.iter().map(|e| e.start).min().unwrap_or(bias);
                let end = members.iter().map(|e| e.end).max().unwrap_or(start);
                out.push(ModuleMapping {
                    start,
                    end,
                    base: start,
                    path: path.to_string(),
                });
            }
            continue;
        };
        // A load bias belongs to the image, but `start - offset` only equals it when
        // every segment has the same `p_vaddr - p_offset`. A large-page-aligned
        // image does not: with `-z max-page-size=0x200000` its segments differ in
        // that quantity by megabytes, so clustering by `start - offset` splits one
        // image into several buckets and none of them matches the whole PT_LOAD
        // table - the module silently disappears.
        //
        // Candidate biases come from the segment table: a mapping's start is some
        // segment's page-aligned vaddr above the bias. Only the lowest mapping of
        // each near-cluster is asked, so the candidate count is the number of
        // clusters times the number of segments rather than every mapping times
        // every segment - a process is free to have tens of thousands of mappings
        // and this runs on every one of them.
        // Sorted once, so each candidate's members are found by binary search
        // instead of a scan: a process may map one file thousands of times, and
        // the scan made that quadratic.
        let mut sorted: Vec<&crate::MapEntry> = same_path.clone();
        sorted.sort_unstable_by_key(|entry| entry.start);
        let mapped = |start: u64| {
            sorted
                .binary_search_by_key(&start, |entry| entry.start)
                .is_ok()
        };
        // Every mapping could be the start of any segment, so every (mapping,
        // segment) pair proposes a bias. The set is deduplicated, and a candidate
        // survives only when the segment it was derived from really starts at that
        // mapping - that check is what keeps the candidate count small once the
        // mappings are sorted.
        let mut candidates: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        for entry in &same_path {
            for (vaddr, _, _, _, _) in &loads.segments {
                if let Some(base) = entry.start.checked_sub(vaddr & !0xfff) {
                    if base.checked_add(vaddr & !0xfff).is_some_and(mapped) {
                        candidates.insert(base);
                    }
                }
            }
        }
        for bias in candidates {
            // The entries that belong to this candidate: their start, read as an
            // image address, falls inside one of the segments' file-backed pages.
            // Saturating arithmetic, because a malformed ELF's `p_vaddr + p_filesz`
            // can overflow and a reader must reject that rather than panic.
            // Members by span: for every segment, the mappings whose start falls in
            // its page-aligned file-backed window. Two partition points per segment
            // instead of a scan per entry.
            let mut members: Vec<&crate::MapEntry> = Vec::new();
            for (vaddr, _, filesz, _, _) in &loads.segments {
                let lo = bias.saturating_add(vaddr & !0xfff);
                let hi = bias
                    .saturating_add(*vaddr)
                    .saturating_add(*filesz)
                    .saturating_add(0xfff)
                    & !0xfff;
                let from = sorted.partition_point(|entry| entry.start < lo);
                let to = sorted.partition_point(|entry| entry.start < hi);
                members.extend_from_slice(&sorted[from..to]);
            }
            if members.is_empty() || !members.iter().any(|entry| entry.executable) {
                continue;
            }
            // Every ELF candidate goes through the PT_LOAD check - including a lone
            // one: a whole-file private re-map is also a lone candidate, and
            // accepting it on `has_exec` alone let it anchor at a wrong address.
            if !matches_elf_loads(&loads, &members, bias) {
                continue;
            }
            let start = members.iter().map(|e| e.start).min().unwrap_or(bias);
            let path_end = members.iter().map(|e| e.end).max().unwrap_or(start);
            // The anchor range reaches to the image's .bss tail: a static in the
            // anonymous tail is still an anchor, and its offset is relative to the
            // image base (lowest mapped address), not to the file-backed end.
            let end = loads
                .segments
                .iter()
                .map(|(vaddr, _, _, memsz, _)| bias.saturating_add(*vaddr).saturating_add(*memsz))
                .max()
                .unwrap_or(path_end)
                .max(path_end);
            out.push(ModuleMapping {
                start,
                end,
                base: start,
                path: path.to_string(),
            });
        }
    }
    out
}

/// Group one path's mappings by near-equal `start - offset`, for images without a
/// PT_LOAD table to read the bias from.
#[cfg(target_os = "linux")]
fn buckets_of<'a>(
    same_path: &[&'a crate::MapEntry],
    bias_of: impl Fn(&crate::MapEntry) -> u64,
) -> Vec<(u64, Vec<&'a crate::MapEntry>)> {
    // Sorted first, then compared with the one bucket it could belong to: scanning
    // the bucket list for each mapping is quadratic, and a process may map
    // thousands of copies of one file.
    let mut ordered: Vec<(u64, &'a crate::MapEntry)> = same_path
        .iter()
        .map(|entry| (bias_of(entry), *entry))
        .collect();
    ordered.sort_unstable_by_key(|(bias, _)| *bias);
    let mut buckets: Vec<(u64, Vec<&'a crate::MapEntry>)> = Vec::new();
    for (bias, entry) in ordered {
        match buckets.last_mut() {
            Some((kept, members)) if bias - *kept <= 8 * 0x1000 => members.push(entry),
            _ => buckets.push((bias, vec![entry])),
        }
    }
    buckets
}

/// 目标进程的指针宽度：Linux 读主映像的 ELF class（1 = 32 位，2 = 64 位）；
/// 读不到或者 Windows 一律 8。
#[cfg(target_os = "linux")]
fn detect_slot_width(process: &TargetProcess) -> usize {
    let Ok(header) = process.exe_header(5) else {
        return 8;
    };
    if header.get(..4) != Some(b"\x7fELF") {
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
    modules
        .iter()
        .find(|(start, end, _, _)| *start <= slot && slot < *end)
        // The bucket's bias is the image's load base: anchors are relative to it.
        .map(|(_, _, base, path)| (*base, path))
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
    /// 保险丝撞上要说：索引被 slot 预算截断 = 候选集不完整，且原因位指名是 slot 预算。
    ///
    /// mutate: M8 (a slot-budget truncation is not reported).
    #[test]
    fn a_small_slot_budget_is_reported_as_truncated() {
        let memory = vec![(0x200000, block(0x200000, 0x100, &[]))];
        let options = PointerScanOptions {
            max_slots: 4,
            ..PointerScanOptions::default()
        };
        let scan = scan_mem(&memory, &module(), 0x200000, &options);
        assert!(scan.truncated);
        assert!(scan.slots_truncated, "the slot budget is the cause");
        assert!(!scan.visits_truncated, "no visit budget was involved");
        assert_eq!(scan.slots_scanned, 4);
        let full = scan_mem(&memory, &module(), 0x200000, &PointerScanOptions::default());
        assert!(!full.truncated);
        assert!(!full.slots_truncated);
        assert!(!full.visits_truncated);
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
        assert!(
            scan.slots_truncated,
            "a zero slot budget is a slot truncation"
        );
        assert!(scan.chains.is_empty());
    }

    /// 读一个真实 ELF 的 PT_LOAD，按给定 bias 合成 maps 行（权限交替，像 loader 的输出）。
    #[cfg(target_os = "linux")]
    fn maps_for(loads: &ElfLoads, path: &str, bias: u64) -> String {
        loads
            .segments
            .iter()
            .enumerate()
            .map(|(index, (vaddr, offset, filesz, _memsz, flags))| {
                // Real maps entries are page-aligned, both ends and the offset.
                let raw_start = bias + vaddr;
                let start = raw_start & !0xfff;
                let _ = index;
                // The loader sets the executable bit from PF_X; a data segment is
                // writable. The entry's permission is part of the image check.
                let perm = if flags & 1 != 0 {
                    "r-xp"
                } else if flags & 2 != 0 {
                    "rw-p"
                } else {
                    "r--p"
                };
                // p_offset == p_vaddr (mod page) for a normal ELF; the loader maps
                // with that offset, so `start - offset` is the bias for every segment.
                format!(
                    "{start:08x}-{:08x} {perm} {:08x} 08:01 1 {path}\n",
                    (raw_start + filesz + 0xfff) & !0xfff,
                    offset & !0xfff
                )
            })
            .collect()
    }

    /// 展开预算是硬闸：撞上 `max_visits` 即停、`visits` 恰等于预算、`truncated` 置位，
    /// 且浅链先出（广度优先）。
    ///
    /// mutate: M34 (the budget is off by one) / M35 (visits are not counted) /
    /// M36 (hitting the budget does not truncate).
    #[test]
    fn the_visit_budget_is_a_hard_stop_that_keeps_shallow_chains() {
        // Ten heap slots each point exactly at the target; ten static slots each
        // point exactly at one heap slot. Depth 1 = ten heap slots, depth 2 = ten
        // chains. `max_offset: 0` keeps every window exact so the fan-out is 1:1.
        let mut statics = Vec::new();
        let mut heap = Vec::new();
        for index in 0..10u64 {
            let slot = 0x200000 + index * 0x10;
            heap.push((slot, 0x300000u64));
            statics.push((0x400100 + index * 8, slot));
        }
        let memory = vec![
            (0x400000, block(0x400000, 0x1000, &statics)),
            (0x200000, block(0x200000, 0x100, &heap)),
            (0x300000, block(0x300000, 0x40, &[])),
        ];
        let exact = PointerScanOptions {
            max_offset: 0,
            ..PointerScanOptions::default()
        };
        let full = scan_mem(&memory, &module(), 0x300000, &exact);
        assert_eq!(full.chains.len(), 10, "{:?}", full.chains);
        assert!(full.chains.iter().all(|c| c.offsets.len() == 2));
        assert!(!full.truncated);
        assert!(!full.visits_truncated, "no visit budget was hit");
        assert!(!full.slots_truncated, "no slot budget was hit");
        // Too small to finish even depth 1: stops at exactly the budget and says so.
        let tiny = PointerScanOptions {
            max_visits: 5,
            ..exact.clone()
        };
        let scan = scan_mem(&memory, &module(), 0x300000, &tiny);
        assert_eq!(scan.visits, 5, "the budget is a hard stop");
        assert!(scan.truncated, "hitting the budget must be reported");
        assert!(scan.visits_truncated, "the visit budget is the cause");
        assert!(!scan.slots_truncated, "no slot budget was hit");
        assert!(scan.chains.is_empty(), "{:?}", scan.chains);
        // Enough for depth 1 (10 visits) and part of depth 2: some chains come out,
        // the walk stops at the budget, and the flag is set.
        let half = PointerScanOptions {
            max_visits: 15,
            ..exact.clone()
        };
        let scan = scan_mem(&memory, &module(), 0x300000, &half);
        assert_eq!(scan.visits, 15);
        assert!(scan.truncated);
        assert!(scan.visits_truncated);
        assert!(!scan.slots_truncated);
        assert!(!scan.chains.is_empty(), "shallow chains come out first");
        assert!(scan.chains.iter().all(|c| c.offsets.len() == 2));
    }

    /// 同一文件在**镜像起始地址下方**还映射了一页（同桶，因为 `start - offset`
    /// 只差 0x1000）：镜像本身仍在。
    ///
    /// 桶的「最低映射」不是映像的起点，所以拿它去反推 bias 会算错——真 bias 必须由
    /// 每一个映射分别提出候选才拿得到。
    ///
    /// mutate: M51 (only the lowest mapping of a bucket proposes a bias).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_page_below_the_image_does_not_hide_it() {
        let loads = ElfLoads {
            segments: vec![(0x0000_0000, 0x0000_0000, 0x0000_1000, 0x0000_1000, 5)],
        };
        let bias = 0x1000_0000u64;
        let mut maps = format!(
            "{:08x}-{:08x} r-xp 00000000 00:00 0 /img\n",
            bias - 0x4000,
            bias
        );
        maps.push_str(&maps_for(&loads, "/img", bias));
        let mappings = module_mappings_with(&maps, &|path| {
            if path == "/img" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.iter().any(|m| m.base == bias),
            "the image at {bias:#x} is in the result: {mappings:?}\n{maps}"
        );
    }

    /// 同一路径有两个 bias 桶时，由文件的 PT_LOAD 决定哪个是映像：真映像的段都被
    /// maps 覆盖；把同一文件逐页重映射（adv 的低地址多页副本）得到的桶对不上，不是模块。
    ///
    /// mutate: M26 (the PT_LOAD check is skipped) / M31 (a non-image bucket still
    /// becomes a module) / M32 (every program header counts as PT_LOAD).
    #[cfg(target_os = "linux")]
    #[test]
    fn module_mappings_follow_the_load_bias() {
        let bytes = std::fs::read("/proc/self/exe").unwrap();
        let loads = elf_loads(&bytes).expect("the test binary is an ELF");
        let bias = 0x400000u64;
        let mut maps = maps_for(&loads, "/proc/self/exe", bias);
        // A page-by-page private re-map of the same file at a lower address:
        // ten executable pages, which out-voted the image under a count heuristic.
        for page in 0..10u64 {
            let start = 0x100000 + page * 0x1000;
            maps.push_str(&format!(
                "{start:08x}-{:08x} r-xp {:08x} 08:01 1 /proc/self/exe\n",
                start + 0x1000,
                page * 0x1000
            ));
        }
        maps.push_str("7f1000000000-7f1000010000 r--p 00000000 08:01 2 /etc/ld.so.cache\n");
        let mappings = module_mappings_from_maps(&maps);
        let covered = |address: u64| {
            mappings
                .iter()
                .any(|m| m.start <= address && address < m.end)
        };
        assert!(
            covered(bias + loads.segments[0].0),
            "the image is a module: {mappings:?}"
        );
        assert!(
            !covered(0x1000100),
            "a page-by-page re-map is not the image even with more mappings: {mappings:?}"
        );
        assert!(!covered(0x7f1000000000), "a data mmap is not a module");
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        assert_eq!(mappings[0].base, bias);

        // (An image missing a segment at a single bias is not told apart: the
        // check exists to separate two same-path buckets, not to re-validate the
        // loader.)
    }

    /// `.bss` 在 `p_memsz` 里但不在任何文件映射里：按 filesz 对 maps 才能让带大 `.bss`
    /// 的真实映像在「有第二个同路径桶」时仍被认出来（按 memsz 会把它整块拒掉）。
    ///
    /// mutate: M33 (segments are read with p_memsz) / M50 (the member span runs past
    /// the segment end).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_big_bss_image_with_a_second_bucket_is_still_the_image() {
        let bytes = std::fs::read("/proc/self/exe").unwrap();
        let loads = elf_loads(&bytes).unwrap();
        // The test binary's last PT_LOAD has a .bss: memsz > filesz.
        let bytes_raw = &bytes[..];
        let phoff = u64::from_le_bytes(bytes_raw[0x20..0x28].try_into().unwrap());
        let phentsize = u16::from_le_bytes([bytes_raw[0x36], bytes_raw[0x37]]) as u64;
        let phnum = u16::from_le_bytes([bytes_raw[0x38], bytes_raw[0x39]]) as u64;
        let mut has_bss = false;
        for index in 0..phnum {
            let header = usize::try_from(phoff + index * phentsize).unwrap();
            if u32::from_le_bytes(bytes_raw[header..header + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let filesz =
                u64::from_le_bytes(bytes_raw[header + 0x20..header + 0x28].try_into().unwrap());
            let memsz =
                u64::from_le_bytes(bytes_raw[header + 0x28..header + 0x30].try_into().unwrap());
            if memsz > filesz {
                has_bss = true;
            }
        }
        assert!(has_bss, "the test binary is expected to carry a .bss");
        let bias = 0x400000u64;
        // Real maps shape: file-backed pages by p_filesz read straight from the
        // headers (not through `elf_loads`, which is what the mutant changes),
        // then an anonymous .bss page.
        // File-backed pages only (the .bss tail is anonymous and carries no path,
        // so it never joins the bucket); the first PT_LOAD carries the execute bit.
        let mut maps = String::new();
        let mut first_load = true;
        for index in 0..phnum {
            let header = usize::try_from(phoff + index * phentsize).unwrap();
            if u32::from_le_bytes(bytes_raw[header..header + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let vaddr =
                u64::from_le_bytes(bytes_raw[header + 0x10..header + 0x18].try_into().unwrap());
            let p_offset =
                u64::from_le_bytes(bytes_raw[header + 0x8..header + 0x10].try_into().unwrap());
            let filesz =
                u64::from_le_bytes(bytes_raw[header + 0x20..header + 0x28].try_into().unwrap());
            let start = bias + vaddr;
            let flags =
                u32::from_le_bytes(bytes_raw[header + 0x4..header + 0x8].try_into().unwrap());
            let perm = if flags & 1 != 0 {
                "r-xp"
            } else if flags & 2 != 0 {
                "rw-p"
            } else {
                "r--p"
            };
            let _ = first_load;
            first_load = false;
            maps.push_str(&format!(
                "{start:08x}-{:08x} {perm} {p_offset:08x} 08:01 1 /proc/self/exe\n",
                start + filesz
            ));
        }
        let _ = &loads; // A second same-path bucket: one executable page at a far address.
        maps.push_str("7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /proc/self/exe\n");
        let mappings = module_mappings_from_maps(&maps);
        assert!(
            mappings.iter().any(|m| m.base == bias),
            "the image with a .bss must survive the PT_LOAD check: {mappings:?}\nmaps:\n{maps}"
        );
        assert!(!mappings.iter().any(|m| m.start == 0x7f0000000000));
    }

    /// 映像 base 是**最低映射地址**，不是 `start − 首段 p_vaddr`：PIE 的首段 vaddr 是 0，
    /// ET_EXEC 的却是 0x400000——后者减出来是 0，消费者会按错基址重定位。
    ///
    /// mutate: M39 (the base subtracts the first segment's vaddr).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_et_exec_image_base_is_its_lowest_mapped_address() {
        let maps = "00400000-00401000 r-xp 00000000 08:01 1 /exe\n\
                    00401000-00402000 rw-p 00001000 08:01 1 /exe\n\
                    7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /exe\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),
                (0x401000, 0x1000, 0x1000, 0x1000, 6),
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/exe" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        let image = mappings
            .iter()
            .find(|m| m.start == 0x400000)
            .expect("the image is mapped");
        assert_eq!(
            image.base, 0x400000,
            "ET_EXEC base is the lowest mapped address, not start - vaddr[0]"
        );
        assert_eq!(image.end, 0x402000);
    }

    /// `.bss` 尾（`p_memsz > p_filesz` 的匿名页）里的静态变量也是锚：锚区间延伸到
    /// 映像的 `.bss` 尾，偏移相对映像 base。
    ///
    /// mutate: M40 (the anchor range stops at the file-backed end).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_static_in_the_bss_tail_is_an_anchor() {
        // Two file-backed segments plus an anonymous .bss tail (no path).
        let maps = "00400000-00401000 r-xp 00000000 08:01 1 /image\n\
                    00401000-00402000 rw-p 00001000 08:01 1 /image\n\
                    00402000-00404000 rw-p 00000000 00:00 0\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),
                (0x401000, 0x1000, 0x1000, 0x3000, 6), // .bss tail reaches 0x404000
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/image" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        let mapping = &mappings[0];
        assert_eq!(mapping.base, 0x400000);
        assert_eq!(
            mapping.end, 0x404000,
            "the anchor range reaches the .bss tail"
        );
        let tuples: Vec<(u64, u64, u64, String)> = mappings
            .iter()
            .map(|m| (m.start, m.end, m.base, m.path.clone()))
            .collect();
        let (base, _path) =
            module_of(&tuples, 0x403010).expect("a slot in the .bss tail is an anchor");
        assert_eq!(base, 0x400000);
    }

    /// 头表读者只读 ehdr + 程序头表：它与整读解析同一份真实 ELF 的结果一致。
    #[cfg(target_os = "linux")]
    #[test]
    fn the_header_reader_matches_the_whole_file_reader() {
        let whole = elf_loads(&std::fs::read("/proc/self/exe").unwrap()).unwrap();
        let by_path = elf_loads_from_path("/proc/self/exe").unwrap();
        assert_eq!(whole, by_path);
        assert!(!by_path.segments.is_empty());
    }

    /// 一个 1 GiB 的非 ELF 文件（稀疏）：读者只读头部就拒绝，不把整文件读进内存。
    ///
    /// 若实现退化成 `std::fs::read`，这里会分配 1 GiB——机器上也许不炸，但函数
    /// 的读量从 64 字节变成文件大小是 OOM 风险（seam 实测 512 MiB 映射喂出 513 MiB
    /// RSS）；本测试钉的是「非 ELF 快速拒绝」这一面。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_huge_non_elf_file_is_refused_from_its_header() {
        let path = std::env::temp_dir().join(format!("kotama-ptr-huge-{}", std::process::id()));
        let name = path.to_string_lossy().into_owned();
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(b"not an elf file\n").unwrap();
            file.set_len(1024 * 1024 * 1024).unwrap();
        }
        let parsed = elf_loads_from_path(&name);
        let _ = std::fs::remove_file(&path);
        assert!(
            parsed.is_none(),
            "a non-ELF file is refused from its header"
        );
    }

    /// 整文件一条私有重映射不是映像：真映像的段之间有对齐空隙，整块副本把它们
    /// 一并吞掉，page-merge 后的区间集合对不上。单桶也要过 PT_LOAD 校验——整份
    /// 文件复制正是只有一个桶。
    ///
    /// mutate: M41 (single buckets skip the PT_LOAD check).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_whole_file_copy_is_not_the_image() {
        // One r-xp mapping covering the whole file, at a random address.
        let maps = "7f0000000000-7f0000005000 r-xp 00000000 08:01 1 /copy\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),
                (0x402000, 0x2000, 0x1000, 0x1000, 5), // a 4 KiB gap at 0x401000
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/copy" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "a monolithic copy must not be an image: {mappings:?}"
        );
    }

    /// 真进程、真文件、真 `/proc/<pid>/maps`：一个大页对齐的二进制（`-z`
    /// `max-page-size=0x200000` 的链接产物）必须在映射里被认出来。
    ///
    /// 用系统二进制当样本是因为链接器怎么排段决定了这条路径的形状；`cc` 在同
    /// 一台机器上给的布局不一定带这个特征。样本不在就跳过。
    ///
    /// mutate: M51 (only one mapping of a path proposes a bias).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_large_page_binary_is_recognised_in_a_live_process() {
        // Candidates built with large pages; the first that exists **and has the
        // shape** wins. A 4 KiB build of the same program has p_vaddr == p_offset
        // on every segment, and the clustering this test guards against does not
        // misfire there - a green run on such a sample would say nothing.
        // Only programs that read stdin: `mkfontscale` exits at once (and writes
        // into its working directory), and `xinit` starts an X server.
        let candidates = ["/usr/bin/gperf"];
        let mut sample = None;
        for binary in candidates {
            if !std::path::Path::new(binary).is_file() {
                continue;
            }
            let Some(loads) = elf_loads_from_path(binary) else {
                continue;
            };
            let deltas: Vec<i64> = loads
                .segments
                .iter()
                .map(|(vaddr, offset, _, _, _)| *vaddr as i64 - *offset as i64)
                .collect();
            let spread = deltas.iter().max().copied().unwrap_or(0)
                - deltas.iter().min().copied().unwrap_or(0);
            // Strictly greater: at exactly the window the old clustering still
            // held, so such a sample would not exercise the bug.
            if spread > 8 * 0x1000 {
                sample = Some(binary);
                break;
            }
        }
        let Some(binary) = sample else {
            eprintln!("skip: no large-page binary on this system");
            return;
        };
        // A scratch directory of its own: some of these tools write files into
        // the working directory, and writing them into the crate is not a side
        // effect a test should have.
        let dir = std::env::temp_dir().join(format!("kotama-bigpage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut child = std::process::Command::new(binary)
            .current_dir(&dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the large-page probe");
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Not every one of these tools waits for input: some exit at once. A
        // sample that is already gone has no maps to read, and that is a reason
        // to skip rather than to fail.
        let alive = child.try_wait().ok().flatten().is_none();
        let maps = if alive {
            std::fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap_or_default()
        } else {
            String::new()
        };
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        if !alive {
            eprintln!("skip: {binary} exited before its maps could be read");
            return;
        }
        assert!(!maps.is_empty(), "the probe published its maps");
        let mappings = module_mappings_from_maps(&maps);
        let found = mappings.iter().find(|m| m.path == binary);
        assert!(
            found.is_some(),
            "{binary} is one module in its own maps: {mappings:?}\n{maps}"
        );
        let found = found.unwrap();
        assert!(found.end > found.start, "the module has a range");
    }

    /// 大页对齐映像的段间 `p_vaddr - p_offset` 差数兆字节，按 `start - offset` 聚类会把它们拆散，
    /// 整张映像被静默丢掉——探针路径（`live_elf`）早已按 ELF 魔数枚举候选避开这一点，
    /// 这条路没有。这条测试用一条大页形状的 PT_LOAD 表钉住它。
    ///
    /// mutate: M51 (only one mapping of a path proposes a bias).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_large_page_image_is_not_split_into_buckets() {
        // 大页对齐程序的真实形状，取自一个系统二进制
        // （`readelf -lW /usr/bin/gperf`）：第一段 vaddr == offset，第二段
        // vaddr - offset == 0x200000。按 `start - offset` 聚类会把这两条映射
        // 分到相隔 0x200000 的两个桶里，而两个桶都和完整 PT_LOAD 表不符——模块
        // 于是整张消失。
        let loads = ElfLoads {
            segments: vec![
                (0x0000_0000, 0x0000_0000, 0x0001_4f81, 0x0001_4f81, 5), // R E
                (0x0021_55e0, 0x0001_55e0, 0x0000_0b88, 0x0000_10c8, 6), // RW
            ],
        };
        let bias = 0x7f00_0000_0000u64;
        let maps = maps_for(&loads, "/bigpage", bias);
        let mappings = module_mappings_with(&maps, &|path| {
            if path == "/bigpage" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert_eq!(
            mappings.len(),
            1,
            "the image is one module, not nothing: {mappings:?}\n{maps}"
        );
        assert_eq!(mappings[0].base, bias);
    }

    /// 拿一个真实映像的 PT_LOAD，合成它应有的 maps 行，matcher 原样接受（单桶也
    /// 走校验）。**这不是**与 `/proc/<pid>/maps` 对账——maps 行由同一份段表推出，
    /// 所以这里验的是「matcher 接受真实链接器产出的段表」，不是「真实 maps 读对了」。
    /// 段数不写死：它随链接器与发行版变。
    ///
    /// 映像取进程自己（`/proc/self/exe`）：测试二进制就是真实链接器的产物，永远
    /// 在，也不需要某个系统命令存在。此前取 `/bin/sleep` 并把「读不出来」当成「样本
    /// 缺席」跳过——而 `elf_loads_from_path` 的 `None` 也覆盖「存在但不是 ELF」与
    /// 解析回归，那两类本该报错。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_image_matches_exactly() {
        let loads =
            elf_loads_from_path("/proc/self/exe").expect("the running test binary is an ELF");
        let maps = maps_for(&loads, "/proc/self/exe", 0x400000);
        let mappings = module_mappings_with(&maps, &|path| {
            if path == "/proc/self/exe" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        assert_eq!(mappings[0].base, 0x400000);
    }

    /// The 32-bit branch reads p_filesz too. Synthetic, because no 32-bit image
    /// reaches `elf_loads` on this platform's paths - which is exactly why a
    /// mutation of that branch had survived every test.
    ///
    /// mutate: M33 (the 32-bit branch reads p_memsz as the size).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_32_bit_load_is_sized_by_p_filesz_not_p_memsz() {
        let mut bytes = vec![0u8; 52 + 32];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1; // ELFCLASS32
        bytes[5] = 1; // little-endian
        bytes[0x1c..0x20].copy_from_slice(&52u32.to_le_bytes()); // e_phoff, right after the ehdr
        bytes[0x2a..0x2c].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        bytes[0x2c..0x2e].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 52;
        bytes[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[ph + 0x04..ph + 0x08].copy_from_slice(&0x200u32.to_le_bytes()); // p_offset
        bytes[ph + 0x08..ph + 0x0c].copy_from_slice(&0x1000u32.to_le_bytes()); // p_vaddr
        bytes[ph + 0x10..ph + 0x14].copy_from_slice(&0x100u32.to_le_bytes()); // p_filesz
        bytes[ph + 0x14..ph + 0x18].copy_from_slice(&0x300u32.to_le_bytes()); // p_memsz
        bytes[ph + 0x18..ph + 0x1c].copy_from_slice(&5u32.to_le_bytes()); // p_flags
        let loads = elf_loads(&bytes).expect("a 32-bit ELF with one PT_LOAD");
        assert_eq!(loads.segments.len(), 1);
        let (vaddr, offset, filesz, memsz, flags) = loads.segments[0];
        // Every field, at its own 32-bit offset: a swap of any two is a wrong read
        // the size assertions alone would not see.
        assert_eq!(vaddr, 0x1000, "p_vaddr at +0x8");
        assert_eq!(offset, 0x200, "p_offset at +0x4");
        assert_eq!(filesz, 0x100, "the 32-bit size is p_filesz, not p_memsz");
        assert_eq!(
            memsz, 0x300,
            "and the memory size is reported as its own field"
        );
        assert_eq!(flags, 5, "p_flags at +0x18");
    }

    /// 畸形 ELF 头：`e_phoff` 指向几百 MiB 之外——从头部拒绝，不按头部的大小分配。
    #[cfg(target_os = "linux")]
    #[test]
    fn an_elf_header_with_a_huge_phoff_is_refused() {
        let path = std::env::temp_dir().join(format!("kotama-ptr-phoff-{}", std::process::id()));
        let name = path.to_string_lossy().into_owned();
        {
            use std::io::Write;
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(b"\x7fELF");
            header[4] = 2; // ELF64
            header[5] = 1; // little-endian
            header[0x20..0x28].copy_from_slice(&0x2000_0000u64.to_le_bytes()); // e_phoff
            header[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
            header[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(&header).unwrap();
            file.set_len(1024 * 1024 * 1024).unwrap();
        }
        let parsed = elf_loads_from_path(&name);
        let _ = std::fs::remove_file(&path);
        assert!(parsed.is_none(), "a header-controlled phoff is refused");
    }

    /// 程序头表超过 1 MiB 上限的合成 ELF 被拒绝（不按头部的数字分配/解析）。
    ///
    /// mutate: M43 (the phdr table cap is dropped).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_elf_header_with_an_oversized_phdr_table_is_refused() {
        let path = std::env::temp_dir().join(format!("kotama-ptr-pertable-{}", std::process::id()));
        let name = path.to_string_lossy().into_owned();
        {
            use std::io::Write;
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(b"\x7fELF");
            header[4] = 2;
            header[5] = 1;
            header[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
            header[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
            header[0x38..0x3a].copy_from_slice(&0x8000u16.to_le_bytes()); // e_phnum -> 1.8 MiB
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(&header).unwrap();
            file.set_len(2 * 1024 * 1024).unwrap();
        }
        let parsed = elf_loads_from_path(&name);
        let _ = std::fs::remove_file(&path);
        assert!(parsed.is_none(), "a >1 MiB phdr table is refused");
    }

    /// 页连续的小 ELF：段区间拼成连续页（page-merge 相等），但段的保护不同——
    /// 一条 `r-xp` 映射盖住它们仍是整文件私有副本。加载器只会合并同保护的相邻区。
    ///
    /// mutate: M44 (one mapping may cross protection boundaries).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_contiguous_page_copy_is_not_the_image() {
        // Two PT_LOAD segments, contiguous pages, different p_flags.
        let maps = "7f0000000000-7f0000002000 r-xp 00000000 08:01 1 /contig\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),      // R|X
                (0x401000, 0x1000, 0x1000, 0x1000, 6), // RW
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/contig" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "one mapping over mixed-protection segments is a copy: {mappings:?}"
        );
    }

    /// 由真实段表合成的映射行能让 matcher 接受；单模块、不合并多段。
    ///
    /// 与上一条同样只验「接受」，不对账真实 `/proc/<pid>/maps`——段标志到权限
    /// 的换算由 `maps_for` 自己做，这条不独立验证它。映像取进程自己，理由同上。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_image_permissions_follow_the_segment_flags() {
        let loads =
            elf_loads_from_path("/proc/self/exe").expect("the running test process is an ELF");
        let maps = maps_for(&loads, "/proc/self/exe", 0x400000);
        let mappings = module_mappings_with(&maps, &|path| {
            if path == "/proc/self/exe" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert_eq!(mappings.len(), 1, "{mappings:?}");
    }

    /// 只有可读权限的整文件映射不是映像：段都可读，但没有任何映射带执行位——
    /// ELF 分支的 `has_exec` 必须咬住这一点。
    ///
    /// mutate: M45 (the ELF branch accepts a read-only image).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_only_copy_is_not_an_image() {
        let maps = "7f0000000000-7f0000002000 r--p 00000000 08:01 1 /ro\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 4),      // R only
                (0x401000, 0x1000, 0x1000, 0x1000, 4), // R only, contiguous pages
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/ro" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "a read-only copy is not a loaded image: {mappings:?}"
        );
    }

    /// mutate: M46 (the non-ELF fallback rejects executables).
    /// 非 ELF 的可执行映射（wine 下的 PE、脚本）按旧口径算模块：probe 返回
    /// `Some(None)` 且映射可执行。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_non_elf_executable_mapping_is_a_module() {
        let maps = "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /pe\n";
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/pe" {
                Some(None)
            } else {
                None
            }
        });
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        assert_eq!(mappings[0].base, 0x7f0000000000);
    }

    /// 按段拆开、每段权限与 `p_flags` 一致、但文件偏移对不上的副本不是映像：
    /// 地址 A 对应文件偏移 `A - bias - p_vaddr + p_offset`。
    ///
    /// mutate: M47 (mapping file offsets are not checked).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_split_copy_with_wrong_file_offsets_is_not_the_image() {
        // The writable page claims 0x2000 where its segment says 0x1000: one page
        // off, so `start - offset` stays within the bucket slack — only the
        // file-offset check can reject it.
        let maps = "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /split\n\
                    7f0000001000-7f0000002000 rw-p 00002000 08:01 1 /split\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),      // R|X at offset 0
                (0x401000, 0x1000, 0x1000, 0x1000, 6), // RW at offset 0x1000
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/split" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "the writable page claims a file offset its segment does not: {mappings:?}"
        );
    }

    /// 边界（如实钉住）：把整份文件按段拆成多条、权限与 `p_flags` 一致、
    /// 文件偏移也对齐的私有副本，在 maps 层面与「按段加载的第二实例」不可区分——
    /// 这个扫描不声称能区分它。它保的是**形状**（页区间、权限、文件偏移）与 ELF
    /// 自述的一致；静态锚的跨重启承诺取决于 base 是**加载**出来的映像，而 maps
    /// 本身证明不了这一点。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_faithful_split_copy_is_indistinguishable() {
        let maps = "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /split2\n\
                    7f0000001000-7f0000002000 rw-p 00001000 08:01 1 /split2\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),
                (0x401000, 0x1000, 0x1000, 0x1000, 6),
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/split2" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert_eq!(
            mappings.len(),
            1,
            "a shape-faithful split copy is accepted — documented limitation: {mappings:?}"
        );
    }

    /// 段都是 RW（同一个 p_flags）、页连续：只有一条 ``r-xp`` 整文件映射时，
    /// 靠「执行位必须等于段的 PF_X」这条拒掉它。
    ///
    /// mutate: M48 (the executable bit is not matched against p_flags).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_executable_mapping_over_data_segments_is_not_the_image() {
        let maps = "7f0000000000-7f0000002000 r-xp 00000000 08:01 1 /mix\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 6),      // RW (no PF_X)
                (0x401000, 0x1000, 0x1000, 0x1000, 6), // RW, contiguous
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/mix" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "an executable mapping over data segments is a copy: {mappings:?}"
        );
    }

    /// 单条映射覆盖两个 `p_flags` 相同的段、第二段的文件偏移不对：逐页校验必须
    /// 拒掉它（只查首段会放行）。
    ///
    /// mutate: M49 (only the mapping's first page is checked).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mapping_across_a_second_segment_with_wrong_offset_is_refused() {
        let maps = "7f0000000000-7f0000002000 r-xp 00000000 08:01 1 /two\n";
        let loads = ElfLoads {
            segments: vec![
                (0x400000, 0, 0x1000, 0x1000, 5),      // R|X at offset 0
                (0x401000, 0x2000, 0x1000, 0x1000, 5), // R|X, but offset 0x2000 (wrong)
            ],
        };
        let mappings = module_mappings_with(maps, &|path| {
            if path == "/two" {
                Some(Some(loads.clone()))
            } else {
                None
            }
        });
        assert!(
            mappings.is_empty(),
            "the second segment's offset must be checked too: {mappings:?}"
        );
    }

    /// 锚偏移相对映像 load base（bias），不是相对槽所在段。在 PT_LOAD 校验下
    /// `start == bias + p_vaddr[0]`，而正常 ELF 的首段 vaddr 为 0，所以 base 与
    /// 桶起点恒等——「相对段起点」是等价变异，不另设。
    #[cfg(target_os = "linux")]
    #[test]
    fn anchor_offsets_are_relative_to_the_load_base() {
        let bytes = std::fs::read("/proc/self/exe").unwrap();
        let loads = elf_loads(&bytes).unwrap();
        let bias = 0x400000u64;
        let maps = maps_for(&loads, "/proc/self/exe", bias);
        let mappings = module_mappings_from_maps(&maps);
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        assert_eq!(mappings[0].base, bias);
        let data_vaddr = loads.segments.last().unwrap().0;
        let slot = bias + data_vaddr + 0x10;
        let tuples: Vec<(u64, u64, u64, String)> = mappings
            .iter()
            .map(|m| (m.start, m.end, m.base, m.path.clone()))
            .collect();
        let (base, path) = module_of(&tuples, slot).unwrap();
        assert_eq!(
            base, bias,
            "the anchor base is the load bias, not the segment start"
        );
        assert!(path.ends_with("exe"));
        assert_eq!(
            slot - base,
            data_vaddr + 0x10,
            "module_offset is measured from the load bias"
        );
        // The same through the chain builder: a static in the data segment
        // anchoring a chain reports its offset from the load bias, not from
        // the data segment's own start.
        let data_start = bias + data_vaddr;
        let target = 0x200000u64;
        let memory = [
            (
                data_start,
                block(data_start, 0x40, &[(data_start + 0x10, target)]),
            ),
            (target, block(target, 0x40, &[])),
        ];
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
        let scan = scan_in(
            &regions,
            &read,
            &tuples,
            target,
            &PointerScanOptions::default(),
        );
        assert_eq!(scan.chains.len(), 1, "{:?}", scan);
        assert_eq!(scan.chains[0].anchor.module_base, bias);
        assert_eq!(
            scan.chains[0].anchor.module_offset,
            data_vaddr + 0x10,
            "the chain's anchor offset is relative to the load bias"
        );
        // And the segments carry p_filesz, not p_memsz. The oracle is a target
        // built here with a .bss far larger than its file image, so the two
        // numbers differ by design rather than by whichever system binary the
        // test used to hardcode (a `/usr/bin/sleep` from one distro is not the
        // next one's).
        let dir = std::env::temp_dir().join(format!("kotama-filesz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("bigbss.c");
        let binary = dir.join("bigbss");
        std::fs::write(
            &source,
            b"#include <unistd.h>\nchar big[0x40000];\nint main(void){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        if crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            eprintln!("skip: no cc to build the large-.bss target");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let bytes = std::fs::read(&binary).unwrap();
        let loads = elf_loads(&bytes).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        // The last PT_LOAD is the one that carries .bss: its memory size runs past
        // its file size. `elf_loads` must report the file size - a reader that went
        // on to p_memsz would read past the image. The oracle is the program header
        // table read by hand from the bytes, so the check does not go through the
        // function it is checking.
        let (_vaddr, _offset, reported, _memsz, _flags) = *loads.segments.last().unwrap();
        let (header_filesz, header_memsz) = last_load_sizes_from_bytes(&bytes);
        assert!(
            header_memsz > header_filesz,
            "the fixture's last segment must have a .bss tail: filesz={header_filesz:#x} memsz={header_memsz:#x}"
        );
        assert_eq!(
            reported, header_filesz,
            "the last segment is read by p_filesz, not p_memsz ({header_memsz:#x})"
        );
    }

    /// `(p_filesz, p_memsz)` of the last PT_LOAD, decoded from the ELF64 header by
    /// hand - an oracle for `elf_loads` that shares no code with it.
    #[cfg(target_os = "linux")]
    fn last_load_sizes_from_bytes(bytes: &[u8]) -> (u64, u64) {
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[4], 2, "ELF64");
        let phoff = u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap());
        let phentsize = u16::from_le_bytes(bytes[0x36..0x38].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap()) as usize;
        let mut last = None;
        for i in 0..phnum {
            let at = phoff as usize + i * phentsize;
            let p_type = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            if p_type == 1 {
                // PT_LOAD: p_type(4) p_flags(4) p_offset(8) p_vaddr(8) p_paddr(8)
                // p_filesz(8) p_memsz(8) p_align(8)
                let filesz = u64::from_le_bytes(bytes[at + 0x20..at + 0x28].try_into().unwrap());
                let memsz = u64::from_le_bytes(bytes[at + 0x28..at + 0x30].try_into().unwrap());
                last = Some((filesz, memsz));
            }
        }
        last.expect("the fixture has a PT_LOAD")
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

    /// 块里的洞只丢洞那几页：整块读失败时**按页重试**，洞两边的页仍进索引
    ///（与 #314 的扫描同一规则）。块被整块丢掉时 ptr_scan 会**静默**少一批候选。
    ///
    /// mutate: M156 (a pointer scan gives up on the whole chunk when one page fails).
    /// mutate: M158 (only the first unreadable page is counted).
    #[test]
    fn a_pointer_scan_chunk_with_a_hole_keeps_the_pages_around_it() {
        const PAGE: usize = 4096;
        let start = 0x200_000u64;
        let total = PAGE * 4;
        let regions = vec![Region {
            start,
            end: start + total as u64,
        }];
        let read = |address: u64, length: usize| -> Option<Vec<u8>> {
            let offset = usize::try_from(address - start).ok()?;
            if offset + length > total || length > PAGE {
                // A whole-chunk read fails: the region has a hole in it.
                return None;
            }
            if offset / PAGE == 1 || offset / PAGE == 2 {
                // Two hole pages: counting per chunk instead of per page would say one.
                return None;
            }
            let mut bytes = vec![0u8; length];
            if offset == 0 {
                // A pointer in the first page aiming at a slot in the last page.
                bytes[0..8].copy_from_slice(&(start + 3 * PAGE as u64).to_le_bytes());
            }
            if offset == 3 * PAGE {
                bytes[0..8].copy_from_slice(&(start + 0x100).to_le_bytes());
            }
            Some(bytes)
        };
        let options = PointerScanOptions::default();
        let scan = scan_in(&regions, &read, &[], start, &options);
        assert_eq!(
            scan.slots_scanned,
            2 * (PAGE / 8),
            "both readable pages are scanned, the hole page is not"
        );
        assert_eq!(scan.slots_indexed, 2, "the slots on both sides are indexed");
        assert_eq!(scan.unreadable_pages, 2, "both hole pages are unreadable");
        assert!(scan.truncated, "a hole in the candidate set is not hidden");
        assert!(!scan.slots_truncated, "neither budget was involved");
        assert!(!scan.visits_truncated, "neither budget was involved");
    }
    /// 撞到 `max_slots` 就**立刻停**：后面的区不再读，也就不再产生 `unreadable_pages`——
    /// 早退晚退的差别会改答案的形状（读到哪为止）；契约写在 `index_chunk` 的 doc 里。
    ///
    /// mutate: M159 (hitting the slot budget does not stop the scan).
    #[test]
    fn a_pointer_scan_stops_when_the_slot_budget_is_hit() {
        const PAGE: usize = 4096;
        let first = 0x500_000u64;
        let second = 0x600_000u64;
        let regions = vec![
            Region {
                start: first,
                end: first + PAGE as u64,
            },
            Region {
                start: second,
                end: second + PAGE as u64,
            },
        ];
        let read = |address: u64, length: usize| -> Option<Vec<u8>> {
            if address == first {
                Some(vec![0u8; length])
            } else {
                // The second region cannot be read: reading it at all counts a page.
                None
            }
        };
        let options = PointerScanOptions {
            max_slots: 8,
            ..PointerScanOptions::default()
        };
        let scan = scan_in(&regions, &read, &[], first, &options);
        assert_eq!(
            scan.slots_scanned, 8,
            "the budget stops the scan at eight slots"
        );
        assert!(scan.truncated, "hitting the budget is an incomplete answer");
        assert!(scan.slots_truncated, "the slot budget is the cause");
        assert_eq!(
            scan.unreadable_pages, 0,
            "the second region is never read: the budget ended the scan"
        );
    }

    /// 读不进来的块（`[vvar]` 这类内核页、被 munmap 的区）被**计数**（`unreadable_pages`），
    /// `truncated` 因计数 > 0 置位：候选集确实不完整，调用方必须看得到。
    ///
    /// mutate: M29 (an unreadable page is not counted) / M30 (it does not truncate).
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
        assert_eq!(scan.unreadable_pages, 1);
        assert!(scan.truncated);
        assert!(!scan.slots_truncated, "no budget caused this truncation");
        assert!(!scan.visits_truncated, "no budget caused this truncation");
    }

    /// 同一个槽经两条不同地址到达时，两条链都成立：祖先集只挡环，不剪汇合。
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
