//! P3 内存扫描 / 快照 / 冻结车道（host 侧）。
//!
//! 设计口径（设计案 §5.3 的 `scan` / `snapshot` / `freeze` 能力）：
//! - **首轮快照在宿主侧做**（读 `/proc/<pid>/mem`），续扫只对命中地址重读——CE 的性能秘诀；
//! - 扫描只在**可写区域**里做（只读代码/常量不会是数值的藏身处）；
//! - 会话**记住每命中的上轮值**，`Increased/Decreased` 才有真历史可比（CE 同款语义）；
//! - 一切写操作（写内存 / 冻结）走 [`crate::Session`] 的 **capability 门禁**：
//!   默认只读会话，写操作必须 `Err(HostError::CapabilityDenied)`——负对照测试钉住。
//!
//! 确定性：扫描与 diff 的输出按地址升序。

use std::collections::BTreeMap;

use crate::HostError;
#[cfg(target_os = "linux")]
use crate::MapEntry;
use crate::TargetProcess;

/// 一块读进来的字节上限——**区域本身不设上限**，大的按块读完（同 [`crate::pointer`] 的
/// `chunk_bytes`）：单块设界是为了不把一整片 JIT 堆 / 线程 arena 一次性搬进内存，
/// 而按块读让「比块大的区域」仍然是候选来源。#234 留下的「>64 MiB 区域被跳过且无标记」
/// 那个盲区就是只设界不切块的后果（批跑里那条 sentinel flake 由它触发）。
pub(crate) const REGION_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
/// 首扫命中数上限（保险丝：全零区扫 `u32:0` 会命中百万级）。
const MAX_HITS: usize = 200_000;
/// 快照 diff 报告的差异字数上限。
const MAX_DIFF_REPORT: usize = 10_000;

/// 一个可写区域。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    /// 起始绝对地址。
    pub start: u64,
    /// 结束（不含）。
    pub end: u64,
}

impl Region {
    /// 大小（字节）。
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// 枚举目标进程的可写区域（Linux = maps；Windows = VirtualQueryEx）。
///
/// 这里**不筛区域大小**（同 `readable_regions` 的「Uncapped」）：扫描按 [`REGION_CHUNK_BYTES`]
/// 分块读；快照把装不下的区跳过并计数（[`Snapshot::capture`]）。
///
/// # Errors
/// Linux maps 读取失败；Windows 区域枚举遇到不前进的异常布局时失败。
pub fn writable_regions(process: &TargetProcess) -> Result<Vec<Region>, HostError> {
    #[cfg(target_os = "windows")]
    {
        crate::windows::writable_regions(process)
    }

    #[cfg(target_os = "linux")]
    {
        let maps = process.maps_text()?;
        if maps.trim().is_empty() {
            return Err(HostError::Proc(
                "maps: the target has no address space left to read (executed away, or a zombie)"
                    .to_string(),
            ));
        }
        let mut out: Vec<Region> = crate::parse_maps(&maps)
            .iter()
            .filter(|entry: &&MapEntry| entry.readable && entry.writable)
            .map(|entry| Region {
                start: entry.start,
                end: entry.end,
            })
            .collect();
        // maps 分裂的相邻同类区合并。
        out.sort_by_key(|region| region.start);
        let mut merged: Vec<Region> = Vec::with_capacity(out.len());
        for region in out {
            match merged.last_mut() {
                Some(last) if last.end == region.start => last.end = region.end,
                _ => merged.push(region),
            }
        }
        Ok(merged)
    }
}

/// 枚举目标进程的可读区域（指针扫描用；只读代码/常量也可能藏指针）。
///
/// # Errors
/// Linux maps 读取失败；Windows 区域枚举遇到不前进的异常布局时失败。
pub fn readable_regions(process: &TargetProcess) -> Result<Vec<Region>, HostError> {
    #[cfg(target_os = "windows")]
    {
        crate::windows::readable_regions(process)
    }

    #[cfg(target_os = "linux")]
    {
        let maps = process.maps_text()?;
        if maps.trim().is_empty() {
            return Err(HostError::Proc(
                "maps: the target has no address space left to read (executed away, or a zombie)"
                    .to_string(),
            ));
        }
        // No size filter here: the pointer scan reads in chunks, so a large heap
        // must stay in the list (the scanner's snapshot fuse is the caller's call).
        let mut out: Vec<Region> = crate::parse_maps(&maps)
            .iter()
            .filter(|entry: &&MapEntry| entry.readable)
            .map(|entry| Region {
                start: entry.start,
                end: entry.end,
            })
            .collect();
        out.sort_by_key(|region| region.start);
        let mut merged: Vec<Region> = Vec::with_capacity(out.len());
        for region in out {
            match merged.last_mut() {
                Some(last) if last.end == region.start => last.end = region.end,
                _ => merged.push(region),
            }
        }
        Ok(merged)
    }
}

/// 一个区是否进快照：整区存字节，比一块还大的区不搬进宿主内存。
fn region_fits_a_snapshot(region: Region) -> bool {
    region.size() <= REGION_CHUNK_BYTES
}

/// 读计划里的区：整读失败就按页重试，洞两边的页各自连成段；**一页都读不进来**的区才记跳过数——纯函数（读由调用方给），脱离进程可测。
///
/// 调用方的 `read` 是要么给满 `len`、要么拒绝（生产是 `read_exact_at` 语义）。万一短读，
/// 这里按**实际读到的长度**前进，段内地址随之后移——不据此做假设，也不替它补齐。
fn read_planned<F>(kept: &[Region], read: F) -> (BTreeMap<u64, Vec<u8>>, usize, usize)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut runs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut skipped = 0;
    let mut unreadable_pages = 0;
    for &region in kept {
        let size = usize::try_from(region.size()).unwrap_or(usize::MAX);
        if let Some(bytes) = read(region.start, size) {
            runs.insert(region.start, bytes);
            continue;
        }
        // 整读失败不等于整区不可读：合并区里有洞（退出的线程栈、被 trim 的堆），
        // 按页重试——与扫描同一规则——洞两边的页各自连成段，只丢洞里那几页。
        let before = runs.len();
        let mut at = region.start;
        let mut run: Option<(u64, Vec<u8>)> = None;
        while at < region.end {
            let len = usize::try_from((region.end - at).min(PAGE_BYTES)).unwrap_or(usize::MAX);
            match read(at, len) {
                Some(bytes) if !bytes.is_empty() => {
                    let (start, mut held) = run.take().unwrap_or((at, Vec::new()));
                    let step = u64::try_from(bytes.len()).unwrap_or(len as u64);
                    held.extend_from_slice(&bytes);
                    run = Some((start, held));
                    at += step;
                }
                _ => {
                    if let Some((start, held)) = run.take() {
                        runs.insert(start, held);
                    }
                    unreadable_pages += 1;
                    at += len as u64;
                }
            }
        }
        if let Some((start, held)) = run.take() {
            runs.insert(start, held);
        }
        // 一页都没读到的区才是「读不进来」：与「太大」一起记进跳过数，别让它默默缺席。
        if runs.len() == before {
            skipped += 1;
        }
    }
    (runs, skipped, unreadable_pages)
}

/// 快照的计划：留下能整区存的区，并数出因太大而跳过的——纯函数，脱离进程可测。
fn snapshot_plan(regions: &[Region]) -> (Vec<Region>, usize) {
    let mut keep = Vec::new();
    let mut skipped = 0;
    for &region in regions {
        if region_fits_a_snapshot(region) {
            keep.push(region);
        } else {
            // 整区存字节的快照不搬超大区（扫描按块走，快照不）；跳过要记账。
            skipped += 1;
        }
    }
    (keep, skipped)
}

/// 一次区域快照（区域起始地址 → 字节）。
#[derive(Default)]
pub struct Snapshot {
    /// 段起始地址（页对齐）→ **可读连续段**的字节。
    ///
    /// 一个区整读成功就是一段；整读失败时按页重试（与扫描同一规则），洞——退出的线程
    /// 栈、被 trim 的堆——把区切成几段，洞的页不在任何段里。
    pub runs: BTreeMap<u64, Vec<u8>>,
    /// **不在快照里的区域数**：比一块还大的、以及**一页都读不进来**的（都不在 `runs` 里）。
    ///
    /// 扫描按块读、不设区域上限（见 [`REGION_CHUNK_BYTES`]），但快照是**整区**存字节：把
    /// 一片 1 GiB 的堆搬进宿主内存不是这个工具该干的事。所以快照仍按块大小设界，
    /// 跳过的区域在这里记账，`diff_capped` 据此置 `capped`——候选/变化集不完整就要说出来。
    skipped_regions: usize,
    /// 读不进来的**页**数（洞）。它们不在 `runs` 里，所以那几页的变化是**未知**——
    /// `diff_capped` 据此置 `capped`：别把「没读到」说成「没变」。
    unreadable_pages: usize,
}

impl Snapshot {
    /// 抓取当前所有可写区域的快照（整读失败按页重试；一页都读不进来的区 = 跳过，竞争窗口内被 munmap 属常态）。
    ///
    /// # Errors
    /// 区域枚举失败。
    pub fn capture(process: &TargetProcess) -> Result<Self, HostError> {
        let (kept, plan_skipped) = snapshot_plan(&writable_regions(process)?);
        let (runs, read_skipped, unreadable_pages) =
            read_planned(&kept, |at, take| process.read_absolute(at, take).ok());
        Ok(Self {
            runs,
            skipped_regions: plan_skipped + read_skipped,
            unreadable_pages,
        })
    }

    /// 读取快照里某地址的 `N` 字节。
    #[must_use]
    pub fn read(&self, address: u64, length: usize) -> Option<&[u8]> {
        let (&start, bytes) = self.runs.range(..=address).next_back()?;
        let offset = usize::try_from(address - start).ok()?;
        bytes.get(offset..offset.checked_add(length)?)
    }
}

/// 两次快照间一个 8 字节字的变化。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Change {
    /// 变化字的起始地址。
    pub address: u64,
    /// 旧值（8 字节，LE）。
    pub old: u64,
    /// 新值（8 字节，LE）。
    pub new: u64,
}

/// 两次快照的 diff：报告值发生变化的 8 字节字（「什么东西在变」的最快答案）。
///
/// 与 [`diff_capped`] 同一实现，只是不告诉调用方表有没有被截断；要知
/// 道就用那个。
#[must_use]
pub fn diff(before: &Snapshot, after: &Snapshot) -> Vec<Change> {
    diff_capped(before, after).0
}

/// 两次快照的 diff，连同「答案是否不完整」。
///
/// 静默丢变化是这类工具最常见的谎：不给标记，调用方会把「一万个变化」
/// 当成「全部变化」。第二个分量说**答案不完整**，四个来源共用一个旗：变化表撞了报告上限；
/// 某一侧的快照跳过了区（太大 / 一页都读不进来）；某一侧有读不进来的页；或**基线里**有
/// 段没被完整地比过（现在被 munmap 了、被裁短了）——那截字节是**未知**，既不能当「没变」
/// 也不能当「变了」。只在**新**一侧出现的段不算：那是新分配的内存，本表从不报它。
#[must_use]
pub fn diff_capped(before: &Snapshot, after: &Snapshot) -> (Vec<Change>, bool) {
    let mut out: Vec<Change> = Vec::new();
    // 四个来源都算「答案不完整」：变化表撞了 `MAX_DIFF_REPORT`；某一侧的快照跳过了区
    // （太大 / 一页都读不进来）；某一侧有读不进来的页；或基线里有段没被比满——那截
    // 字节是**未知**，不是没变。
    let mut capped = before.skipped_regions > 0
        || after.skipped_regions > 0
        || before.unreadable_pages > 0
        || after.unreadable_pages > 0;
    // 段与段之间至少隔着一个洞：写区列表只合并首尾相接的 VMA，页级重试又只在读失败处断开，
    // 所以相邻段不可能存在——8 字节字不会横跨两段而落在缝里。
    fn spans(snapshot: &Snapshot) -> Vec<(u64, u64, &[u8])> {
        let spans: Vec<(u64, u64, &[u8])> = snapshot
            .runs
            .iter()
            .map(|(&start, bytes)| (start, start + bytes.len() as u64, bytes.as_slice()))
            .collect();
        debug_assert!(
            spans.windows(2).all(|pair| pair[0].1 < pair[1].0),
            "runs never touch: a hole separates them"
        );
        debug_assert!(
            spans.iter().all(|(start, _, _)| start % 8 == 0),
            "a run starts on an 8-byte boundary, so its words line up"
        );
        spans
    }
    let (old, new) = (spans(before), spans(after));
    // 只比**两边都读得到**的地址：一段只在一边出现（洞、基线里被 munmap 的线程栈、
    // 被裁短的堆）时，那段字节是**未知**——不能当「没变」，也不能当「变了」。
    // 所以基线里每个段记下它被比较了多少字节；比不满的段让答案不完整（见下面的 `short`）。
    // **只有基线这一侧算**：基线里没有的地址（新出现的映射）本就不是这张表承诺要报的东西，
    // 把它们记成「未知」会让活体目标上 `capped` 几乎恒真（adv R2 实测：40 ms 的堆 churn 就多出
    // 12 个新段）。
    let mut old_covered = vec![0u64; old.len()];
    let (mut i, mut j) = (0usize, 0usize);
    'spans: while i < old.len() && j < new.len() {
        let (old_start, old_end, old_bytes) = old[i];
        let (new_start, new_end, new_bytes) = new[j];
        // 段起点页对齐，交叠起点因而同样对齐；8 字节字按**绝对地址**对齐着比。
        let from = old_start.max(new_start).next_multiple_of(8);
        let to = old_end.min(new_end);
        let mut at = from;
        let mut compared = 0u64;
        while at + 8 <= to {
            let old_at = usize::try_from(at - old_start).unwrap_or(usize::MAX);
            let new_at = usize::try_from(at - new_start).unwrap_or(usize::MAX);
            let (Some(old_word), Some(new_word)) = (
                old_bytes.get(old_at..old_at + 8),
                new_bytes.get(new_at..new_at + 8),
            ) else {
                break;
            };
            if old_word != new_word {
                let mut old_raw = [0u8; 8];
                old_raw.copy_from_slice(old_word);
                let mut new_raw = [0u8; 8];
                new_raw.copy_from_slice(new_word);
                out.push(Change {
                    address: at,
                    old: u64::from_le_bytes(old_raw),
                    new: u64::from_le_bytes(new_raw),
                });
                if out.len() >= MAX_DIFF_REPORT {
                    capped = true;
                    // Both loops: the cap is on the list, not on each run.
                    break 'spans;
                }
            }
            at += 8;
            compared += 8;
        }
        old_covered[i] += compared;
        if old_end <= new_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    // 基线里有段没被比满：那截字节是未知（现在没有对应 / 被裁短 / 现在是洞）。答案因此不完整。
    let short = |spans: &[(u64, u64, &[u8])], covered: &[u64]| {
        spans
            .iter()
            .zip(covered)
            .any(|((start, end, _), seen)| *seen < (end - start) / 8 * 8)
    };
    capped = capped || short(&old, &old_covered);
    (out, capped)
}

/// 扫描值的类型与取值。
#[derive(Clone, PartialEq, Debug)]
pub enum Value {
    /// 32 位无符号。
    U32(u32),
    /// 32 位有符号。
    I32(i32),
    /// 64 位无符号。
    U64(u64),
    /// 32 位浮点。
    F32(f32),
    /// 字节串（AOB）。
    Bytes(Vec<u8>),
}

impl Value {
    /// 字节宽。
    #[must_use]
    pub fn width(&self) -> usize {
        match self {
            Self::U32(_) | Self::I32(_) | Self::F32(_) => 4,
            Self::U64(_) => 8,
            Self::Bytes(bytes) => bytes.len(),
        }
    }

    /// 自然对齐（1/4/8）。
    #[must_use]
    pub const fn alignment(&self) -> u64 {
        match self {
            Self::U32(_) | Self::I32(_) | Self::F32(_) => 4,
            Self::U64(_) => 8,
            Self::Bytes(_) => 1,
        }
    }

    /// 从字节解出同型值。
    #[must_use]
    pub fn from_bytes(&self, bytes: &[u8]) -> Option<Value> {
        match self {
            Self::U32(_) => bytes
                .get(..4)
                .map(|b| Self::U32(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
            Self::I32(_) => bytes
                .get(..4)
                .map(|b| Self::I32(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
            Self::U64(_) => bytes.get(..8).map(|b| {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(b);
                Self::U64(u64::from_le_bytes(raw))
            }),
            Self::F32(_) => bytes
                .get(..4)
                .map(|b| Self::F32(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
            Self::Bytes(pattern) => bytes.get(..pattern.len()).map(|b| Self::Bytes(b.to_vec())),
        }
    }

    /// 数值化（u64 视域；浮点走位模式）。
    #[must_use]
    fn as_key(&self) -> u64 {
        match self {
            Self::U32(value) => u64::from(*value),
            // Signed integers need the same monotonic trick as floats: a bare cast
            // puts negatives above positives in the unsigned view.
            Self::I32(value) => u64::from((*value as u32) ^ 0x8000_0000),
            Self::U64(value) => *value,
            Self::F32(value) => {
                // Order-preserving map (the classic RadixSort trick): negative floats
                // compare by their inverted bits, positives with the sign bit set — the
                // plain bit pattern puts -1.0 above 1.0, which made `increased` on a
                // float wrong for every negative value.
                let bits = value.to_bits();
                u64::from(if bits & 0x8000_0000 != 0 {
                    !bits
                } else {
                    bits | 0x8000_0000
                })
            }
            Self::Bytes(bytes) => bytes
                .iter()
                .fold(0u64, |acc, b| acc.rotate_left(8) ^ u64::from(*b)),
        }
    }
}

/// 续扫谓词。
#[derive(Clone, PartialEq, Debug)]
pub enum Predicate {
    /// 值等于给定值。
    Exact(Value),
    /// 值未变（相对上一轮）。
    Unchanged,
    /// 值变了（相对上一轮）。
    Changed,
    /// 值变大（数值型，相对上一轮）。
    Increased,
    /// 值变小（数值型，相对上一轮）。
    Decreased,
}

/// 一次命中（地址 + 上轮值——增/减判断的历史就在这）。
#[derive(Clone, PartialEq, Debug)]
pub struct ScanHit {
    /// 命中地址。
    pub address: u64,
    /// 上轮看到的值。
    pub value: Value,
}

/// 一个正在收窄的扫描会话。
#[derive(Clone)]
pub struct ScanSession {
    /// 类型模板（宽度与对齐）。
    pub kind: Value,
    /// 当前命中集（升序，带上轮值）。
    pub hits: Vec<ScanHit>,
    /// 撞上 `MAX_HITS` 保险丝——**候选集被上限截断**。
    ///
    /// 保险丝静默丢候选是这类工具最常见的谎：不给标记，调用方会把
    /// 「200k 个候选」当成「全部候选」。续扫沿用首扫的这个事实（缺的候选不会回来）。
    pub truncated: bool,
    /// 读不进来的**页**数（映射里的洞：退出的线程栈、被 trim 的堆）。
    ///
    /// 与 `truncated` 分开记：一个是「上限截断」，一个是「地址空间里有读不到的地方」。
    /// 事实相同（候选集在这几页上不完整），原因不同，调用方要能分辨——把它们并成一个
    /// 布尔会让「一个退出的线程栈」读起来像「撞了保险丝」。
    pub unreadable_pages: usize,
}

/// 首扫：在全部可写区域里找精确值。
///
/// # Errors
/// 区域枚举失败。
pub fn first_scan(process: &TargetProcess, value: &Value) -> Result<ScanSession, HostError> {
    scan_regions(process, value, Some(value), &|found| found == value)
}

/// 首扫（**未知初值**）：不看槽里是什么，把每个对齐槽的当前值都记下来。
///
/// Cheat Engine 的 `Unknown initial value`：先收全量候选，再靠续扫的
/// `unchanged` / `changed` / `increased` / `decreased` 收窄——这是「不知道
/// 要找什么数」时唯一能用的入口。`kind` 在这里只提供宽度与对齐（它的取值
/// 被忽略）；命中上限与精确首扫共用同一根保险丝。
///
/// # Errors
/// 区域枚举失败。
pub fn first_scan_unknown(process: &TargetProcess, kind: &Value) -> Result<ScanSession, HostError> {
    scan_regions(process, kind, None, &keep_unknown)
}

/// 未知初值的保留策略：**全收**——零值与非零一样是候选，
/// 因为「不知道要找什么」时任何槽都可能是那个数。
fn keep_unknown(_found: &Value) -> bool {
    true
}

fn scan_regions(
    process: &TargetProcess,
    kind: &Value,
    exact: Option<&Value>,
    keep: &dyn Fn(&Value) -> bool,
) -> Result<ScanSession, HostError> {
    let mut hits = Vec::new();
    let mut truncated = false;
    let mut unreadable_pages = 0;
    for region in writable_regions(process)? {
        let read = |at: u64, take: usize| process.read_absolute(at, take).ok();
        if scan_region(
            region,
            &read,
            kind,
            exact,
            keep,
            &mut hits,
            MAX_HITS,
            &mut unreadable_pages,
        ) {
            truncated = true;
            break;
        }
    }
    Ok(ScanSession {
        kind: kind.clone(),
        hits,
        truncated,
        unreadable_pages,
    })
}

/// 读不进来的块按**页**重试的页大小（4 KiB）。
const PAGE_BYTES: u64 = 4096;

/// 扫一个区域：按块读、块失败就按页重试。返回是否撞上 `cap` 保险丝。
///
/// `exact` 原样下传（见 [`collect_region_within`]）：精确首扫的快路径、未知首扫的解码路径。
///
/// 块读失败不是「这块区域不可读」而是「这块里**有**读不到的页」：`writable_regions` 会把相邻
/// 的 rw VMA 合并成一条区，而退出线程的栈、被 trim 的堆会在里面留洞——整块读下来一个 EIO
/// 就把最大 64 MiB 的候选一起丢了。按页重试只丢掉洞里那几页。
#[allow(clippy::too_many_arguments)]
fn scan_region(
    region: Region,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    kind: &Value,
    exact: Option<&Value>,
    keep: &dyn Fn(&Value) -> bool,
    hits: &mut Vec<ScanHit>,
    cap: usize,
    unreadable_pages: &mut usize,
) -> bool {
    let width = kind.width() as u64;
    for (at, take) in region_chunks(region) {
        // Read `width - 1` bytes past the window so a byte pattern that straddles the
        // chunk edge is still compared; the window itself stays `take` long.
        let extra = width
            .saturating_sub(1)
            .min(region.end.saturating_sub(at + take));
        if let Some(bytes) = read(at, usize::try_from(take + extra).unwrap_or(usize::MAX)) {
            if collect_region_within(
                at,
                &bytes,
                usize::try_from(take).unwrap_or(usize::MAX),
                kind,
                exact,
                keep,
                hits,
                cap,
            ) {
                return true;
            }
            continue;
        }
        // A chunk can span a hole in a merged region (a retired thread stack, a trimmed
        // heap): retry page by page, so only the hole's pages are lost.
        let mut page = 0;
        while page < take {
            let at_page = at + page;
            let len = (take - page).min(PAGE_BYTES);
            // Exactly one page: a pattern straddling this page's edge is the price of a
            // holed chunk (pages are the unit that can be read or not).
            match read(at_page, usize::try_from(len).unwrap_or(usize::MAX)) {
                Some(bytes) => {
                    if collect_region_within(
                        at_page,
                        &bytes,
                        usize::try_from(len).unwrap_or(usize::MAX),
                        kind,
                        exact,
                        keep,
                        hits,
                        cap,
                    ) {
                        return true;
                    }
                }
                None => *unreadable_pages += 1,
            }
            page += len;
        }
    }
    false
}

/// 把一个区域切成块：`(本块起始绝对地址, 本块长度)`，按序走完整个区域。
///
/// 纯函数：块大小与「走完」两件事可以脱离进程测（区域的读失败由调用方记账）。
fn region_chunks(region: Region) -> impl Iterator<Item = (u64, u64)> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let size = region.size();
        if offset >= size {
            return None;
        }
        let take = (size - offset).min(REGION_CHUNK_BYTES);
        let at = region.start + offset;
        offset += take;
        Some((at, take))
    })
}

/// 在一段字节里按 `kind` 的宽度与对齐收集命中——纯函数，对齐与上限语义由它钉住。
///
/// 整段即窗口：生产路径走 [`collect_region_within`]（块边界要多读几个字节）。
#[cfg(test)]
fn collect_region(
    region_start: u64,
    bytes: &[u8],
    kind: &Value,
    keep: &dyn Fn(&Value) -> bool,
    hits: &mut Vec<ScanHit>,
    cap: usize,
) -> bool {
    collect_region_within(
        region_start,
        bytes,
        bytes.len(),
        kind,
        None,
        keep,
        hits,
        cap,
    )
}

/// [`collect_region`] 带**逻辑窗口**：只有落在 `limit` 之内的命中算数。
///
/// `exact` 给精确首扫（`Some`）：字节串走切片比较、命中克隆模式；定宽数值仍解码（命中值要进
/// 增/减序）。`None` 是未知初值首扫，逐槽解码并问 `keep`。注意 test-only 的 [`collect_region`]
/// 包装固定传 `None`——它只覆盖未知路径。
///
/// 分块扫时一块要比窗口多读 `width - 1` 字节，否则跨块边界的字节串（`Value::Bytes`，
/// 对齐 1）永远比较不到；多读出来的那截不参与命中，靠 `limit` 截断。
#[allow(clippy::too_many_arguments)]
fn collect_region_within(
    region_start: u64,
    bytes: &[u8],
    limit: usize,
    kind: &Value,
    exact: Option<&Value>,
    keep: &dyn Fn(&Value) -> bool,
    hits: &mut Vec<ScanHit>,
    cap: usize,
) -> bool {
    let width = kind.width();
    debug_assert!(
        exact.is_none_or(|pattern| pattern.width() == width),
        "an exact pattern is judged in the same width as the scan"
    );
    let alignment = usize::try_from(kind.alignment()).unwrap_or(1);
    // Absolute alignment, like Cheat Engine: the slot address `region_start + offset`
    // must be a multiple of the alignment, not the offset inside the region. maps
    // hands out page-aligned regions, so this is usually a no-op — but a region that
    // starts mid-page must not shift every candidate slot.
    let mut offset = (alignment - region_start as usize % alignment) % alignment;
    let limit = limit.min(bytes.len());
    while offset < limit {
        let Some(window) = bytes.get(offset..offset.saturating_add(width)) else {
            break;
        };
        // An exact scan compares the window to the pattern and clones it on a hit: no
        // decode, no per-position allocation. The unknown-value scan has to hand back
        // the decoded value for every slot, so it decodes.
        let found = match exact {
            // The exact scan's `keep` is `found == pattern` by construction. For byte
            // patterns that is a slice comparison and the hit keeps the pattern; the
            // fixed-width kinds still decode, because the hit's value feeds the
            // increased/decreased ordering (`as_key` reads float bits, where `-0.0` and
            // `0.0` differ although they compare equal).
            Some(pattern) => match pattern {
                Value::Bytes(bytes) => (window == bytes.as_slice()).then(|| pattern.clone()),
                _ => kind
                    .from_bytes(window)
                    .filter(|found: &Value| found == pattern),
            },
            None => kind.from_bytes(window),
        };
        if let Some(found) = found.filter(|found| exact.is_some() || keep(found)) {
            hits.push(ScanHit {
                address: region_start + offset as u64,
                value: found,
            });
            if hits.len() >= cap {
                return true;
            }
        }
        offset += alignment;
    }
    false
}

/// 续扫：对命中集重读，按谓词过滤并**刷新历史值**（下一轮增/减判断的依据）。
///
/// 单地址读取失败 = 剔除（区域被 munmap 属常态）。
#[must_use]
pub fn next_scan(
    process: &TargetProcess,
    session: &ScanSession,
    predicate: &Predicate,
) -> ScanSession {
    let width = session.kind.width();
    let mut hits = Vec::new();
    for hit in &session.hits {
        let Ok(bytes) = process.read_absolute(hit.address, width) else {
            continue;
        };
        let Some(current) = session.kind.from_bytes(&bytes) else {
            continue;
        };
        let keep = match predicate {
            Predicate::Exact(value) => &current == value,
            Predicate::Unchanged => current == hit.value,
            Predicate::Changed => current != hit.value,
            Predicate::Increased | Predicate::Decreased => {
                let ordering = current.as_key().cmp(&hit.value.as_key());
                matches!(
                    (predicate, ordering),
                    (Predicate::Increased, std::cmp::Ordering::Greater)
                        | (Predicate::Decreased, std::cmp::Ordering::Less)
                )
            }
        };
        if keep {
            // 存「当前」值：增/减的历史永远是「上一轮」，CE 同款。
            hits.push(ScanHit {
                address: hit.address,
                value: current,
            });
        }
    }
    ScanSession {
        kind: session.kind.clone(),
        hits,
        truncated: session.truncated,
        // The holes were found while walking the regions; a later narrow pass does not
        // walk them again, so the fact travels with the session.
        unreadable_pages: session.unreadable_pages,
    }
}

#[cfg(test)]
mod tests {

    /// `diff_capped` 在撞 `MAX_DIFF_REPORT` 时说被截断了；`diff` 丢掉这个旗。
    ///
    /// mutate: capped-never-set (the flag stays false past the cap).
    #[test]
    fn a_diff_past_the_report_cap_says_so() {
        let region_start = 0x10_000;
        let mut before = Snapshot {
            runs: std::collections::BTreeMap::new(),
            skipped_regions: 0,
            unreadable_pages: 0,
        };
        let mut after = Snapshot {
            runs: std::collections::BTreeMap::new(),
            skipped_regions: 0,
            unreadable_pages: 0,
        };
        // Every word differs: one more than the cap, so the cap is hit.
        let words = MAX_DIFF_REPORT + 1;
        let mut old_bytes = Vec::with_capacity(words * 8);
        let mut new_bytes = Vec::with_capacity(words * 8);
        for index in 0..words {
            old_bytes.extend_from_slice(&(index as u64).to_le_bytes());
            new_bytes.extend_from_slice(&(!(index as u64)).to_le_bytes());
        }
        before.runs.insert(region_start, old_bytes);
        after.runs.insert(region_start, new_bytes);
        let (changes, capped) = diff_capped(&before, &after);
        assert!(capped, "one past the cap is capped");
        assert_eq!(changes.len(), MAX_DIFF_REPORT);
        // Under the cap, the flag is false and nothing is lost.
        after.runs.get_mut(&region_start).unwrap().truncate(8 * 3);
        before.runs.get_mut(&region_start).unwrap().truncate(8 * 3);
        let (changes, capped) = diff_capped(&before, &after);
        assert!(!capped, "three words are under the cap");
        assert_eq!(changes.len(), 3);
    }

    /// 多区域撞帽：帽后不再收。原实现 early return，改成 break 后外层区域循环
    /// 继续跑，每个后续区域还能再 push 一条——表会超出帽。
    #[test]
    fn a_diff_past_the_cap_stops_at_the_cap_across_regions() {
        let mut before = Snapshot {
            runs: std::collections::BTreeMap::new(),
            skipped_regions: 0,
            unreadable_pages: 0,
        };
        let mut after = Snapshot {
            runs: std::collections::BTreeMap::new(),
            skipped_regions: 0,
            unreadable_pages: 0,
        };
        // Three regions, each with more changes than the cap on its own.
        for region in 0..3u64 {
            let start = 0x10_000 + region * 0x100_000;
            let words = MAX_DIFF_REPORT + 1;
            let mut old_bytes = Vec::with_capacity(words * 8);
            let mut new_bytes = Vec::with_capacity(words * 8);
            for index in 0..words {
                old_bytes.extend_from_slice(&(index as u64).to_le_bytes());
                new_bytes.extend_from_slice(&(!(index as u64)).to_le_bytes());
            }
            before.runs.insert(start, old_bytes);
            after.runs.insert(start, new_bytes);
        }
        let (changes, capped) = diff_capped(&before, &after);
        assert!(capped);
        assert_eq!(
            changes.len(),
            MAX_DIFF_REPORT,
            "the cap holds across regions, not per region"
        );
    }

    /// **基线**有、现在没有（或没比满）的段：那截字节是未知——不报变化，但答案必须承认自己不完整；只在新增侧出现的段不算（见下）。
    ///
    /// mutate: M148 (a run nobody compared does not make the answer incomplete).
    /// mutate: M149 (a run counts as compared even when only part of it was).
    /// mutate: M151 (a run that only appeared makes the answer incomplete).
    #[test]
    fn a_diff_says_so_when_a_region_run_has_no_counterpart() {
        let mut before = Snapshot::default();
        before.runs.insert(0x8000, vec![0u8; 16]);
        // Identical snapshots say nothing is unknown.
        let mut copy = Snapshot::default();
        copy.runs.insert(0x8000, vec![0u8; 16]);
        assert!(!diff_capped(&before, &copy).1, "identical is complete");
        assert!(!diff_capped(&Snapshot::default(), &Snapshot::default()).1);
        // A run that only the **new** side has is not unknown: those bytes did not exist in
        // the baseline, and this list never promised to report new memory. Counting them made
        // `capped` almost always true on a live target (M151).
        let mut grown = Snapshot::default();
        grown.runs.insert(0x8000, vec![0u8; 16]);
        grown.runs.insert(0x9000, vec![0u8; 16]);
        let (changes, capped) = diff_capped(&before, &grown);
        assert!(changes.is_empty(), "the shared run did not change");
        assert!(!capped, "a run that only appeared is not a missing answer");
        // A baseline run with no counterpart now (a thread stack that went away): unknown.
        let (changes, capped) = diff_capped(&grown, &before);
        assert!(changes.is_empty(), "nothing is compared");
        assert!(capped, "a baseline run with no counterpart is unknown");
        // A baseline run that got shorter (a trimmed heap): the missing tail is unknown.
        let mut trimmed = Snapshot::default();
        trimmed.runs.insert(0x8000, vec![0u8; 8]);
        let (changes, capped) = diff_capped(&before, &trimmed);
        assert!(changes.is_empty());
        assert!(capped, "a shortened run leaves its tail unknown");
    }
    /// 输出按地址升序——这是契约。两个段（中间一个洞）各有一处变化，答案必须按地址排。
    #[test]
    fn diff_answers_in_address_order() {
        let mut before = Snapshot::default();
        let mut after = Snapshot::default();
        // Two runs, a hole between them, one changed word in each.
        before.runs.insert(0x1000, vec![0u8; 16]);
        let mut first = vec![0u8; 16];
        first[8] = 1;
        after.runs.insert(0x1000, first);
        before.runs.insert(0x3000, vec![0u8; 32]);
        let mut second = vec![0u8; 32];
        second[16] = 2;
        after.runs.insert(0x3000, second);
        let changes = diff(&before, &after);
        let addresses: Vec<u64> = changes.iter().map(|change| change.address).collect();
        assert_eq!(addresses, vec![0x1008, 0x3010], "by address, run after run");
    }

    /// 一个没有地址空间的目标不是「没有可扫描区域」。exec 之后或者僵尸状态下，
    /// 持有描述符读出来是空文本；按旧路径读会被标成「不完整」，现在两块区域提取
    /// 都直接报错——与 modules() 对同一种状态的处理一致。
    ///
    /// mutate: empty-is-a-scan (returning an empty region list for an empty maps).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_target_without_an_address_space_has_no_regions() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let process = crate::TargetProcess::open(pid).expect("open the child");
        assert!(!readable_regions(&process)
            .expect("a live target has regions")
            .is_empty());
        let _ = child.kill();
        // Not reaped: the descriptor still opens, the maps read empty, and the
        // guard names the reason. (After the reap the read itself says ESRCH.)
        let stat = format!("/proc/{pid}/stat");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let state = std::fs::read_to_string(&stat).ok().and_then(|text| {
                text.rsplit(')')
                    .next()
                    .and_then(|after| after.trim().chars().next())
            });
            if state == Some('Z') {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "never became a zombie: {state:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        for error in [
            readable_regions(&process).expect_err("no regions"),
            writable_regions(&process).expect_err("no regions"),
        ] {
            let message = error.to_string();
            assert!(
                message.contains("no address space"),
                "the empty maps is the reason: {message}"
            );
        }
        let _ = child.wait();
    }
    use super::*;

    #[test]
    fn value_from_bytes_roundtrip() {
        let value = Value::U32(0xdead_beef);
        let parsed = value.from_bytes(&0xdead_beef_u32.to_le_bytes()).unwrap();
        assert_eq!(parsed, value);
        assert_eq!(Value::Bytes(vec![1, 2]).width(), 2);
        assert_eq!(Value::U64(0).alignment(), 8);
    }

    #[test]
    fn snapshot_read_spans_one_region_run_at_a_time() {
        let mut runs = BTreeMap::new();
        runs.insert(0x1000u64, vec![1u8, 2, 3, 4, 5, 6, 7, 8]);
        runs.insert(0x2000u64, vec![9u8; 8]);
        let snapshot = Snapshot {
            runs,
            skipped_regions: 0,
            unreadable_pages: 0,
        };
        assert_eq!(snapshot.read(0x1002, 3), Some(&[3u8, 4, 5][..]));
        assert_eq!(snapshot.read(0x0fff, 1), None);
        assert_eq!(snapshot.read(0x1008, 1), None);
        // Across the hole it refuses: a window is never stitched together from two runs.
        assert_eq!(
            snapshot.read(0x1006, 4),
            None,
            "0x1006..0x100a leaves the run"
        );
        assert_eq!(
            snapshot.read(0x1ffc, 8),
            None,
            "0x1ffc..0x2004 crosses the hole"
        );
        assert_eq!(snapshot.read(0x2000, 8), Some(&[9u8; 8][..]));
    }

    #[test]
    fn diff_reports_changed_words_sorted() {
        let mut before = BTreeMap::new();
        before.insert(0x2000u64, vec![0u8; 16]);
        let mut after = BTreeMap::new();
        after.insert(0x2000u64, {
            let mut bytes = vec![0u8; 16];
            bytes[0] = 9;
            bytes[11] = 7;
            bytes
        });
        let changes = diff(
            &Snapshot {
                runs: before,
                skipped_regions: 0,
                unreadable_pages: 0,
            },
            &Snapshot {
                runs: after,
                skipped_regions: 0,
                unreadable_pages: 0,
            },
        );
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].address, 0x2000);
        assert_eq!(changes[1].address, 0x2008);
    }

    #[test]
    fn increased_decreased_use_previous_value_history() {
        let value = Value::U32(0);
        let hit = |address: u64, v: u32| ScanHit {
            address,
            value: Value::U32(v),
        };
        // 历史 10 → 当前 12：Increased 过、Decreased 不过、Changed 过、Unchanged 不过。
        let session = ScanSession {
            kind: value.clone(),
            hits: vec![hit(0x1000, 10)],
            truncated: false,
            unreadable_pages: 0,
        };
        let mut after = session.clone();
        after.hits[0].value = Value::U32(12);
        assert!(compare(&session, &after, &Predicate::Increased));
        assert!(!compare(&session, &after, &Predicate::Decreased));
        assert!(compare(&session, &after, &Predicate::Changed));
        assert!(!compare(&session, &after, &Predicate::Unchanged));
    }

    /// 纯逻辑比较垫片：给测试用（真车道走 `next_scan`）。
    fn compare(before: &ScanSession, after: &ScanSession, predicate: &Predicate) -> bool {
        let hit = &before.hits[0];
        let current = &after.hits[0].value;
        match predicate {
            Predicate::Exact(_) => false,
            Predicate::Unchanged => current == &hit.value,
            Predicate::Changed => current != &hit.value,
            Predicate::Increased | Predicate::Decreased => {
                let ordering = current.as_key().cmp(&hit.value.as_key());
                matches!(
                    (predicate, ordering),
                    (Predicate::Increased, std::cmp::Ordering::Greater)
                        | (Predicate::Decreased, std::cmp::Ordering::Less)
                )
            }
        }
    }

    /// 对齐看**绝对地址**：region 从奇址起时，第一个候选是下一个对齐槽。
    ///
    /// mutate: M6 (alignment counted from the region start instead of the address).
    #[test]
    fn collect_region_aligns_on_absolute_addresses() {
        let bytes = vec![0u8; 16];
        let mut hits = Vec::new();
        collect_region(
            0x1003,
            &bytes,
            &Value::U32(0),
            &|_found| true,
            &mut hits,
            100,
        );
        let addresses: Vec<u64> = hits.iter().map(|h| h.address).collect();
        // 16 white-box bytes from offset 1 hold three u32 slots.
        assert_eq!(addresses, vec![0x1004, 0x1008, 0x100c]);
    }

    /// 浮点的 `increased`/`decreased` 按**数值序**，不是位模式序：负数不能比正数大。
    ///
    /// 有符号整数同理：`increased` 对 -5 → 0 必须成立，不能靠无符号位模式。
    ///
    /// mutate: M9 (the i32 key casts instead of flipping the sign bit).
    #[test]
    fn integer_keys_order_negatives_below_positives() {
        assert!(Value::I32(-5).as_key() < Value::I32(0).as_key());
        assert!(Value::I32(-1).as_key() < Value::I32(1).as_key());
        assert!(Value::I32(1).as_key() < Value::I32(2).as_key());
    }

    /// mutate: M7 (the float key falls back to the raw bit pattern).
    #[test]
    fn float_keys_order_negatives_below_positives() {
        assert!(Value::F32(-2.0).as_key() < Value::F32(-1.0).as_key());
        assert!(Value::F32(-1.0).as_key() < Value::F32(0.0).as_key());
        assert!(Value::F32(0.0).as_key() < Value::F32(1.0).as_key());
        // -0.0 and 0.0 tie-break as ordered neighbours; both compare below 1.0.
        assert!(Value::F32(-0.0).as_key() < Value::F32(1.0).as_key());
    }

    /// 未知初值的保留策略对零与非零一视同仁（`first_scan_unknown` 用的就是它）。
    ///
    /// mutate: M1 (the unknown policy starts filtering).
    #[test]
    fn keep_unknown_accepts_zero_and_nonzero_alike() {
        for value in [
            Value::U32(0),
            Value::I32(0),
            Value::U64(0),
            Value::F32(0.0),
            Value::U32(7),
            Value::Bytes(vec![0, 0]),
        ] {
            assert!(keep_unknown(&value), "{value:?} must stay a candidate");
        }
    }

    /// 未知初值：每个对齐槽都进候选，零值也不例外——这正是它与精确首扫的分野。
    #[test]
    fn unknown_initial_value_collects_every_aligned_slot_including_zeros() {
        let bytes = vec![0u8; 16];
        let mut hits = Vec::new();
        collect_region(
            0x1000,
            &bytes,
            &Value::U32(0),
            &|_found| true,
            &mut hits,
            100,
        );
        let addresses: Vec<u64> = hits.iter().map(|h| h.address).collect();
        assert_eq!(addresses, vec![0x1000, 0x1004, 0x1008, 0x100c]);
        assert!(hits.iter().all(|h| h.value == Value::U32(0)));
    }

    /// 上限是硬闸：候选攒到 `cap` 就停，并且**返回 true**（调用方据此标 `truncated`）。
    ///
    /// mutate: M2 (the candidate cap is dropped).
    #[test]
    fn collect_region_stops_at_the_cap() {
        let bytes = vec![0u8; 4096];
        let mut hits = Vec::new();
        let capped = collect_region(0x2000, &bytes, &Value::U64(0), &|_found| true, &mut hits, 3);
        assert!(capped, "hitting the cap must say so");
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[2].address, 0x2010);
        let mut all = Vec::new();
        let capped = collect_region(
            0x2000,
            &bytes,
            &Value::U64(0),
            &|_found| true,
            &mut all,
            1000,
        );
        assert!(!capped, "an unbounded run is not truncated");
        assert_eq!(all.len(), 512);
    }

    /// 对齐由 kind 决定：AOB（`Bytes`）按 1 字节步进，`u64` 按 8。
    ///
    /// mutate: M5 (every slot is stepped one byte at a time).
    #[test]
    fn collect_region_aligns_by_kind() {
        let bytes = vec![0xAAu8; 16];
        let mut bytes_hits = Vec::new();
        collect_region(
            0x3000,
            &bytes,
            &Value::Bytes(vec![0xAA; 2]),
            &|_found| true,
            &mut bytes_hits,
            100,
        );
        assert_eq!(bytes_hits.len(), 15); // 宽度 2 在 16 字节里起 15 处
        let mut u64_hits = Vec::new();
        collect_region(
            0x3000,
            &bytes,
            &Value::U64(0),
            &|_found| true,
            &mut u64_hits,
            100,
        );
        assert_eq!(u64_hits.len(), 2); // 对齐 8：0x3000 与 0x3008
    }

    /// 一个区域按块走完：块起点连续、块大小不超过上限、最后一块是余数、总和等于区域大小。
    ///
    /// mutate: M135 (only the first chunk of a region is read).
    #[test]
    fn region_chunks_cover_the_whole_region() {
        let size = REGION_CHUNK_BYTES * 3 + 5;
        let region = Region {
            start: 0x10_0000,
            end: 0x10_0000 + size,
        };
        // Bounded: a mutant that never advances must fail fast, not hang the run.
        let chunks: Vec<(u64, u64)> = region_chunks(region).take(8).collect();
        assert_eq!(
            chunks.len(),
            4,
            "three full chunks and a remainder: {chunks:?}"
        );
        assert_eq!(chunks[0], (0x10_0000, REGION_CHUNK_BYTES));
        assert_eq!(chunks[1].0, 0x10_0000 + REGION_CHUNK_BYTES);
        assert_eq!(chunks[3].1, 5);
        assert_eq!(chunks.iter().map(|(_, take)| take).sum::<u64>(), size);
        // A region smaller than one chunk is one chunk.
        let small = Region {
            start: 0x2000,
            end: 0x2100,
        };
        assert_eq!(
            region_chunks(small).take(4).collect::<Vec<_>>(),
            vec![(0x2000, 0x100)]
        );
    }

    /// 快照装不下的区：边界是「恰好一块」，且计划把它们计数（`capture` 的读失败那半见 `read_planned` 的测试）。
    #[test]
    fn a_snapshot_skips_the_regions_it_cannot_store() {
        assert!(region_fits_a_snapshot(Region {
            start: 0x1000,
            end: 0x1000 + PAGE_BYTES,
        }));
        assert!(region_fits_a_snapshot(Region {
            start: 0x1000,
            end: 0x1000 + REGION_CHUNK_BYTES,
        }));
        assert!(!region_fits_a_snapshot(Region {
            start: 0x1000,
            end: 0x1001 + REGION_CHUNK_BYTES,
        }));
        // The plan is pure: a region that does not fit is not kept, and it is counted.
        let small = Region {
            start: 0x10_0000,
            end: 0x10_0000 + REGION_CHUNK_BYTES,
        };
        let big = Region {
            start: 0x20_0000,
            end: 0x20_0000 + REGION_CHUNK_BYTES + 1,
        };
        let (kept, skipped) = snapshot_plan(&[small, big]);
        assert_eq!(kept, vec![small], "only the region that fits is kept");
        assert_eq!(skipped, 1, "the one that does not fit is counted");
    }

    /// 跨块边界的字节串必须被扫到：块边界不是候选边界。
    ///
    /// mutate: M140 (a chunk does not read the bytes past its window)
    /// mutate: M142 (every window matches the exact byte pattern, so decoys are reported too).
    #[test]
    fn a_byte_pattern_across_a_region_chunk_edge_is_found() {
        const PATTERN: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
        let start = 0x10_0000u64;
        let size = (REGION_CHUNK_BYTES + PAGE_BYTES) as usize;
        let mut buffer = vec![0u8; size];
        let edge = REGION_CHUNK_BYTES as usize;
        // Two bytes before the edge, two after: only a chunk that reads past its window
        // can see the whole pattern.
        buffer[edge - 2..edge + 2].copy_from_slice(&PATTERN);
        // A decoy that shares only the pattern's last byte: a comparison that looks at
        // the last byte alone would report it (M143).
        buffer[16..20].copy_from_slice(&[0x11, 0x22, 0x33, PATTERN[3]]);
        let read = |at: u64, len: usize| {
            let begin = usize::try_from(at - start).ok()?;
            let end = begin.checked_add(len)?;
            if end > buffer.len() {
                return None;
            }
            Some(buffer[begin..end].to_vec())
        };
        let mut hits = Vec::new();
        let mut unreadable_pages = 0;
        let fused = scan_region(
            Region {
                start,
                end: start + size as u64,
            },
            &read,
            &Value::Bytes(PATTERN.to_vec()),
            Some(&Value::Bytes(PATTERN.to_vec())),
            &|found| found == &Value::Bytes(PATTERN.to_vec()),
            &mut hits,
            200_000,
            &mut unreadable_pages,
        );
        assert!(!fused);
        assert_eq!(unreadable_pages, 0);
        assert_eq!(
            hits.iter().map(|hit| hit.address).collect::<Vec<_>>(),
            vec![start + edge as u64 - 2],
            "the pattern straddling the chunk edge is a hit exactly once"
        );
    }

    /// 快照的读失败与「太大」一样要计数：**一页都读不进来**的区不能默默缺席。
    ///
    /// mutate: M139 (a snapshot skips a region without counting it).
    #[test]
    fn a_snapshot_counts_a_region_it_cannot_read_at_all() {
        let kept = [
            Region {
                start: 0x1000,
                end: 0x1008,
            },
            Region {
                start: 0x2000,
                end: 0x2008,
            },
        ];
        let read = |at: u64, take: usize| {
            if at == 0x2000 {
                None
            } else {
                Some(vec![0u8; take])
            }
        };
        let (runs, skipped, unreadable_pages) = read_planned(&kept, read);
        assert_eq!(runs.len(), 1, "the readable region is in the snapshot");
        assert_eq!(skipped, 1, "the unreadable one is counted");
        assert_eq!(unreadable_pages, 1, "its single page is the unreadable one");
    }

    /// 一个洞不该让整区从快照里消失：整读失败就按页重试，洞两边的页各自成段，
    /// 只有洞那页记进 `unreadable_pages`，而洞**不是**「跳过的区」。
    ///
    /// mutate: M141 (a page that cannot be read is not counted).
    /// mutate: M144 (a snapshot gives up on the whole region when one page fails).
    /// mutate: M147 (the run collected before a hole is dropped).
    #[test]
    fn a_snapshot_region_with_a_hole_keeps_the_pages_around_it() {
        let hole = 0x3000 + PAGE_BYTES;
        let kept = [Region {
            start: 0x3000,
            end: 0x3000 + PAGE_BYTES * 3,
        }];
        let read = |at: u64, take: usize| {
            let end = at + u64::try_from(take).unwrap_or(u64::MAX);
            if at < hole + PAGE_BYTES && end > hole {
                None
            } else {
                Some(vec![0xabu8; take])
            }
        };
        let (runs, skipped, unreadable_pages) = read_planned(&kept, read);
        assert_eq!(runs.len(), 2, "the pages around the hole are two runs");
        assert_eq!(skipped, 0, "a hole is not a skipped region");
        assert_eq!(unreadable_pages, 1, "exactly the hole page is unreadable");
        let starts: Vec<u64> = runs.keys().copied().collect();
        assert_eq!(starts, vec![0x3000, hole + PAGE_BYTES]);
        let first = usize::try_from(PAGE_BYTES).expect("one page fits usize");
        assert_eq!(
            runs[&0x3000].len(),
            first,
            "the run before the hole is a page"
        );
    }

    /// 洞把区切成两段：两边段表不同也要按**地址**比，且某侧有洞时答案是不完整。
    ///
    /// mutate: M145 (a diff only compares runs that start at the same address).
    /// mutate: M146 (a page that could not be read does not cap the diff).
    /// mutate: M150 (a page the baseline could not read does not cap the diff).
    #[test]
    fn a_diff_reads_changes_in_a_region_split_by_a_hole() {
        let mut before = Snapshot::default();
        let mut after = Snapshot::default();
        let mut long = [0u8; 0x80];
        long[0x70] = 3;
        before.runs.insert(0x4000, vec![0u8; 0x80]);
        // The same region, split by a hole that opened since: two runs, the change in the second.
        after.runs.insert(0x4000, vec![0u8; 0x40]);
        after.runs.insert(0x4048, long[0x48..].to_vec());
        after.unreadable_pages = 1;
        let (changes, capped) = diff_capped(&before, &after);
        assert_eq!(
            changes
                .iter()
                .map(|change| change.address)
                .collect::<Vec<_>>(),
            vec![0x4070],
            "the change past the hole is found, at its own address"
        );
        assert!(
            capped,
            "a page nobody could read makes the answer incomplete"
        );
        // Same split on both sides and no holes: a change in the second run, and no cap.
        let mut split_before = Snapshot::default();
        let mut split_after = Snapshot::default();
        split_before.runs.insert(0x4000, vec![0u8; 0x40]);
        split_before.runs.insert(0x4048, vec![0u8; 0x38]);
        split_after.runs.insert(0x4000, vec![0u8; 0x40]);
        split_after.runs.insert(0x4048, vec![1u8; 0x38]);
        let (changes, capped) = diff_capped(&split_before, &split_after);
        assert_eq!(
            changes
                .iter()
                .map(|change| change.address)
                .collect::<Vec<_>>(),
            (0x4048..0x4080).step_by(8).collect::<Vec<_>>(),
            "every word of the second run changed"
        );
        assert!(!capped, "two complete snapshots are a complete answer");
        // The same hole on both sides: the runs line up, so no run is short - but the hole
        // is bytes nobody could read, so the answer is incomplete anyway.
        let mut holed_before = Snapshot::default();
        holed_before.runs.insert(0x5000, vec![0u8; 8]);
        let mut holed_after = Snapshot::default();
        holed_after.runs.insert(0x5000, vec![0u8; 8]);
        holed_after.unreadable_pages = 1;
        assert!(
            diff_capped(&holed_before, &holed_after).1,
            "an unreadable page caps the diff even when both sides agree on the hole"
        );
        // And the same on the baseline side: which side lost the page does not matter.
        let mut holed_baseline = Snapshot::default();
        holed_baseline.runs.insert(0x5000, vec![0u8; 8]);
        holed_baseline.unreadable_pages = 1;
        assert!(
            diff_capped(&holed_baseline, &holed_before).1,
            "a page the baseline could not read caps the diff too"
        );
    }

    /// 快照跳过过大区时 `diff_capped` 必须说「不完整」（不只是「撞了 MAX_DIFF_REPORT」）。
    ///
    /// mutate: M137 (a skipped region does not cap the diff).
    #[test]
    fn a_snapshot_that_skipped_a_region_caps_the_diff() {
        let mut before = Snapshot::default();
        let mut after = Snapshot::default();
        before.runs.insert(0x2000, vec![0u8; 8]);
        after.runs.insert(0x2000, vec![1u8; 8]);
        assert!(!diff_capped(&before, &after).1, "no skip, no cap");
        // 同一份快照，只是「有区域被跳过」：变化表没撞上限，但基线不完整，仍要说出来。
        let skipped = Snapshot {
            runs: after.runs.clone(),
            skipped_regions: 1,
            unreadable_pages: 0,
        };
        let (changes, capped) = diff_capped(&before, &skipped);
        assert_eq!(changes.len(), 1);
        assert!(capped, "a skipped region is an incomplete baseline");
    }

    /// 枚举**不丢**超大区：一条比块大的可写映射必须留在可写区列表里。
    ///
    /// mutate: M136 (a writable region bigger than a chunk is dropped again).
    #[test]
    fn a_region_bigger_than_a_chunk_is_still_enumerated() {
        // A fresh 70 MiB allocation gets its own mapping (glibc mmaps anything this
        // large), and the mapping is the thing the enumeration must keep.
        let mut big = vec![0u8; 70 * 1024 * 1024];
        big[0] = 1;
        let start = big.as_ptr() as u64;
        let end = start + big.len() as u64;
        let process = crate::TargetProcess::open(i32::try_from(std::process::id()).expect("pid"))
            .expect("opens this process");
        let regions = writable_regions(&process).expect("enumerates");
        assert!(
            regions
                .iter()
                .any(|region| region.start <= start && region.end >= end),
            "the allocation's mapping is enumerated: {start:#x}..{end:#x}, regions={}",
            regions.len()
        );
        // Keep the allocation alive until after the assertion.
        assert_eq!(big[0], 1);
    }

    /// 合并区里的**洞**只丢洞那几页：块读失败要按页重试，而不是整块 64 MiB 一起丢。
    ///
    /// `writable_regions` 把相邻 rw VMA 合并成一条区，而退出的线程栈 / 被 trim 的堆会在
    /// 里面留洞；整块读会以一个 EIO 把整块候选带走（旧实现更狠：整区跳过）。
    ///
    /// mutate: M138 (a failed chunk is not retried page by page).
    #[test]
    fn a_region_with_a_hole_loses_only_the_hole() {
        const SENTINEL: u64 = 0x5A5A_1234_9876_4321;
        let start = 0x10_0000u64;
        let size = (PAGE_BYTES * 64) as usize;
        let mut buffer = vec![0u8; size];
        let sentinel_offset = size - 16;
        buffer[sentinel_offset..sentinel_offset + 8].copy_from_slice(&SENTINEL.to_le_bytes());
        // Three pages in the middle of the chunk read as EIO.
        let hole = (PAGE_BYTES * 30) as usize..(PAGE_BYTES * 33) as usize;
        let read = |at: u64, len: usize| {
            let begin = usize::try_from(at - start).ok()?;
            let end = begin.checked_add(len)?;
            if end > buffer.len() || (begin < hole.end && end > hole.start) {
                return None;
            }
            Some(buffer[begin..end].to_vec())
        };
        let region = Region {
            start,
            end: start + size as u64,
        };
        let mut hits = Vec::new();
        let mut unreadable_pages = 0;
        let fused = scan_region(
            region,
            &read,
            &Value::U64(SENTINEL),
            Some(&Value::U64(SENTINEL)),
            &|found| found == &Value::U64(SENTINEL),
            &mut hits,
            200_000,
            &mut unreadable_pages,
        );
        assert!(!fused, "a few hits are not the fuse");
        assert_eq!(unreadable_pages, 3, "only the hole's pages are lost");
        // Exactly one slot holds the sentinel: an exact scan that matched everything would
        // list every aligned slot, and `any` would still pass.
        assert_eq!(
            hits.iter().map(|hit| hit.address).collect::<Vec<_>>(),
            vec![start + sentinel_offset as u64],
            "only the sentinel is a hit"
        );
    }

    /// 窗口只有**整体相等**才算命中：前缀相同、末字节相同的诱饵都不是。
    ///
    /// mutate: M143 (the byte comparison only looks at the last byte).
    #[test]
    fn a_window_matches_only_when_it_is_that_value() {
        let pattern = Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef]);
        let start = 0x200000u64;
        // Three windows: the pattern, a decoy sharing only its last byte, and a decoy
        // sharing only its prefix.
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        bytes[8..12].copy_from_slice(&[0x11, 0x22, 0x33, 0xef]);
        bytes[16..20].copy_from_slice(&[0xde, 0xad, 0xbe, 0x00]);
        let read = |at: u64, len: usize| -> Option<Vec<u8>> {
            let begin = usize::try_from(at - start).ok()?;
            let end = begin.checked_add(len)?;
            if end > bytes.len() {
                return None;
            }
            Some(bytes[begin..end].to_vec())
        };
        let region = Region {
            start,
            end: start + bytes.len() as u64,
        };
        let mut hits = Vec::new();
        let mut unreadable_pages = 0;
        let fused = scan_region(
            region,
            &read,
            &pattern,
            Some(&pattern),
            &|found| found == &pattern,
            &mut hits,
            200_000,
            &mut unreadable_pages,
        );
        assert!(!fused, "a few hits are not the fuse");
        assert_eq!(unreadable_pages, 0, "the whole buffer is readable");
        assert_eq!(
            hits.iter().map(|hit| hit.address).collect::<Vec<_>>(),
            vec![start],
            "only the whole window is a hit"
        );
    }
}
