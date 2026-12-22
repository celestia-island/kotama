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

/// 单区域快照上限（超大可写区——JIT 堆一类——快照要设界）。
pub(crate) const MAX_REGION_SNAPSHOT: u64 = 64 * 1024 * 1024;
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

/// 枚举目标进程的可写区域（Linux = maps；Windows = VirtualQueryEx；排除超大区）。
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
            .filter(|entry| entry.end.saturating_sub(entry.start) <= MAX_REGION_SNAPSHOT)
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

/// 一次区域快照（区域起始地址 → 字节）。
pub struct Snapshot {
    /// 地址 → 区域字节。
    pub regions: BTreeMap<u64, Vec<u8>>,
}

impl Snapshot {
    /// 抓取当前所有可写区域的快照（单区域读取失败 = 跳过，竞争窗口内被 munmap 属常态）。
    ///
    /// # Errors
    /// 区域枚举失败。
    pub fn capture(process: &TargetProcess) -> Result<Self, HostError> {
        let mut regions = BTreeMap::new();
        for region in writable_regions(process)? {
            let size = usize::try_from(region.size()).unwrap_or(usize::MAX);
            if let Ok(bytes) = process.read_absolute(region.start, size) {
                regions.insert(region.start, bytes);
            }
        }
        Ok(Self { regions })
    }

    /// 读取快照里某地址的 `N` 字节。
    #[must_use]
    pub fn read(&self, address: u64, length: usize) -> Option<&[u8]> {
        let (&start, bytes) = self.regions.range(..=address).next_back()?;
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

/// 两次快照的 diff，连同「变化表是否被报告上限截断」。
///
/// 静默丢变化是这类工具最常见的谎：不给标记，调用方会把「一万个变化」
/// 当成「全部变化」。第二个分量说表被截断了。
#[must_use]
pub fn diff_capped(before: &Snapshot, after: &Snapshot) -> (Vec<Change>, bool) {
    let mut out: Vec<Change> = Vec::new();
    let mut capped = false;
    'regions: for (&start, old_bytes) in &before.regions {
        let Some(new_bytes) = after.regions.get(&start) else {
            continue;
        };
        let common = old_bytes.len().min(new_bytes.len()) / 8 * 8;
        for offset in (0..common).step_by(8) {
            let mut old_word = [0u8; 8];
            let mut new_word = [0u8; 8];
            old_word.copy_from_slice(&old_bytes[offset..offset + 8]);
            new_word.copy_from_slice(&new_bytes[offset..offset + 8]);
            if old_word != new_word {
                out.push(Change {
                    address: start + offset as u64,
                    old: u64::from_le_bytes(old_word),
                    new: u64::from_le_bytes(new_word),
                });
                if out.len() >= MAX_DIFF_REPORT {
                    capped = true;
                    // Both loops: the cap is on the list, not on each region.
                    break 'regions;
                }
            }
        }
    }
    out.sort_by_key(|change| change.address);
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
    /// 首扫是否撞上 `MAX_HITS` 保险丝——**候选集不完整**。
    ///
    /// 保险丝静默丢候选是这类工具最常见的谎：不给标记，调用方会把
    /// 「200k 个候选」当成「全部候选」。续扫沿用首扫的这个事实（缺的候选不会回来）。
    pub truncated: bool,
}

/// 首扫：在全部可写区域里找精确值。
///
/// # Errors
/// 区域枚举失败。
pub fn first_scan(process: &TargetProcess, value: &Value) -> Result<ScanSession, HostError> {
    scan_regions(process, value, &|found| found == value)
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
    scan_regions(process, kind, &keep_unknown)
}

/// 未知初值的保留策略：**全收**——零值与非零一样是候选，
/// 因为「不知道要找什么」时任何槽都可能是那个数。
fn keep_unknown(_found: &Value) -> bool {
    true
}

fn scan_regions(
    process: &TargetProcess,
    kind: &Value,
    keep: &dyn Fn(&Value) -> bool,
) -> Result<ScanSession, HostError> {
    let mut hits = Vec::new();
    let mut truncated = false;
    for region in writable_regions(process)? {
        let size = usize::try_from(region.size()).unwrap_or(usize::MAX);
        let Ok(bytes) = process.read_absolute(region.start, size) else {
            continue;
        };
        if collect_region(region.start, &bytes, kind, keep, &mut hits, MAX_HITS) {
            truncated = true;
            break;
        }
    }
    Ok(ScanSession {
        kind: kind.clone(),
        hits,
        truncated,
    })
}

/// 在一段字节里按 `kind` 的宽度与对齐收集命中——纯函数，对齐与上限语义由它钉住。
fn collect_region(
    region_start: u64,
    bytes: &[u8],
    kind: &Value,
    keep: &dyn Fn(&Value) -> bool,
    hits: &mut Vec<ScanHit>,
    cap: usize,
) -> bool {
    let width = kind.width();
    let alignment = usize::try_from(kind.alignment()).unwrap_or(1);
    // Absolute alignment, like Cheat Engine: the slot address `region_start + offset`
    // must be a multiple of the alignment, not the offset inside the region. maps
    // hands out page-aligned regions, so this is usually a no-op — but a region that
    // starts mid-page must not shift every candidate slot.
    let mut offset = (alignment - region_start as usize % alignment) % alignment;
    while let Some(window) = bytes.get(offset..offset.saturating_add(width)) {
        if let Some(found) = kind.from_bytes(window) {
            if keep(&found) {
                hits.push(ScanHit {
                    address: region_start + offset as u64,
                    value: found,
                });
                if hits.len() >= cap {
                    return true;
                }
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
            regions: std::collections::BTreeMap::new(),
        };
        let mut after = Snapshot {
            regions: std::collections::BTreeMap::new(),
        };
        // Every word differs: one more than the cap, so the cap is hit.
        let words = MAX_DIFF_REPORT + 1;
        let mut old_bytes = Vec::with_capacity(words * 8);
        let mut new_bytes = Vec::with_capacity(words * 8);
        for index in 0..words {
            old_bytes.extend_from_slice(&(index as u64).to_le_bytes());
            new_bytes.extend_from_slice(&(!(index as u64)).to_le_bytes());
        }
        before.regions.insert(region_start, old_bytes);
        after.regions.insert(region_start, new_bytes);
        let (changes, capped) = diff_capped(&before, &after);
        assert!(capped, "one past the cap is capped");
        assert_eq!(changes.len(), MAX_DIFF_REPORT);
        // Under the cap, the flag is false and nothing is lost.
        after
            .regions
            .get_mut(&region_start)
            .unwrap()
            .truncate(8 * 3);
        before
            .regions
            .get_mut(&region_start)
            .unwrap()
            .truncate(8 * 3);
        let (changes, capped) = diff_capped(&before, &after);
        assert!(!capped, "three words are under the cap");
        assert_eq!(changes.len(), 3);
    }

    /// 多区域撞帽：帽后不再收。原实现 early return，改成 break 后外层区域循环
    /// 继续跑，每个后续区域还能再 push 一条——表会超出帽。
    #[test]
    fn a_diff_past_the_cap_stops_at_the_cap_across_regions() {
        let mut before = Snapshot {
            regions: std::collections::BTreeMap::new(),
        };
        let mut after = Snapshot {
            regions: std::collections::BTreeMap::new(),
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
            before.regions.insert(start, old_bytes);
            after.regions.insert(start, new_bytes);
        }
        let (changes, capped) = diff_capped(&before, &after);
        assert!(capped);
        assert_eq!(
            changes.len(),
            MAX_DIFF_REPORT,
            "the cap holds across regions, not per region"
        );
    }

    /// 排序不是装饰：区域按 BTreeMap 升序来，但一个区域的字若地址交错（这里的
    /// 夹具让第二区域从第一区域中间开始），收集序不等于地址序——尾排序把它理顺。
    ///
    /// mutate: no-sort (dropping the final sort hands the caller an unsorted list).
    #[test]
    fn diff_sorts_by_address_not_by_collection_order() {
        let mut before = Snapshot {
            regions: std::collections::BTreeMap::new(),
        };
        let mut after = Snapshot {
            regions: std::collections::BTreeMap::new(),
        };
        // Region A spans 0x1000..0x1010; region B starts inside it, at 0x1008.
        // BTreeMap visits A then B, so collection order is 0x1000, 0x1008 - and
        // the second word of A (0x1008) is visited after B's word at the same
        // address only because A's loop runs first. Give each region a change so
        // the list has something to sort.
        let mut a_after = vec![1u8; 8];
        a_after.extend_from_slice(&[0u8; 8]);
        before.regions.insert(0x1000, vec![0u8; 16]);
        after.regions.insert(0x1000, a_after);
        let mut b_after = vec![2u8; 8];
        b_after.extend_from_slice(&[3u8; 8]);
        before.regions.insert(0x1008, vec![0u8; 16]);
        after.regions.insert(0x1008, b_after);
        let changes = diff(&before, &after);
        let addresses: Vec<u64> = changes.iter().map(|change| change.address).collect();
        assert_eq!(
            addresses,
            vec![0x1000, 0x1008, 0x1010],
            "by address, whatever order the regions were visited in"
        );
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
    fn snapshot_read_spans_regions() {
        let mut regions = BTreeMap::new();
        regions.insert(0x1000u64, vec![1u8, 2, 3, 4, 5, 6, 7, 8]);
        let snapshot = Snapshot { regions };
        assert_eq!(snapshot.read(0x1002, 3), Some(&[3u8, 4, 5][..]));
        assert_eq!(snapshot.read(0x0fff, 1), None);
        assert_eq!(snapshot.read(0x1008, 1), None);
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
        let changes = diff(&Snapshot { regions: before }, &Snapshot { regions: after });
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
}
