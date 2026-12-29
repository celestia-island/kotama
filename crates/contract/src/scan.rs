//! `kotama.scan/1` 的 JSON DTO：一次扫描或收窄的结果。
//!
//! `hits` 是地址字符串（小写 `0x%x`）的数组——地址不进 JSON number，前端不必
//! 再转一遍 bigint；`count` 是命中数；`truncated` 是命中上限的保险丝（true 时
//! `hits` 只是前缀）；`unreadable_pages` 是读不进来的页数（这些页上的候选集不完整，
//! 与保险丝分开报）。`scan_id` 由 `scan_start` 铸造，`scan_next` 沿用它。

use serde::Serialize;

/// `kotama.scan/1` 顶层文档。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct ScanJson {
    /// 契约版本串（`kotama.scan/1`）。结构不兼容才加一。
    pub schema: &'static str,
    /// 结果所属的扫描 id（`scan_start` 铸造，`scan_next` 沿用）。
    pub scan_id: String,
    /// 命中地址（小写 `0x%x` 字符串数组）。
    // mutate: M14 (scan hits typed as numbers)
    pub hits: Vec<String>,
    /// 命中数（= `hits.len()`，JSON number）。
    pub count: usize,
    /// 候选集是否撞过命中上限；true 时 `hits` 只是前缀。
    pub truncated: bool,
    /// 读不进来的页数（候选集在这几页上不完整）。
    pub unreadable_pages: usize,
}
