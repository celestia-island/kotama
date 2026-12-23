//! `kotama.functions/1` 的 JSON DTO：一个模块的函数表。
//!
//! 一行是 `FunctionEntry` 的线上形状（入口、符号名、长度、证据短名），**不含
//! CFG**——那是 `kotama.cfg/1` 的事，建 CFG 对上千函数的二进制太贵。`ModuleJson`
//! 与 `kotama.cfg/1` 共用，两处的模块字段不会各说各话。

use crate::cfg::ModuleJson;
use serde::Serialize;

/// `kotama.functions/1` 顶层文档。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct FunctionsJson {
    /// 契约版本串（`kotama.functions/1`）。结构不兼容才加一。
    pub schema: &'static str,
    /// 模块身份与容器信息。
    pub module: ModuleJson,
    /// 函数条数（= `functions.len()`）。
    pub count: usize,
    /// 函数条目，按入口 RVA 升序。
    pub functions: Vec<FunctionRowJson>,
}

/// 函数表的一行：入口、名字、长度与证据。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct FunctionRowJson {
    /// 入口 RVA（小写 `0x%x` 字符串）。
    pub rva: String,
    /// 符号名；未发现符号时是 `null`（字段始终出现）。
    pub name: Option<String>,
    /// 长度（字节）。`size_inferred` 时是推断值（到下一个条目的距离）。
    #[ts(type = "number")]
    pub size: u64,
    /// `size` 是否来自推断（而不是符号 / pdata 的精确边界）。
    pub size_inferred: bool,
    /// 证据短名（`sym` / `pdb` / `pdata` / …），升序。
    pub evidence: Vec<String>,
}
