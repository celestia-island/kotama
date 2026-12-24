//! `kotama.cfg/1` 的 JSON DTO。
//!
//! 这些结构体是 `kotama cfg` 的发射类型（原在 `crates/cli/src/cfg.rs`，现移到这里），
//! 也是 TS 绑定的生成源——同一份定义，CLI 与前端不会各有一套。
//! 语义唯一家仍是 `docs/kotama.cfg.md`；本文件只承载形状。
//!
//! 地址字段一律 `String`（小写 `0x%x`，与文档一致）；枚举是 `&'static str` 短名
//! （open enum，前端遇到不认识的短名按 unknown 渲染）。

#![allow(clippy::module_name_repetitions)]

use serde::Serialize;
use std::collections::BTreeMap;

/// `kotama.cfg/1` 顶层文档。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct CfgJson {
    /// 契约版本串（`kotama.cfg/1`）。结构不兼容才加一。
    pub schema: &'static str,
    /// 模块身份与容器信息。
    pub module: ModuleJson,
    /// 函数元信息与边界。
    pub function: FunctionMetaJson,
    /// 本页的分页信息。
    pub page: PageJson,
    /// 本页的基本块（按 `start` 升序）。
    // mutate: M4 (the top-level `nodes` renamed)
    pub nodes: Vec<NodeJson>,
    /// 源块落在本页的边（目标可在页外）。
    pub edges: Vec<EdgeJson>,
    /// 函数入口与符号表里的直接调用目标（每页都是整函数的，不随分页缩小）。
    pub symbols: Vec<SymbolJson>,
    /// 布局建议（可整段丢弃）。
    pub layout: LayoutJson,
    /// 洞清单（每页都是整函数的）。
    pub incomplete: Vec<HoleJson>,
}

/// 模块身份与容器信息。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct ModuleJson {
    /// 模块内容指纹（64 个 hex 字符，不是地址）。
    pub id: String,
    /// 容器名（`elf64` / `pe32` / `macho64` / `coff` 等）。
    pub container: &'static str,
    /// 架构短名（`x86_64` / `x86` / …）。
    pub arch: &'static str,
    /// 位宽（32 / 64）。
    pub bitness: u32,
    /// 映像基址（小写 `0x%x` 字符串）。**文件**：链接期基址——最低 `p_vaddr`
    /// （gcc PIE 常为 `0x0`，zig/lld PIE 为 `0x100000`，ET_EXEC 为 `0x400000` 一类）；
    /// **活体**：缺省——那是 ASLR 装载地址，#258 规定不上线，agent 只持
    /// `kotama://<id>/<rva>`，相对地址不需要基址。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub base: Option<String>,
}

/// 函数元信息：身份、符号、长度与边界可信度。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct FunctionMetaJson {
    /// 函数身份的 URI（`kotama://<模块 id>/<rva hex>`）。
    pub uri: String,
    /// 函数入口 RVA（小写 `0x%x` 字符串）。
    pub rva: String,
    /// 符号名；未发现符号时是 `null`（字段始终出现）。
    pub name: Option<String>,
    /// `FunctionEntry` 声称的长度（`size_inferred` 时是推断值，常常偏小）。
    ///
    /// 线上是 JSON number（字节计数，远低于 2^53），不是地址字符串。
    #[ts(type = "number")]
    pub size: u64,
    /// CFG **实际覆盖**的字节数 = `bounds.limit - rva`。
    ///
    /// `size_inferred` 为真时 `size` 可能与 `covered` 不一致（推断值偏小时
    /// 调用方会传入更宽的 `bounds.limit`）。两个数都发出来，消费方不用猜
    /// 到底哪一个是函数体。
    #[ts(type = "number")]
    pub covered: u64,
    /// `size` 是否来自推断（`bounds.trust == inferred` 的同义事实）。
    pub size_inferred: bool,
    /// 函数体是否因首条非法指令而被截断（真截断，不是 UD0 一类的显式陷阱）。
    pub truncated: bool,
    /// 证据短名（`sym` / `pdb` / `pdata` / …），升序。
    pub evidence: Vec<&'static str>,
    /// 函数体边界与它的可信度。
    pub bounds: BoundsJson,
}

/// 函数体边界与它的可信度（`inferred` 时 CFG 完整性随之打折）。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct BoundsJson {
    /// 边界可信度：`exact` / `inferred`。
    pub trust: &'static str,
    /// 边界上界（小写 `0x%x` 字符串，不含）。
    // mutate: M2 (a bounds limit typed as a number)
    pub limit: String,
}

/// 本页的分页信息。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct PageJson {
    /// 游标（小写 `0x%x` 字符串）：非空页 = 本页首块地址；空页 = 回显调用方的 `--cursor`；两者都没有时 = 函数入口。
    pub cursor: String,
    /// 函数总块数。
    pub blocks_total: usize,
    /// 本页返回的块数。
    pub blocks_returned: usize,
    /// 本页是否是最后一页（越界游标返回空页且为 `true`）。
    pub complete: bool,
    /// 下一页游标（`complete` 为 `false` 时非空，一定是块首地址）。
    pub next: Option<String>,
}

/// Serialise an address string as a bare number. Nothing uses this: it exists so
/// that the mutant which routes `start` through it compiles under `cargo test`,
/// and the wire-shape test is what stops it from staying. Test-only, so the
/// published library does not carry a hook for mutation scaffolding.
#[cfg(test)]
#[allow(dead_code)] // only a mutant ever calls it
fn start_as_number<S: serde::Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
    let parsed = u64::from_str_radix(value.trim_start_matches("0x"), 16)
        .map_err(serde::ser::Error::custom)?;
    serializer.serialize_u64(parsed)
}

/// 一个基本块节点。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct NodeJson {
    /// 块首地址（全文档唯一、跨页稳定；非 `external` 时 `edge.to` 只引用它）。
    pub id: String,
    /// 块首地址（小写 `0x%x` 字符串）。
    // mutate: M1 (an address typed as a number) / M7 (an address written to the wire as a number)
    pub start: String,
    /// 块尾地址（不含，小写 `0x%x` 字符串）。
    pub end: String,
    /// 块内指令条数（宽度可变架构下不能由地址差推出）。
    pub insn_count: u32,
    /// 终结符信息。
    pub terminator: TerminatorJson,
    /// 条件分支的条件码原文（`jne` / `je`）；非条件分支块缺省。
    // mutate: M6 (the serde attribute dropped while the TS one stayed)
    #[serde(skip_serializing_if = "Option::is_none")]
    // mutate: M3 (an omitted field rendered as required)
    #[ts(optional)]
    pub branch_cond: Option<String>,
}

/// 块的终结符：类别、锚点、助记符与静态目标。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct TerminatorJson {
    /// 终结符类别短名（open enum：`fallthrough` / `cond-branch` / `jump` / `indirect-jump` / `call` / `indirect-call` / `return` / `trap` / `invalid`）。
    pub kind: &'static str,
    /// 终结指令地址（小写 `0x%x` 字符串）；`truncated` 时的末块是最后一条已解码指令的地址，不是块尾。
    pub insn: String,
    /// 助记符原文（`jne` / `call` / `jmp`），给着色与学名用；缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mnemonic: Option<String>,
    /// 静态可定的直接目标（小写 `0x%x` 字符串）；缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub target: Option<String>,
}

/// 一条后继边。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct EdgeJson {
    /// 源块首地址（小写 `0x%x` 字符串，引用某个 `node.id`）。
    pub from: String,
    /// 目标块首地址（小写 `0x%x` 字符串）；`external` 为真时不在任何块内。
    pub to: String,
    /// 边的语义类别短名（open enum：`fallthrough` / `cond-true` / `cond-false` / `jump` / `indirect` / `call` / `exception`）。
    pub kind: &'static str,
    /// 产生这条边的指令地址（小写 `0x%x` 字符串）；`exception` 边取受保护区间起点（即 `from`）。
    pub insn: String,
    /// 边的来源短名（open enum：`direct` / `jump-table` / `exception-directory`）。
    pub via: &'static str,
    /// 目标是否落在本函数任何块之外（缺省 = `false`）。
    // `nullable` 只借它拿到 `?:`（`#[ts(optional)]` 要求 `Option`，这里是 `bool`）；
    // 类型保持原样，所以线上只会缺省或 `true`，永不为 `null`。这行不进 .ts。
    // mutate: M12 (the schema drops a field the wire still sends)
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[ts(optional = nullable)]
    pub external: bool,
    /// 跳转表手臂的槽位来源；不是跳转表手臂时缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub table: Option<TableSlotJson>,
    /// 跳转表恢复的命中比例（0–100）；对绝对表有意义，相对表恒为 100；缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub confidence: Option<u8>,
}

/// 跳转表手臂的槽位来源。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct TableSlotJson {
    /// 表在映像里的基址（小写 `0x%x` 字符串）。
    pub base: String,
    /// 手臂序号（**去重排序后**的序号，不是源表槽位偏移）。
    ///
    /// 同一张表里多个槽位指向同一目标时只产生一个手臂，因此这个序号不等于
    /// 「第几个表项」。要按源表定位请从 `base` 自行遍历。
    pub index: u32,
    /// 解析失败、因而没有成为手臂的槽位数。
    ///
    /// 相对表可以是**非零**（中段前探越过空洞后记下的槽位数）；绝对表恒为 0。
    /// `jump-table-partial` 的判据是 `arms_dropped > 0 || confidence < 100`，
    /// 后者在绝对表上可以成立。权威表述见 `docs/kotama.cfg.md`。
    pub arms_dropped: u32,
}

/// 一个符号条目（函数入口与符号表里的直接调用目标）。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct SymbolJson {
    /// 符号地址（小写 `0x%x` 字符串）。
    pub addr: String,
    /// 符号名。
    pub name: String,
    /// 符号类别（目前只发 `function`；open enum）。
    pub kind: &'static str,
    /// 证据短名（`sym` / `pdb` / `pdata` / …）。
    pub source: &'static str,
}

/// 布局**建议**：消费方可整段丢弃。只有层号与次序，没有任何坐标。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct LayoutJson {
    /// 最长路径分层的层号；键是十六进制块首地址字符串，**键序无语义**。
    pub rank: BTreeMap<String, u32>,
    /// 层内按地址升序的块首地址字符串。
    pub order: Vec<String>,
}

/// 一个洞：控制流中断的位置与原因。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct HoleJson {
    /// 洞所在地址（小写 `0x%x` 字符串）；函数首条指令就非法时退化为 `bounds.limit`。
    pub at: String,
    /// 原因短名（open enum：`indirect-jump-unrecovered` / `decode-stop-invalid` / `branch-outside-body` / `jump-table-partial` / `falls-through-end` / `body-unreadable` / `call-target-unresolved` / `jump-target-unresolved`）。
    pub reason: &'static str,
    /// 相关指令地址（小写 `0x%x` 字符串）；缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub insn: Option<String>,
}
