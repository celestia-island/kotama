//! `kotama.pseudo/1` 的 JSON DTO：一个函数的伪 C 文本。
//!
//! 与 `kotama.functions/1` 共用 `FunctionRowJson` 行（身份：rva / name / size /
//! size_inferred / evidence）和 `ModuleJson`；`text` 是 `emit_text` 的输出原文，
//! 不裁剪。不是每个洞都在文本里留记号：结构化洞清单 / `truncated` / `bounds`
//! 只在 `kotama.cfg/1`；非 x86 的 `text` 是 lifter 指令清单（见 docs）。

use crate::cfg::ModuleJson;
use crate::functions::FunctionRowJson;
use serde::Serialize;

/// `kotama.pseudo/1` 顶层文档。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct PseudoJson {
    /// 契约版本串（`kotama.pseudo/1`）。结构不兼容才加一。
    pub schema: &'static str,
    /// 模块身份与容器信息。
    pub module: ModuleJson,
    /// 函数身份行（与 `kotama.functions/1` 的行同形）。
    pub function: FunctionRowJson,
    /// 函数 URI（`kotama://<模块 id>/<rva hex>`），与 `FunctionText::uri` 同。
    pub uri: String,
    /// 伪 C 文本（原文，不裁剪）。
    pub text: String,
}
