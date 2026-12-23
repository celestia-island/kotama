//! `kotama.hex/1` 的 JSON DTO：一段映像字节的十六进制窗口。
//!
//! 与其它三个契约共用 `ModuleJson`。字节走**小写 hex 字符串**（不是 base64、
//! 不是 JSON number 数组）：一个字节两个字符，前端不必再解一遍；`len` 是字节数
//! （JSON number）。窗口从 `rva` 起最多 `len` 字节，落在段外 / 不可读的尾部
//! 被诚实截掉——`bytes` 的长度就是实际读到的数，不补零、不假装。

use crate::cfg::ModuleJson;
use serde::Serialize;

/// `kotama.hex/1` 顶层文档。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct HexJson {
    /// 契约版本串（`kotama.hex/1`）。结构不兼容才加一。
    pub schema: &'static str,
    /// 模块身份与容器信息。
    pub module: ModuleJson,
    /// 窗口起点 RVA（小写 `0x%x` 字符串）。
    // mutate: M13 (an address declared as a number: JSON.parse has no bigint)
    pub rva: String,
    /// 实际读到的字节数（JSON number）；少于请求的 `len` = 窗口越过了可读范围的尾部。
    pub len: usize,
    /// 小写 hex（每字节两个字符，长度 = `2 * len`）。
    pub bytes: String,
    /// 覆盖窗口起点的那个节（起止与真实的读写执行权限；任何有字节背书的节，含非可执行节）；
    /// `None` = 起点不在任何有字节背书的节里（ELF 头、NOBITS 节、映像外），此时 `len` 为 0。
    pub segment: Option<SegmentJson>,
}

/// 窗口起点所在的段。
#[derive(Serialize, ts_rs::TS, schemars::JsonSchema)]
pub struct SegmentJson {
    /// 段起始 RVA（小写 `0x%x` 字符串）。
    pub rva: String,
    /// 段长度（字节，JSON number）。
    #[ts(type = "number")]
    pub size: u64,
    /// 可读。
    pub read: bool,
    /// 可写。
    pub write: bool,
    /// 可执行。
    pub execute: bool,
}
