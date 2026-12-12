//! `kotama cfg <path>`：把函数的基本块与边发成 `kotama.cfg/1` 的 JSON 文档。
//!
//! 契约（唯一家 = crates/decomp/src/cfg.rs 的文档与 PR 描述）：
//!
//! * **无损**：函数体每个字节属于恰好一个节点；洞写在 `incomplete[]` 里，
//!   不靠「没有边」暗示。
//! * **渲染器无关**：不出现坐标、像素、宽高、颜色。`layout` 段是**可丢弃的建议**，
//!   删掉不影响语义。
//! * **确定性**：节点按地址、边按 (from, kind, to, insn)、洞按 (at, reason) 升序；
//!   同一输入两次输出逐字节相同。
//! * **诚实截断**：条件分支必须成对给出 cond-true / cond-false；调用与异常各有
//!   自己的边，不伪装成普通跳转。
//!
//! 地址一律是小写 `0x%x` 字符串（与 analyze 报告同构）：JS 的 53 位安全整数装不下
//! 64 位 RVA。
use std::collections::BTreeMap;
use std::process::ExitCode;

use kotama_decomp::build_cfg;
use kotama_decomp::Block;
use kotama_decomp::Edge;
use kotama_decomp::EdgeKind;
use kotama_decomp::FunctionCfg;
use kotama_decomp::Hole;
use kotama_decomp::Table;
use kotama_image::LoadedModule;
use serde::Serialize;

/// 契约版本串。结构不兼容才加一（照 `PROTO_VERSION` 先例，不用 `v` 前缀）。
const SCHEMA: &str = "kotama.cfg/1";
/// 一页默认返回多少个块。
const DEFAULT_PAGE_SIZE: usize = 256;

/// 一个地址 → 小写十六进制字符串。
fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

/// `kotama.cfg/1` 顶层文档。
#[derive(Serialize)]
struct CfgJson {
    schema: &'static str,
    module: ModuleJson,
    function: FunctionMetaJson,
    page: PageJson,
    nodes: Vec<NodeJson>,
    edges: Vec<EdgeJson>,
    symbols: Vec<SymbolJson>,
    layout: LayoutJson,
    incomplete: Vec<HoleJson>,
}

#[derive(Serialize)]
struct ModuleJson {
    id: String,
    container: &'static str,
    arch: &'static str,
    bitness: u32,
    base: String,
}

#[derive(Serialize)]
struct FunctionMetaJson {
    uri: String,
    rva: String,
    name: Option<String>,
    /// `FunctionEntry` 声称的长度（`size_inferred` 时是推断值，常常偏小）。
    size: u64,
    /// CFG **实际覆盖**的字节数 = `bounds.limit - rva`。
    ///
    /// `size_inferred` 为真时 `size` 可能与 `covered` 不一致（推断值偏小时
    /// 调用方会传入更宽的 `bounds.limit`）。两个数都发出来，消费方不用猜
    /// 到底哪一个是函数体。
    covered: u64,
    size_inferred: bool,
    /// 函数体是否因首条非法指令而被截断（真截断，不是 UD0 一类的显式陷阱）。
    truncated: bool,
    evidence: Vec<&'static str>,
    bounds: BoundsJson,
}

/// 函数体边界与它的可信度（`inferred` 时 CFG 完整性随之打折）。
#[derive(Serialize)]
struct BoundsJson {
    trust: &'static str,
    limit: String,
}

#[derive(Serialize)]
struct PageJson {
    cursor: String,
    blocks_total: usize,
    blocks_returned: usize,
    complete: bool,
    next: Option<String>,
}

#[derive(Serialize)]
struct NodeJson {
    id: String,
    start: String,
    end: String,
    insn_count: u32,
    terminator: TerminatorJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_cond: Option<String>,
}

#[derive(Serialize)]
struct TerminatorJson {
    kind: &'static str,
    insn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mnemonic: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
}

#[derive(Serialize)]
struct EdgeJson {
    from: String,
    to: String,
    kind: &'static str,
    insn: String,
    via: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    external: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    table: Option<TableSlotJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confidence: Option<u8>,
}

/// 跳转表手臂的槽位来源。
#[derive(Serialize)]
struct TableSlotJson {
    base: String,
    index: u32,
    /// 这张表尾之后被丢弃的槽位数（>0 即「部分恢复」，对应 `incomplete` 里的
    /// `jump-table-partial`）。
    arms_dropped: u32,
}

#[derive(Serialize)]
struct SymbolJson {
    addr: String,
    name: String,
    kind: &'static str,
    source: &'static str,
}

/// 布局**建议**：消费方可整段丢弃。只有层号与次序，没有任何坐标。
#[derive(Serialize)]
struct LayoutJson {
    rank: BTreeMap<String, u32>,
    order: Vec<String>,
}

#[derive(Serialize)]
struct HoleJson {
    at: String,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    insn: Option<String>,
}

/// `kotama cfg` 的参数面。
struct Options {
    path: String,
    function: Option<u64>,
    limit: usize,
    page_size: usize,
    cursor: Option<u64>,
}

/// 入口。
pub fn run(args: &[String]) -> ExitCode {
    let Some(options) = parse(args) else {
        return ExitCode::from(2);
    };
    let module = match crate::load_module(&options.path) {
        Ok(module) => module,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let functions = kotama_scan::discover(&module);
    let Some(function) = pick_function(&functions, options.function) else {
        eprintln!(
            "kotama: no function at {} ({} discovered)",
            options.function.map_or_else(|| "entry".to_string(), hex),
            functions.len()
        );
        return ExitCode::from(2);
    };
    // 函数体上界 = 下一个函数起点；没有后继时退到所在节尾（与 analyze --decompile 同源）。
    let body_limit = functions
        .iter()
        .find(|entry| entry.rva == function.rva)
        .and_then(|entry| {
            functions
                .iter()
                .find(|next| next.rva > entry.rva)
                .map(|next| next.rva)
                .or_else(|| {
                    module
                        .section_at(entry.rva)
                        .map(|section| section.rva + section.size)
                })
        });
    let exceptions = kotama_scan::exception_functions(&module);
    let space = module.address_space();
    let Some(cfg) = build_cfg(
        &space,
        module.module_id(),
        module.arch,
        function,
        body_limit,
        &exceptions,
    ) else {
        eprintln!(
            "kotama: no control-flow graph for {} (only x86 / x86_64 are covered)",
            module.arch.short()
        );
        return ExitCode::from(2);
    };
    let document = project(&module, &cfg, function, &options);
    match serde_json::to_string_pretty(&document) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: cfg serialization failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[String]) -> Option<Options> {
    let mut path: Option<String> = None;
    let mut function: Option<u64> = None;
    let mut limit = DEFAULT_PAGE_SIZE;
    let mut page_size = DEFAULT_PAGE_SIZE;
    let mut cursor: Option<u64> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--function" => match iter.next().and_then(|value| parse_address(value)) {
                Some(value) => function = Some(value),
                None => {
                    eprintln!("kotama: --function wants an address (0x1040)");
                    return None;
                }
            },
            "--page-size" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                // 0 页不是一个请求，是一个笔误：显式拒绝，不要静默钳成 1。
                Some(0) | None => {
                    eprintln!("kotama: --page-size wants a positive number");
                    return None;
                }
                Some(value) => page_size = value,
            },
            "--cursor" => match iter.next().and_then(|value| parse_address(value)) {
                Some(value) => cursor = Some(value),
                None => {
                    eprintln!("kotama: --cursor wants an address (0x1040)");
                    return None;
                }
            },
            "--limit" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                Some(0) | None => {
                    eprintln!("kotama: --limit wants a positive number");
                    return None;
                }
                Some(value) => limit = value,
            },
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return None;
            }
            other if path.is_none() => path = Some(other.to_string()),
            other => {
                eprintln!("kotama: unexpected cfg argument `{other}`");
                return None;
            }
        }
    }
    Some(Options {
        path: path?,
        function,
        limit,
        page_size,
        cursor,
    })
}

/// 接受 `0x…` 与裸十进制 / 裸十六进制两种写法（壳脚本里两种都常见）。
fn parse_address(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => trimmed.parse().ok(),
    }
}

/// 选函数：给了地址就精确匹配（也接受函数内部任意地址），否则用入口 / 第一个。
fn pick_function(
    functions: &[kotama::FunctionEntry],
    wanted: Option<u64>,
) -> Option<&kotama::FunctionEntry> {
    match wanted {
        Some(address) => functions.iter().find(|entry| {
            entry.rva == address
                || (address > entry.rva && address < entry.rva.saturating_add(entry.size.max(1)))
        }),
        None => functions.first(),
    }
}

/// 把结构投影成 JSON 文档（分页只切输出切片，不改语义）。
fn project(
    module: &LoadedModule,
    cfg: &FunctionCfg,
    function: &kotama::FunctionEntry,
    options: &Options,
) -> CfgJson {
    let blocks_total = cfg.blocks.len();
    // 游标 = 本页首块地址。三种情形必须分开，不能都退化成第 0 页：
    //   1. 没有游标          → 第一页
    //   2. 游标落在某块内      → 回退到**包含**它的那块（丢掉它等于丢代码）
    //   3. 游标 >= 最后一个块尾 → 空页 + complete:true（越界不是「再来一遍第一页」）
    let first = match options.cursor {
        None => 0,
        Some(cursor) => {
            match cfg
                .blocks
                .iter()
                .position(|block| block.start <= cursor && cursor < block.end)
            {
                Some(index) => index,
                // 地址落在块之间的空洞，或等于某个块首：取第一个 start >= cursor。
                None => cfg
                    .blocks
                    .iter()
                    .position(|block| block.start >= cursor)
                    .unwrap_or(blocks_total),
            }
        }
    };
    let take = options.limit.min(options.page_size);
    let last = (first + take).min(blocks_total);
    let page = &cfg.blocks[first..last];
    let page_ids: std::collections::BTreeSet<u64> = page.iter().map(|b| b.start).collect();
    // 边的切片：源块落在本页（目标可以在页外，地址即 id）。
    let edges: Vec<EdgeJson> = cfg
        .edges
        .iter()
        .filter(|edge| page_ids.contains(&edge.from))
        .map(|edge| edge_json(cfg, edge))
        .collect();
    let complete = last >= blocks_total;
    CfgJson {
        schema: SCHEMA,
        module: ModuleJson {
            id: module.module_id().to_hex(),
            container: module.container.short(),
            arch: module.arch.short(),
            bitness: module.arch.bitness(),
            base: hex(module.image_base),
        },
        function: FunctionMetaJson {
            uri: cfg.uri.clone(),
            rva: hex(cfg.rva),
            name: cfg.name.clone(),
            size: function.size,
            covered: cfg.bounds.limit.saturating_sub(cfg.bounds.start),
            size_inferred: function.size_inferred,
            truncated: cfg.truncated,
            evidence: cfg.evidence.clone(),
            bounds: BoundsJson {
                trust: if cfg.bounds.inferred {
                    "inferred"
                } else {
                    "exact"
                },
                limit: hex(cfg.bounds.limit),
            },
        },
        page: PageJson {
            // 空页也给出「这次请求的游标」：没有块可回显时退回调用方给的值，
            // 再没有就是函数入口——绝不假装成第一页的地址。
            cursor: hex(page
                .first()
                .map(|block| block.start)
                .or(options.cursor)
                .unwrap_or(cfg.rva)),
            blocks_total,
            blocks_returned: page.len(),
            complete,
            next: (!complete).then(|| hex(cfg.blocks[last].start)),
        },
        nodes: page.iter().map(node_json).collect(),
        edges,
        symbols: symbols_for(module, cfg),
        layout: layout_for(cfg),
        incomplete: cfg.incomplete.iter().map(hole_json).collect(),
    }
}

fn node_json(block: &Block) -> NodeJson {
    let terminator = &block.terminator;
    NodeJson {
        id: hex(block.start),
        start: hex(block.start),
        end: hex(block.end),
        insn_count: block.insn_count,
        terminator: TerminatorJson {
            kind: terminator.kind.short(),
            insn: hex(terminator.insn),
            mnemonic: terminator.mnemonic.clone(),
            target: terminator.target.map(hex),
        },
        // 条件分支的助记符另放一份在块上：着色与学名要它，但画法不由本契约规定。
        branch_cond: block.branch_cond.clone(),
    }
}

fn edge_json(cfg: &FunctionCfg, edge: &Edge) -> EdgeJson {
    let table = match (edge.via, edge.table_index) {
        (kotama_decomp::EdgeVia::JumpTable, Some(index)) => {
            kotama_decomp::cfg::table_of(cfg, edge.insn).map(|table: &Table| TableSlotJson {
                base: hex(table.base),
                index,
                arms_dropped: table.arms_dropped,
            })
        }
        _ => None,
    };
    EdgeJson {
        from: hex(edge.from),
        to: hex(edge.to),
        kind: edge.kind.short(),
        insn: hex(edge.insn),
        via: edge.via.short(),
        external: edge.external,
        table,
        confidence: edge.confidence,
    }
}

fn hole_json(hole: &Hole) -> HoleJson {
    HoleJson {
        at: hex(hole.at),
        reason: hole.reason.short(),
        insn: hole.insn.map(hex),
    }
}

/// 地址 → 符号（函数名 + 来源证据）；未命名的块不出现。
fn symbols_for(module: &LoadedModule, cfg: &FunctionCfg) -> Vec<SymbolJson> {
    let mut symbols: Vec<SymbolJson> = Vec::new();
    if let Some(name) = &cfg.name {
        symbols.push(SymbolJson {
            addr: hex(cfg.rva),
            name: name.clone(),
            kind: "function",
            source: cfg.evidence.first().copied().unwrap_or("sym"),
        });
    }
    // 本函数体内的调用目标若也是已知函数，给个名字（消费方不必自己再查一遍）。
    for edge in &cfg.edges {
        if edge.kind != EdgeKind::Call {
            continue;
        }
        let Some(symbol) = module.symbols.iter().find(|symbol| symbol.rva == edge.to) else {
            continue;
        };
        if symbol.name.is_empty() || symbols.iter().any(|entry| entry.addr == hex(edge.to)) {
            continue;
        }
        symbols.push(SymbolJson {
            addr: hex(edge.to),
            name: symbol.name.clone(),
            kind: "function",
            source: "sym",
        });
    }
    // 按**解析后的地址**升序：地址是十六进制字符串，按字符串排会把 0x900 排到
    // 0x1000 后面。同地址再按名字，保证确定性。
    symbols.sort_by(|a, b| {
        let left = (parse_address(&a.addr).unwrap_or(u64::MAX), &a.name);
        let right = (parse_address(&b.addr).unwrap_or(u64::MAX), &b.name);
        left.cmp(&right)
    });
    symbols
}

/// 布局建议：从入口块出发的 DFS 深度作层号。
///
/// 后继 = 出边 ∪ **地址相邻**。地址相邻这一半是必需的：只沿出边走的话，任何
/// 一块只要没有入边（历史领头算法造成的孤立块）就永远排不到层号，rank 会在
/// 大多数函数上塌成一片 0。消费方应当把它当作**提示**而不是约束。
///
/// **纯建议**，消费方可整段丢弃；这里不出现任何坐标。
/// `rank` 的键是十六进制地址字符串，**键序无语义**（不是数值序）——要按地址
/// 排序必须自己解析成整数。
fn layout_for(cfg: &FunctionCfg) -> LayoutJson {
    let mut rank: BTreeMap<u64, u32> = BTreeMap::new();
    let mut order: Vec<u64> = Vec::new();
    let mut stack: Vec<(u64, u32)> = vec![(cfg.rva, 0)];
    while let Some((block, depth)) = stack.pop() {
        if rank.contains_key(&block) {
            continue;
        }
        rank.insert(block, depth);
        order.push(block);
        // 后继按 (kind, to) 升序压栈，弹出顺序因此稳定。
        let mut next: Vec<(EdgeKind, u64)> = cfg
            .edges
            .iter()
            .filter(|edge| edge.from == block && !edge.external)
            .map(|edge| (edge.kind, edge.to))
            .collect();
        // 地址相邻也是一条后继：块按 start 升序排，下一块就是布局上的下一个。
        if let Some(index) = cfg.blocks.iter().position(|entry| entry.start == block) {
            if let Some(after) = cfg.blocks.get(index + 1) {
                next.push((EdgeKind::Fallthrough, after.start));
            }
        }
        next.sort_unstable();
        next.dedup();
        for (_, target) in next.into_iter().rev() {
            if !rank.contains_key(&target) {
                stack.push((target, depth + 1));
            }
        }
    }
    // 边到不了但真实存在的块（例如 handler 之外的孤立块）也要有层号：按地址接在后面。
    for block in &cfg.blocks {
        if let std::collections::btree_map::Entry::Vacant(entry) = rank.entry(block.start) {
            entry.insert(0);
            order.push(block.start);
        }
    }
    LayoutJson {
        rank: rank
            .into_iter()
            .map(|(block, depth)| (hex(block), depth))
            .collect(),
        order: order.into_iter().map(hex).collect(),
    }
}

/// 供 `main.rs` 复用的用法串片段。
pub const USAGE: &str = "  cfg <path>              Emit the control-flow graph of one function as kotama.cfg/1 JSON\n                           --function <rva>   which function (default: the first discovered)\n                           --page-size <N>    blocks per page (default 256)\n                           --cursor <rva>     start page at this block\n                           --limit <N>        cap blocks returned";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_parse_in_both_spellings() {
        assert_eq!(parse_address("0x1040"), Some(0x1040));
        assert_eq!(parse_address("0X1040"), Some(0x1040));
        assert_eq!(parse_address("4160"), Some(4160));
        assert_eq!(parse_address("nonsense"), None);
    }

    #[test]
    fn hex_is_lowercase_with_prefix() {
        assert_eq!(hex(0x1040), "0x1040");
        assert_eq!(hex(0), "0x0");
    }
}
