//! kotama.cfg/1 — the control-flow-graph projection, as a library.
//!
//! `load_module` reads a binary and hands back its diagnostics; `project` is
//! the discover -> build-CFG -> project step. The `kotama` binary prints the
//! diagnostics, then the document; the desktop shell drops the former and hands
//! the latter to its frontend. Keeping it in a crate of its own keeps the
//! shell's dependency graph honest: this crate depends on the static pipeline
//! only — never on `kotama-host`, the one crate that opens a process handle.
//!
//! `kotama cfg <path>`：把函数的基本块与边发成 `kotama.cfg/1` 的 JSON 文档。
//!
//! **契约的唯一家 = 本仓代码与 `docs/` 里的规格（不是 PR 描述）**：PR 描述不可
//! 版本化、不可 diff、会在合并后失去上下文，所以它只复述，不定义。字段与枚举的
//! 权威声明在 `docs/kotama.cfg.md`；JSON 形状由 `kotama_contract::cfg` 承载（本模块
//! 只做投影，不再定义结构体）。
//!
//! 不变量：
//!
//! * **无损**：函数体每个字节属于恰好一个节点；洞写在 `incomplete[]` 里，
//!   不靠「没有边」暗示。除 `return` / `trap` / `invalid` 外，每个终结符都必须有
//!   出边或一个洞。
//! * **渲染器无关**：不出现坐标、像素、宽高、颜色。`layout` 段是**可丢弃的建议**
//!   （最长路径分层 + 层内地址序），删掉不影响语义。
//! * **确定性**：节点按地址、边按 (from, kind 短名, to, insn, via 短名, 槽位)、洞按
//!   (at, reason 短名) 升序；同一输入两次输出逐字节相同。
//! * **诚实截断**：条件分支必须成对给出 cond-true / cond-false；调用与异常各有
//!   自己的边，不伪装成普通跳转。
//!
//! **前向兼容**（`kotama.cfg/1` 的演进规则）：
//!
//! 1. 消费者**必须忽略不认识的成员**；
//! 2. 不认识的枚举值一律按 `unknown` 渲染，不得拒绝整个文档；
//! 3. 只有「删字段 / 改语义 / 改类型」才升 `/N`。加字段、加枚举值**不升版**。
//!
//! 因此 `terminator.kind` / `edge.kind` / `edge.via` / `incomplete.reason` /
//! `symbols.kind` 这五个字段都是 **open enum**：值域会增长，消费者按上面的规则
//! 兜底。
//!
//! 地址一律是小写 `0x%x` 字符串（与 analyze 报告同构）：JS 的 53 位安全整数装不下 64 位 RVA。

#![forbid(unsafe_code)]

use kotama::AddressSpace as _;
pub use kotama::FuncKey;
use kotama::FunctionEntry;
use kotama::ModuleId;
use kotama_image::Arch;
use kotama_image::Container;
use kotama_image::LoadedModule;
use kotama_image::SectionInfo;
use std::path::Path;

/// The two paths a companion PDB may stand at, in the order they are looked
/// for - `<stem>.pdb` beside the image, then `<image>.pdb` appended. Pure:
/// whether either exists is for the caller to judge, so a door that opens the
/// image under its own rules can open the companion under the same ones.
#[must_use]
pub fn companion_pdb_candidates(path: &str) -> [std::path::PathBuf; 2] {
    let base = Path::new(path);
    [
        base.with_extension("pdb"),
        std::path::PathBuf::from(format!("{path}.pdb")),
    ]
}

/// 装载一个二进制（含伴生 PDB 的自动发现；PDB 只提升证据，没有也不失败），
/// 外加装载过程中产生的诊断行。
///
/// 诊断随返回值走、不写 stderr：CLI 把它们原样打到 stderr，桌面壳自己决定
/// 怎么处置。一个库函数替调用方往 stderr 写东西，等于让 GUI 进程说没人听的话。
pub fn load_module(path: &str) -> Result<(LoadedModule, Vec<String>), String> {
    let data = std::fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
    let mut module = LoadedModule::parse(&data).map_err(|err| format!("{path}: {err}"))?;
    let mut diagnostics = Vec::new();
    if let Some(candidate) = companion_pdb(path) {
        let shown = candidate.display().to_string();
        match std::fs::read(&candidate) {
            Ok(bytes) => match module.load_pdb(std::io::Cursor::new(&bytes)) {
                Ok(added) => diagnostics.push(format!("# pdb: {shown} (+{added} procedures)")),
                Err(err) => diagnostics.push(format!("# pdb: {shown} ignored: {err}")),
            },
            // Present but unreadable is a line of its own: the file was found,
            // and why it added nothing is what the caller wants to read.
            Err(err) => diagnostics.push(format!("# pdb: {shown} ignored: {err}")),
        }
    }
    Ok((module, diagnostics))
}

fn companion_pdb(path: &str) -> Option<std::path::PathBuf> {
    companion_pdb_candidates(path)
        .into_iter()
        .find(|candidate| candidate.is_file())
}

/// `load_module` on bytes the caller already holds - for a reader that
/// opened the file under its own judgement (the registry's read door) and
/// reads from the handle, not from the path. The companion arrives the same
/// way, with the path it was opened at so the diagnostics name it. `path` is
/// the image's own, for the parse error only.
///
/// # Errors
/// The bytes are not an image this crate parses.
pub fn load_module_from(
    data: &[u8],
    pdb: Option<(&str, &[u8])>,
    path: &str,
) -> Result<(LoadedModule, Vec<String>), String> {
    let mut module = LoadedModule::parse(data).map_err(|err| format!("{path}: {err}"))?;
    let mut diagnostics = Vec::new();
    if let Some((shown, bytes)) = pdb {
        match module.load_pdb(std::io::Cursor::new(bytes)) {
            Ok(added) => diagnostics.push(format!("# pdb: {shown} (+{added} procedures)")),
            Err(err) => diagnostics.push(format!("# pdb: {shown} ignored: {err}")),
        }
    }
    Ok((module, diagnostics))
}

use std::collections::BTreeMap;
use std::process::ExitCode;

use kotama_contract::cfg::{
    BoundsJson, CfgJson, EdgeJson, FunctionMetaJson, HoleJson, LayoutJson, ModuleJson, NodeJson,
    PageJson, SymbolJson, TableSlotJson, TerminatorJson,
};
use kotama_contract::functions::{FunctionRowJson, FunctionsJson};
use kotama_contract::hex::{HexJson, SegmentJson};
use kotama_contract::pseudo::PseudoJson;
use kotama_decomp::build_cfg;
use kotama_decomp::Block;
use kotama_decomp::Edge;
use kotama_decomp::EdgeKind;
use kotama_decomp::FunctionCfg;
use kotama_decomp::Hole;
use kotama_decomp::Table;

/// 契约版本串。结构不兼容才加一（照 `PROTO_VERSION` 先例，不用 `v` 前缀）。
const SCHEMA: &str = "kotama.cfg/1";
/// 函数表的契约版本串（`kotama.functions/1`）。结构不兼容才加一。
const FUNCTIONS_SCHEMA: &str = "kotama.functions/1";
/// 一页默认返回多少个块；桌面壳与 CLI 共用。
pub const DEFAULT_PAGE_SIZE: usize = 256;

/// 一个地址 → 小写十六进制字符串。
fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

/// `kotama cfg` 的参数面。
struct Options {
    path: String,
    function: Option<u64>,
    /// 一页返回多少块。`--page-size` 与 `--limit` 是**同一个**旋钮的两个拼写：
    /// 两个都给且不一致时直接报错，绝不静默取较小值（那会让 `--page-size 1000`
    /// 在 656 块的函数上只回 256 块且没有任何提示）。
    page_size: usize,
    cursor: Option<u64>,
}

/// 一页请求：看哪个函数、从哪一页起、一页多少块。
///
/// CLI 从 argv 填它，桌面壳从 `invoke` 参数填它；[`project`] 只认这个。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRequest {
    /// 函数入口 RVA；`None` = 入口点。
    pub function: Option<u64>,
    /// 一页多少块（`--page-size` 与 `--limit` 是同一格）。
    pub page_size: usize,
    /// 页游标；`None` = 第一页。
    pub cursor: Option<u64>,
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            function: None,
            page_size: DEFAULT_PAGE_SIZE,
            cursor: None,
        }
    }
}

impl Options {
    fn request(&self) -> PageRequest {
        PageRequest {
            function: self.function,
            page_size: self.page_size,
            cursor: self.cursor,
        }
    }
}

/// 投影失败的三种方式，文案与 CLI 既有输出逐字相同（装载失败走 `load_module` 的 `Err(String)`，
/// 文案同样不变）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CfgError {
    /// 请求的函数不存在。
    NoFunction {
        /// 请求的 RVA；`None` = 入口点。
        requested: Option<u64>,
        /// 发现了多少函数。
        discovered: usize,
    },
    /// 这个架构没有反编译器。
    NoGraph {
        /// 架构短名。
        arch: String,
    },
}

impl std::fmt::Display for CfgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoFunction {
                requested,
                discovered,
            } => write!(
                f,
                "no function at {} ({discovered} discovered)",
                requested.map_or_else(|| "entry".to_string(), hex)
            ),
            Self::NoGraph { arch } => write!(
                f,
                "no control-flow graph for {arch} (only x86 / x86_64 are covered)"
            ),
        }
    }
}

impl std::error::Error for CfgError {}

/// 入口。
///
/// 发现 → 建 CFG → 投影成 `kotama.cfg/1` 文档。
///
/// The second half of the CLI's `cfg` command, after [`load_module`]. Split
/// there on purpose: the loader's diagnostics belong to the caller at load
/// time — before any projection failure — so the CLI prints them in the same
/// order it always did, on every path, and the shell can drop them.
///
/// # Errors
/// 失败见 [`CfgError`]；文案与 CLI 的 stderr 逐字相同。
pub fn project(module: &LoadedModule, request: &PageRequest) -> Result<CfgJson, CfgError> {
    let functions = kotama_scan::discover(module);
    let Some(function) = pick_function(&functions, request.function) else {
        return Err(CfgError::NoFunction {
            requested: request.function,
            discovered: functions.len(),
        });
    };
    // 函数体上界 = 下一个函数起点；没有后继时退到所在节尾（与 analyze --decompile 同源）。
    let body_limit = body_limit(&functions, module, function);
    let exceptions = kotama_scan::exception_functions(module);
    let space = module.address_space();
    let cfg = build_cfg(
        &space,
        module.module_id(),
        module.arch,
        function,
        body_limit,
        &exceptions,
    )
    .ok_or_else(|| CfgError::NoGraph {
        arch: module.arch.short().to_string(),
    })?;
    Ok(self::project_json(
        module_json(module),
        &module.symbols,
        &cfg,
        function,
        request,
    ))
}

/// 函数体上界 = 下一个函数起点；没有后继时退到所在节尾。
fn body_limit(
    functions: &[kotama::FunctionEntry],
    module: &LoadedModule,
    function: &kotama::FunctionEntry,
) -> Option<u64> {
    functions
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
        })
}

/// A live image's function, projected the way `project` projects a file's:
/// the first page of its CFG as `kotama.cfg/1`, plus the function's pseudo-C.
/// The inputs are what the host reads off a loaded image - its id, container,
/// architecture, base, entry, the loads as sections, the bytes as an address
/// space - and the pipeline is the same one (`discover_with` -> `build_cfg` ->
/// `project_json`), so an agent reads one dialect whether the module came from
/// disk or from the target. The symbol table is empty by construction: a
/// loaded image has no symtab.
///
/// Returns the page and the pseudo-C text together: both are built from the
/// same discovery, and discovery on a loaded image is the expensive step.
///
/// # Errors
/// [`CfgError::NoFunction`] when `request.function` names no discovered
/// function; [`CfgError::NoGraph`] on an architecture without a decompiler.
pub fn live_project(
    LiveImage {
        module_id,
        container,
        arch,
        image_base,
        entry_rva,
        sections,
        space,
    }: LiveImage<'_, &dyn kotama::AddressSpace>,
    request: &PageRequest,
) -> Result<(CfgJson, String), CfgError> {
    // mutate: M72 (the live page is built off nothing: no sections reach discovery)
    let functions = kotama_scan::discover_with(
        kotama_scan::ScanView {
            container,
            arch,
            image_base,
            entry_rva,
            sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        },
        space,
    );
    let Some(function) = pick_function(&functions, request.function) else {
        return Err(CfgError::NoFunction {
            requested: request.function,
            discovered: functions.len(),
        });
    };
    let body_limit = live_body_limit(&functions, sections, function);
    let cfg = kotama_decomp::build_cfg(space, module_id, arch, function, body_limit, &[])
        .ok_or_else(|| CfgError::NoGraph {
            arch: arch.short().to_string(),
        })?;
    let page = project_json(
        module_json_of(module_id, container, arch, image_base),
        &[],
        &cfg,
        function,
        request,
    );
    let pseudo = kotama_decomp::decompile_function_bounded_with_exceptions(
        space,
        module_id,
        arch,
        function,
        body_limit,
        &[],
    )
    .text;
    Ok((page, pseudo))
}

/// What a loaded image hands the projection: the facts and the bytes, by
/// reference - nothing is copied here, the host's snapshot is read in place.
pub struct LiveImage<'a, S> {
    /// The content fingerprint `live_modules` reports.
    pub module_id: ModuleId,
    /// ELF32 or ELF64.
    pub container: Container,
    /// The instruction set.
    pub arch: Arch,
    /// RVA 0's absolute address in the target.
    pub image_base: u64,
    /// The entry point, if the image has one.
    pub entry_rva: Option<u64>,
    /// The loads as sections.
    pub sections: &'a [SectionInfo],
    /// The bytes as an address space.
    pub space: S,
}

/// Who calls a live function and who it calls - the `calls` cross-references
/// of one `kotama://<module_id>/<rva>`, read off the image as the target maps
/// it now. One discovery and one `build_cfg` per discovered function build the
/// whole call graph - at the same body width `live_project` gives its
/// function, `live_body_limit`, so the two ports see the same call edges (a
/// `None` width reads only the inferred size and disagrees on 13-28% of the
/// functions). Each `build_cfg` is bounded by the next discovered function,
/// so the pass costs about three times a discovery on a test binary.
/// The shape is the face's own - `callers` / `callees` of
/// `{uri, rva, insn, via, external}` - not a contract DTO yet: there is no
/// consumer besides the wire.
///
/// `external` is the edge's own flag (the target lies outside the function
/// whose blocks the edge starts in), the same meaning the cfg page's edges
/// carry. A `callees` entry whose target is not a discovered function has
/// `uri: null`: the address is given, the function is not known to exist. A
/// self-call lands in `callers` as well as `callees`. The other kinds the
/// catalogue names (`strings`, `fields`, `vtables`) have no live reading
/// today.
///
/// # Errors
/// [`CfgError::NoFunction`] when `function` names no discovered function;
/// [`CfgError::NoGraph`] when the lifter cannot read the architecture (any
/// architecture but x86 / x86_64) - refused by name, not answered as an empty
/// graph.
pub fn live_xrefs(
    image: LiveImage<'_, &dyn kotama::AddressSpace>,
    function: u64,
) -> Result<serde_json::Value, CfgError> {
    let LiveImage {
        container,
        arch,
        image_base,
        entry_rva,
        sections,
        space,
        ..
    } = image;
    // The live image has no symbol table: the function set is what the
    // structural rules discover, the same set the live door's function table
    // answers.
    let functions = kotama_scan::discover_with(
        kotama_scan::ScanView {
            container,
            arch,
            image_base,
            entry_rva,
            sections,
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        },
        space,
    );
    xrefs_with(image, &functions, function)
}

/// The cross-reference walk over a **given** function table: the same graph
/// [`live_xrefs`] builds, for an image whose functions were
/// discovered elsewhere. The file door uses this with `discover` on the parsed
/// file - which reads the symbol and unwind tables the live image lacks - so
/// `xref_query` and `func_list` on one file agree on which
/// functions exist. The body width and the CFG are `live_xrefs`'s, so the call
/// edges of a function read the same here as on the live door.
///
/// # Errors
/// As [`live_xrefs`]: [`CfgError::NoFunction`] when `function` is not in `functions`;
/// [`CfgError::NoGraph`] when the lifter cannot read the architecture.
pub fn xrefs_with(
    LiveImage {
        module_id,
        arch,
        sections,
        space,
        ..
    }: LiveImage<'_, &dyn kotama::AddressSpace>,
    functions: &[kotama::FunctionEntry],
    function: u64,
) -> Result<serde_json::Value, CfgError> {
    let Some(entry) = functions.iter().find(|f| f.rva == function) else {
        return Err(CfgError::NoFunction {
            requested: Some(function),
            discovered: functions.len(),
        });
    };
    let uri_of = |rva: u64| FuncKey::new(module_id, rva).to_string();
    // `external` is the edge's own flag - the target is outside this
    // function's blocks, the same meaning the cfg page's edges carry. Whether
    // the target is a *discovered function* is `uri: null`.
    let row = |uri: Option<String>, rva: u64, insn: u64, via: &'static str, external: bool| serde_json::json!({ "uri": uri, "rva": hex(rva), "insn": hex(insn), "via": via, "external": external });
    // A graph the lifter cannot read (any architecture but x86 / x86_64) is
    // refused by name, not answered as an empty one - the same rule as
    // func_detail's page.
    if kotama_decomp::build_cfg(
        space,
        module_id,
        arch,
        entry,
        live_body_limit(functions, sections, entry),
        &[],
    )
    .is_none()
    {
        return Err(CfgError::NoGraph {
            arch: arch.short().to_string(),
        });
    }
    let mut callers: Vec<serde_json::Value> = Vec::new();
    let mut callees: Vec<serde_json::Value> = Vec::new();
    // mutate: M81 (the xrefs are built off nothing: no function reaches build_cfg)
    for f in functions {
        // The same width live_project gives its function: the next discovered
        // function (or the load's end) bounds the body. A narrower or wider
        // window reads a different set of call edges.
        let limit = live_body_limit(functions, sections, f);
        let Some(cfg) = kotama_decomp::build_cfg(space, module_id, arch, f, limit, &[]) else {
            continue;
        };
        for edge in cfg
            .edges
            .iter()
            .filter(|e| e.kind == kotama_decomp::EdgeKind::Call)
        {
            let via = edge.via.short();
            if f.rva == function {
                let target = functions.iter().find(|t| t.rva == edge.to);
                callees.push(row(
                    target.map(|t| uri_of(t.rva)),
                    edge.to,
                    edge.insn,
                    via,
                    edge.external,
                ));
            }
            // A self-call is both an outbound edge of the function and an
            // inbound one; the two checks are independent for that reason.
            if edge.to == function {
                // `rva` is the peer (the caller function's entry, matching a
                // callee's target); `insn` is where the call is.
                callers.push(row(
                    Some(uri_of(f.rva)),
                    f.rva,
                    edge.insn,
                    via,
                    edge.external,
                ));
            }
        }
    }
    // By address, not by the spelling: hex has no leading zeros, so the
    // strings would sort 0x1000 before 0x800.
    let sort = |list: &mut Vec<serde_json::Value>| {
        let number = |value: &serde_json::Value| {
            value
                .as_str()
                .and_then(|hex| u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok())
                .unwrap_or(u64::MAX)
        };
        list.sort_by_key(|row| (number(&row["rva"]), number(&row["insn"])));
        list.dedup_by(|a, b| a["rva"] == b["rva"] && a["insn"] == b["insn"]);
    };
    sort(&mut callers);
    sort(&mut callees);
    Ok(serde_json::json!({
        "kind": "calls",
        "module_id": module_id.to_hex(),
        "uri": uri_of(function),
        "rva": hex(function),
        "name": entry.name,
        "callers": callers,
        "callees": callees,
    }))
}

/// `body_limit` for a live image: the next function's start, or the load's end.
fn live_body_limit(
    functions: &[FunctionEntry],
    sections: &[SectionInfo],
    function: &FunctionEntry,
) -> Option<u64> {
    // `functions` is sorted by rva (discovery sorts), so the next entry is a
    // binary search away. A linear find here made the pass that asks for every
    // function's bound quadratic: 34.6k functions spent 6 s just on limits.
    let at = functions
        .binary_search_by_key(&function.rva, |entry| entry.rva)
        .ok()?;
    functions.get(at + 1).map(|next| next.rva).or_else(|| {
        sections
            .iter()
            .find(|section| {
                function.rva >= section.rva
                    && function.rva < section.rva.saturating_add(section.size)
            })
            .map(|section| section.rva + section.size)
    })
}

/// The identity block of a module, from the fields a loaded image already has.
fn module_json_of(
    module_id: ModuleId,
    container: Container,
    arch: Arch,
    _image_base: u64,
) -> ModuleJson {
    ModuleJson {
        id: module_id.to_hex(),
        container: container.short(),
        arch: arch.short(),
        bitness: arch.bitness(),
        // A loaded image's base is the ASLR address; #258 keeps it off the wire.
        // mutate: M73 (the live base goes out on the wire)
        base: None,
    }
}

/// 模块身份与容器信息（`kotama.cfg/1` 与 `kotama.functions/1` 共用这份形状）。
fn module_json(module: &LoadedModule) -> ModuleJson {
    ModuleJson {
        id: module.module_id().to_hex(),
        container: module.container.short(),
        arch: module.arch.short(),
        bitness: module.arch.bitness(),
        // mutate: M75 (the file projection drops its base)
        base: Some(hex(module.image_base)),
    }
}

/// 入口。
pub fn run(args: &[String]) -> ExitCode {
    // `-h` / `--help` 是**成功**路径：打到 stdout、退出 0（与顶层 `kotama -h` 一致）。
    // 帮助不该走 stderr —— 那会让 `kotama cfg --help | less` 没东西可看。
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("Usage: kotama cfg <path> [options]");
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(options) = parse(args) else {
        // 参数错误时 `parse` 已经逐条说明原因；没有参数时补一行「怎么用」，
        // 而不是静默退出 2。
        if args.is_empty() {
            eprintln!("kotama: cfg needs a path; try `kotama cfg -h`");
        }
        return ExitCode::from(2);
    };
    let (module, diagnostics) = match load_module(&options.path) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    for line in &diagnostics {
        eprintln!("{line}");
    }
    let document = match project(&module, &options.request()) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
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

/// 一行函数身份（`kotama.functions/1` 与 `kotama.pseudo/1` 共享的行形状）。
fn function_row(entry: kotama::FunctionEntry) -> FunctionRowJson {
    FunctionRowJson {
        rva: hex(entry.rva),
        name: entry.name,
        size: entry.size,
        size_inferred: entry.size_inferred,
        evidence: entry
            .evidence
            .iter()
            .map(|evidence| evidence.short().to_string())
            .collect(),
    }
}
/// 一个模块的函数表：`discover` 的条目按入口 RVA 升序（`discover` 本身已升序）。
///
/// 不建 CFG——只列 `FunctionEntry` 的证据（入口 / 名字 / 长度 / 证据短名），
/// 上千函数也就一表。要看某个函数的块与边，用 `project`。
#[must_use]
pub fn functions(module: &LoadedModule) -> FunctionsJson {
    let rows: Vec<FunctionRowJson> = kotama_scan::discover(module)
        .into_iter()
        .map(function_row)
        .collect();
    FunctionsJson {
        schema: FUNCTIONS_SCHEMA,
        module: module_json(module),
        count: rows.len(),
        functions: rows,
    }
}

/// `kotama functions <path>`：把模块的函数表按 `kotama.functions/1` 打出。
pub fn run_functions(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("Usage: kotama functions <path>");
        println!("Emit the module's function table as kotama.functions/1 JSON.");
        return ExitCode::SUCCESS;
    }
    let Some(path) = args.first() else {
        eprintln!("kotama: functions needs a path; try `kotama functions -h`");
        return ExitCode::from(2);
    };
    if let Some(extra) = args.get(1) {
        eprintln!("kotama: functions takes one path (got `{extra}`)");
        return ExitCode::from(2);
    }
    let (module, diagnostics) = match load_module(path) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    for line in &diagnostics {
        eprintln!("{line}");
    }
    let document = functions(&module);
    match serde_json::to_string_pretty(&document) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: functions serialization failed: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 函数伪 C 的契约版本串（`kotama.pseudo/1`）。结构不兼容才加一。
const PSEUDO_SCHEMA: &str = "kotama.pseudo/1";

/// 一个函数的伪 C 文档（`kotama.pseudo/1`）：身份行 + 原文。
///
/// `function` 是函数入口 RVA（`None` = 发现到的第一个函数：`discover` 排序后的
/// 第一个，通常最低 RVA 的 `_init` / `_start`，不一定是入口点）；`discover` →
/// 选函数 → 上界，再交给 `kotama_decomp` 的发射器（非 x86 是 lifter 指令清单）。
///
/// # Errors
/// [`CfgError::NoFunction`]：找不到请求的函数（与 [`project`] 同一句）。
pub fn pseudo(module: &LoadedModule, function: Option<u64>) -> Result<PseudoJson, CfgError> {
    let functions = kotama_scan::discover(module);
    let Some(entry) = pick_function(&functions, function) else {
        return Err(CfgError::NoFunction {
            requested: function,
            discovered: functions.len(),
        });
    };
    let body_limit = body_limit(&functions, module, entry);
    let exceptions = kotama_scan::exception_functions(module);
    let space = module.address_space();
    let text = kotama_decomp::decompile_function_bounded_with_exceptions(
        &space,
        module.module_id(),
        module.arch,
        entry,
        body_limit,
        &exceptions,
    );
    Ok(PseudoJson {
        schema: PSEUDO_SCHEMA,
        module: module_json(module),
        function: function_row(entry.clone()),
        uri: text.uri,
        text: text.text,
    })
}

/// `kotama pseudo <path> [--function <rva>]`：一个函数的伪 C，按 `kotama.pseudo/1` 打出。
pub fn run_pseudo(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("Usage: kotama pseudo <path> [--function <rva>]");
        println!("Emit one function's pseudo-C as kotama.pseudo/1 JSON.");
        println!("  --function <rva>   which function (default: the first discovered)");
        return ExitCode::SUCCESS;
    }
    let mut path: Option<String> = None;
    let mut function: Option<u64> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--function" => match iter.next().and_then(|value| parse_address(value)) {
                Some(value) => function = Some(value),
                None => {
                    eprintln!("kotama: --function wants an address (0x1040)");
                    return ExitCode::from(2);
                }
            },
            other if other.starts_with("--") => {
                eprintln!("kotama: unknown option `{other}`");
                return ExitCode::from(2);
            }
            other => {
                if path.is_some() {
                    eprintln!("kotama: pseudo takes one path (got `{other}`)");
                    return ExitCode::from(2);
                }
                path = Some(other.to_string());
            }
        }
    }
    let Some(path) = path else {
        eprintln!("kotama: pseudo needs a path; try `kotama pseudo -h`");
        return ExitCode::from(2);
    };
    let (module, diagnostics) = match load_module(&path) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    for line in &diagnostics {
        eprintln!("{line}");
    }
    let document = match pseudo(&module, function) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    match serde_json::to_string_pretty(&document) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: pseudo serialization failed: {err}");
            ExitCode::FAILURE
        }
    }
}

/// hex 窗口的契约版本串（`kotama.hex/1`）。结构不兼容才加一。
const HEX_SCHEMA: &str = "kotama.hex/1";
/// hex 窗口缺省读多少字节（CLI `--len` 缺省、桌面壳同用）。
pub const HEX_DEFAULT_LEN: usize = 256;
/// hex 窗口一次最多读多少字节（与 `live_read` 的上限同口径）。
pub const HEX_MAX_LEN: usize = 65536;

/// 映像上一段字节的十六进制窗口（`kotama.hex/1`）。
///
/// 名字带 `_window`：`hex` 在这个模块里已经是地址格式化函数。
///
/// `rva` 是窗口起点，`len` 是请求的字节数（1..=[`HEX_MAX_LEN`]）。文件地址空间
/// 按节背书、一次读必须落在一个节内，所以窗口越过节尾被**诚实截掉**（不跨节续读）：
/// `bytes` 的长度就是实际读到的数，不补零。`segment` 是覆盖起点、有字节背书的那个节
/// （含非可执行节，权限位真实）；起点不在任何这类节里（ELF 头、NOBITS 节）时为 `None`、`len` 为 0。
///
/// # Errors
/// [`HexError::ZeroLen`] / [`HexError::TooLong`]：`len` 不在 `1..=65536`。
pub fn hex_window(module: &LoadedModule, rva: u64, len: usize) -> Result<HexJson, HexError> {
    check_hex_len(len)?;
    let space = module.address_space();
    // The file address space answers a read only when the whole span sits
    // inside ONE backed section (a section with file bytes behind it: the
    // ELF header and NOBITS sections such as .bss have none). A window that
    // runs past that section, or starts outside any, is cut - not padded:
    // find the longest readable prefix, then read it in one go.
    let readable = readable_prefix(&space, rva, len);
    let mut bytes = String::with_capacity(readable * 2);
    if readable > 0 {
        let chunk = space
            .read(rva, readable)
            .expect("the prefix was just probed readable");
        for byte in chunk {
            use std::fmt::Write as _;
            let _ = write!(bytes, "{byte:02x}");
        }
    }
    let read = readable;
    // The section covering the start, with its real permission bits - any
    // section backed by file bytes, executable or not.
    let segment = space.segment_at(rva).map(|segment| SegmentJson {
        rva: hex(segment.rva),
        size: segment.size,
        read: segment.perms.read,
        write: segment.perms.write,
        execute: segment.perms.execute,
    });
    Ok(HexJson {
        schema: HEX_SCHEMA,
        module: module_json(module),
        rva: hex(rva),
        len: read,
        bytes,
        segment,
    })
}

/// 从 `rva` 起最多 `len` 字节里，地址空间一次能读出的最长前缀。
///
/// `len` 本身可读时直接就是 `len`；否则在 `[1, len]` 上二分收敛（先探 1 字节，
/// 起点不可读就是 0）——没有翻倍阶段。
fn readable_prefix(space: &dyn kotama::AddressSpace, rva: u64, len: usize) -> usize {
    if space.read(rva, 1).is_none() {
        return 0;
    }
    if space.read(rva, len).is_some() {
        return len;
    }
    let (mut low, mut high) = (1usize, len);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if space.read(rva, mid).is_some() {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

/// `len` 的合法范围：`1..=[`HEX_MAX_LEN`]`。
///
/// # Errors
/// [`HexError::ZeroLen`] / [`HexError::TooLong`]。
fn check_hex_len(len: usize) -> Result<(), HexError> {
    // mutate: M12 (a zero or oversized len is not refused)
    if len == 0 {
        return Err(HexError::ZeroLen);
    }
    if len > HEX_MAX_LEN {
        return Err(HexError::TooLong(len));
    }
    Ok(())
}

/// hex 窗口的参数错误。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HexError {
    /// `len` 为 0。
    ZeroLen,
    /// `len` 超过 [`HEX_MAX_LEN`]。
    TooLong(usize),
}

impl std::fmt::Display for HexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroLen => write!(f, "len wants a positive number of bytes"),
            Self::TooLong(len) => {
                write!(f, "len wants at most {HEX_MAX_LEN} bytes, got {len}")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// `kotama hex <path> --rva <rva> [--len N]`：映像上一段字节的 hex 窗口。
pub fn run_hex(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("Usage: kotama hex <path> --rva <rva> [--len N]");
        println!("Emit a hex window of the image as kotama.hex/1 JSON.");
        println!("  --rva <rva>   window start (0x1040 or 4160)");
        println!("  --len <N>     bytes to read (1..={HEX_MAX_LEN}, default {HEX_DEFAULT_LEN})");
        return ExitCode::SUCCESS;
    }
    let mut path: Option<String> = None;
    let mut rva: Option<u64> = None;
    let mut len: Option<usize> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--rva" => match iter.next().and_then(|value| parse_address(value)) {
                Some(value) => rva = Some(value),
                None => {
                    eprintln!("kotama: --rva wants an address (0x1040)");
                    return ExitCode::from(2);
                }
            },
            "--len" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                Some(value) => len = Some(value),
                None => {
                    eprintln!("kotama: --len wants a number of bytes");
                    return ExitCode::from(2);
                }
            },
            other if other.starts_with("--") => {
                eprintln!("kotama: unknown option `{other}`");
                return ExitCode::from(2);
            }
            other => {
                if path.is_some() {
                    eprintln!("kotama: hex takes one path (got `{other}`)");
                    return ExitCode::from(2);
                }
                path = Some(other.to_string());
            }
        }
    }
    let Some(path) = path else {
        eprintln!("kotama: hex needs a path; try `kotama hex -h`");
        return ExitCode::from(2);
    };
    let Some(rva) = rva else {
        eprintln!("kotama: hex needs --rva; try `kotama hex -h`");
        return ExitCode::from(2);
    };
    let len = len.unwrap_or(HEX_DEFAULT_LEN);
    // A bad length is an argument error, not a load error: refuse it before
    // touching the file.
    if let Err(err) = check_hex_len(len) {
        eprintln!("kotama: {err}");
        return ExitCode::from(2);
    }
    let (module, diagnostics) = match load_module(&path) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    for line in &diagnostics {
        eprintln!("{line}");
    }
    let document = match hex_window(&module, rva, len) {
        Ok(document) => document,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    match serde_json::to_string_pretty(&document) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: hex serialization failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[String]) -> Option<Options> {
    let mut path: Option<String> = None;
    let mut function: Option<u64> = None;
    // 两个旗标写同一格；`None` 表示「这条没出现」，用于检测冲突。
    let mut page_size: Option<usize> = None;
    let mut limit: Option<usize> = None;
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
                Some(value) => page_size = Some(value),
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
                Some(value) => limit = Some(value),
            },
            other if path.is_none() => path = Some(other.to_string()),
            other => {
                eprintln!("kotama: unexpected cfg argument `{other}`");
                return None;
            }
        }
    }
    // `--page-size` 与 `--limit` 是同一个旋钮；不一致就明说，不替用户选。
    let page_size = match (page_size, limit) {
        (Some(left), Some(right)) if left != right => {
            eprintln!(
                "kotama: --page-size {left} and --limit {right} disagree; \
                 they are the same knob, pass one"
            );
            return None;
        }
        (Some(value), _) | (_, Some(value)) => value,
        (None, None) => DEFAULT_PAGE_SIZE,
    };
    Some(Options {
        path: path?,
        function,
        page_size,
        cursor,
    })
}

/// 地址写法：`0x…` 前缀按十六进制；**纯数字按十进制**（`4160` = 4160）。
///
/// 纯数字**不会**回退成十六进制读：`1040` 是十进制 1040，不是 `0x1040`。地址数据面一律
/// 输出 `0x` 前缀，所以这个歧义只会出现在人写的命令行参数里；选十进制是因为它读起来
/// 就是人写的那个数。要十六进制请写 `0x`。
/// `0x` 前缀是十六进制，否则十进制；认不出返回 `None`。桌面壳与 CLI 共用。
#[must_use]
pub fn parse_address(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if let Some(digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(digits, 16).ok();
    }
    // 纯数字按十进制，**不**回退十六进制——避免 `1040` 被静默读成 0x1040。
    trimmed.parse().ok()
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
fn project_json(
    identity: ModuleJson,
    symbols: &[kotama_image::SymbolInfo],
    cfg: &FunctionCfg,
    function: &kotama::FunctionEntry,
    request: &PageRequest,
) -> CfgJson {
    let blocks_total = cfg.blocks.len();
    // 游标 = 本页首块地址。三种情形必须分开，不能都退化成第 0 页：
    //   1. 没有游标          → 第一页
    //   2. 游标落在某块内      → 回退到**包含**它的那块（丢掉它等于丢代码）
    //   3. 游标 >= 最后一个块尾 → 空页 + complete:true（越界不是「再来一遍第一页」）
    let first = match request.cursor {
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
    // A zero page size would hand back an empty page whose cursor is its own
    // start - the caller asking again would loop forever. One block is the
    // smallest page that makes progress.
    let take = request.page_size.max(1);
    // `saturating_add`：`--cursor 0xfffffffffffffff0` + 极大 `--page-size` 曾在这里
    // 让 release 二进制 panic（attempt to add with overflow，EXIT=101）。参数是外部输入，
    // 越界只能退化成「到末尾」，不能崩。
    let last = first.saturating_add(take).min(blocks_total);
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
        module: identity,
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
                .or(request.cursor)
                .unwrap_or(cfg.rva)),
            blocks_total,
            blocks_returned: page.len(),
            complete,
            next: (!complete).then(|| hex(cfg.blocks[last].start)),
        },
        nodes: page.iter().map(node_json).collect(),
        edges,
        symbols: symbols_for(symbols, cfg),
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
fn symbols_for(known: &[kotama_image::SymbolInfo], cfg: &FunctionCfg) -> Vec<SymbolJson> {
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
        let Some(symbol) = known.iter().find(|symbol| symbol.rva == edge.to) else {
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

/// 布局**建议**：最长路径分层（layered / sugiyama 的 rank 阶段）。
///
/// 契约里 `rank` 是**层号**，不是发现序：同一层的块并列（渲染器把它们摆在同一行），
/// 层的推进沿数据流方向。做法是教科书的有向图分层：
///
/// 1. 只沿**非回边**的前向边推进（回边由 DFS 环检测识别，不参与分层）；
/// 2. 块的层 = 到它为止的最长路径长度（不是最短——最短会把汇聚点压到上游层，
///    边就会往回折）；
/// 3. 入度为 0 的块（含函数入口）落在**第 0 层**；只有被分层漏掉的残余块
///    （环里没能拓扑排出的）才接在可达部分之后，各占一层。
///
/// `order` 是**层内**的稳定次序（同层按地址升序），不是「DFS 发现序」，也不等于
/// 地址序——只有当分层退化（全函数单层）时才恰好与地址序一致。
///
/// **纯建议**：消费方可整段丢弃并自行布局，语义不受影响。这里不出现任何坐标；
/// `rank` 的键是十六进制地址字符串，**键序无语义**（不是数值序）。
fn layout_for(cfg: &FunctionCfg) -> LayoutJson {
    use std::collections::BTreeSet;
    let nodes: BTreeSet<u64> = cfg.blocks.iter().map(|block| block.start).collect();
    // 后继：出边（页内）+ 地址相邻。地址相邻这一半保证线性扫过去时不会有块
    // 永远排不到层号（历史领头算法会造出没有入边的块）。
    // 分层**只沿真实出边**。地址相邻刻意不参与：它会把本该并列的兄弟块
    // （switch 的 10 个 arm 都跳回同一个汇合点）串成一条阶梯，层号退化成地址序。
    // 地址相邻只在最后兜底，给「没有任何入边」的块找一个落点。
    let successors = |block: u64| -> Vec<u64> {
        let mut next: Vec<u64> = cfg
            .edges
            .iter()
            .filter(|edge| edge.from == block && !edge.external && nodes.contains(&edge.to))
            .map(|edge| edge.to)
            .collect();
        next.sort_unstable();
        next.dedup();
        next
    };

    // --- 回边检测：DFS 里指向「当前栈上」节点的边就是回边 ---
    let mut back: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut colour: BTreeMap<u64, u8> = BTreeMap::new(); // 0 白 / 1 灰 / 2 黑
    let roots = std::iter::once(cfg.rva).chain(cfg.blocks.iter().map(|b| b.start));
    for root in roots {
        if colour.get(&root).copied().unwrap_or(0) != 0 {
            continue;
        }
        // 显式栈，避免深函数递归爆栈。
        let mut stack: Vec<(u64, usize)> = vec![(root, 0)];
        colour.insert(root, 1);
        while let Some((node, index)) = stack.pop() {
            let next = successors(node);
            if index < next.len() {
                let target = next[index];
                stack.push((node, index + 1));
                match colour.get(&target).copied().unwrap_or(0) {
                    1 => {
                        back.insert((node, target));
                    }
                    0 => {
                        colour.insert(target, 1);
                        stack.push((target, 0));
                    }
                    _ => {}
                }
            } else {
                colour.insert(node, 2);
            }
        }
    }

    // --- 分层：沿非回边做最长路径（Kahn 拓扑序 + 松弛） ---
    let forward = |block: u64| -> Vec<u64> {
        successors(block)
            .into_iter()
            .filter(|target| !back.contains(&(block, *target)))
            .collect()
    };
    let mut indegree: BTreeMap<u64, usize> = cfg
        .blocks
        .iter()
        .map(|block| (block.start, 0usize))
        .collect();
    for block in nodes.iter().copied() {
        for target in forward(block) {
            if let Some(slot) = indegree.get_mut(&target) {
                *slot += 1;
            }
        }
    }
    let mut rank: BTreeMap<u64, u32> = BTreeMap::new();
    let mut ready: Vec<u64> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(block, _)| *block)
        .collect();
    ready.sort_unstable();
    for block in &ready {
        rank.insert(*block, 0);
    }
    let mut cursor = 0usize;
    while cursor < ready.len() {
        let node = ready[cursor];
        cursor += 1;
        let base = rank.get(&node).copied().unwrap_or(0);
        for target in forward(node) {
            let candidate = base + 1;
            let slot = rank.entry(target).or_insert(0);
            if candidate > *slot {
                *slot = candidate;
            }
            if let Some(degree) = indegree.get_mut(&target) {
                *degree = degree.saturating_sub(1);
                if *degree == 0 {
                    ready.push(target);
                }
            }
        }
    }
    // 环里的块（如果回边检测漏了）按地址接在最后，保证每个块都有层号。
    let mut tail = rank.values().copied().max().map_or(0, |max| max + 1);
    for block in &cfg.blocks {
        if let std::collections::btree_map::Entry::Vacant(entry) = rank.entry(block.start) {
            entry.insert(tail);
            tail += 1;
        }
    }
    // order = 层内按地址升序（稳定、可复现），不是发现序。
    let mut order: Vec<(u32, u64)> = rank.iter().map(|(block, depth)| (*depth, *block)).collect();
    order.sort_unstable();
    LayoutJson {
        rank: rank
            .into_iter()
            .map(|(block, depth)| (hex(block), depth))
            .collect(),
        order: order.into_iter().map(|(_, block)| hex(block)).collect(),
    }
}
/// 供 `main.rs` 复用的用法串片段。
pub const USAGE: &str = "  cfg <path>              Emit the control-flow graph of one function as kotama.cfg/1 JSON\n                           --function <rva>   which function (default: the first discovered)\n                           --page-size <N>    blocks per page (default 256)\n                           --cursor <rva>     start page at this block\n                           --limit <N>        alias for --page-size (same knob; must agree if both given)\n                           Contract: docs/kotama.cfg.md (the only home of the JSON schema)";

#[cfg(test)]
mod tests {
    use super::*;

    /// The companion diagnostics name the file they are about, and a companion
    /// that is present but does not parse still says so - the caller reads
    /// why the evidence did not grow. No fixture needed: the image is this
    /// test binary and the companion is a few bytes that are not a PDB.
    #[test]
    fn the_companion_diagnostics_name_the_file_and_say_why() {
        let me = std::env::current_exe().expect("this binary");
        let bytes = std::fs::read(&me).expect("reads");
        let (_, clean) =
            load_module_from(&bytes, None, "/some/loops.exe").expect("parses without a companion");
        assert!(clean.is_empty(), "{clean:?}");
        let (_, refused) = load_module_from(
            &bytes,
            Some(("/some/loops.pdb", b"not a pdb at all")),
            "/some/loops.exe",
        )
        .expect("parses with a companion that does not");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("# pdb: /some/loops.pdb ignored: "),
            "names the file and why: {refused:?}"
        );
        assert!(
            !refused[0].contains("PdbIdentity"),
            "no structure dumps in a diagnostic: {refused:?}"
        );
    }

    /// A companion that is present but cannot be read says so - the file was
    /// found, and why it added nothing is what the caller reads. No fixture:
    /// the image is this test binary and the companion is a file made
    /// unreadable.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_companion_is_a_line_not_silence() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("kotama-cfg-pdb-unreadable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("makes a dir");
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(dir.clone());
        let image = dir.join("loops.exe");
        std::fs::copy(std::env::current_exe().expect("this binary"), &image)
            .expect("places the image");
        let pdb = dir.join("loops.pdb");
        std::fs::write(&pdb, b"Microsoft C/C++ MSF 7.00").expect("places the companion");
        let mut perms = std::fs::metadata(&pdb).expect("stats").permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&pdb, perms).expect("makes it unreadable");
        let (_, diagnostics) = load_module(image.to_str().expect("utf-8")).expect("loads");
        let _ = std::fs::set_permissions(&pdb, {
            let mut p = std::fs::metadata(&pdb).expect("stats").permissions();
            p.set_mode(0o644);
            p
        });
        assert_eq!(diagnostics.len(), 1, "one line, not zero: {diagnostics:?}");
        assert!(
            diagnostics[0].starts_with("# pdb: ") && diagnostics[0].contains("loops.pdb ignored: "),
            "names the file and the refusal: {diagnostics:?}"
        );
    }
    #[test]
    fn addresses_parse_in_both_spellings() {
        assert_eq!(parse_address("0x1040"), Some(0x1040));
        assert_eq!(parse_address("0X1040"), Some(0x1040));
        assert_eq!(parse_address("4160"), Some(4160));
        // 纯数字是十进制；`0x` 前缀才是十六进制。`bc50` 不是数字，故 None。
        assert_eq!(parse_address("bc50"), None);
        assert_eq!(parse_address("0xbc50"), Some(0xbc50));
        assert_eq!(parse_address("1040"), Some(1040));
        assert_eq!(parse_address("nonsense"), None);
    }

    #[test]
    fn hex_is_lowercase_with_prefix() {
        assert_eq!(hex(0x1040), "0x1040");
        assert_eq!(hex(0), "0x0");
    }

    /// The live body width is the next function's start, or the section's end
    /// for the last one, and nothing for a function not in the table. A `None`
    /// here would read only the inferred size - and the two ports (xrefs and
    /// the page) would disagree on 13-28% of the call edges.
    #[test]
    fn live_body_limit_is_the_next_function_or_the_section_end() {
        let function = |rva: u64| kotama::FunctionEntry {
            rva,
            size: 16,
            size_inferred: false,
            name: None,
            evidence: std::collections::BTreeSet::new(),
        };
        let functions = vec![function(0x1000), function(0x2000), function(0x3000)];
        let sections = vec![SectionInfo {
            name: ".text".to_owned(),
            rva: 0x1000,
            size: 0x4000,
            executable: true,
        }];
        assert_eq!(
            live_body_limit(&functions, &sections, &functions[0]),
            Some(0x2000)
        );
        assert_eq!(
            live_body_limit(&functions, &sections, &functions[1]),
            Some(0x3000)
        );
        // The last function runs to the end of its section.
        assert_eq!(
            live_body_limit(&functions, &sections, &functions[2]),
            Some(0x5000)
        );
        // Not in the table: no width at all.
        assert_eq!(
            live_body_limit(&functions, &sections, &function(0x1800)),
            None
        );
    }

    /// A synthetic address space: one executable segment at 0x1000, which also
    /// records, per read start, the furthest end anyone read - the width a
    /// walk used for that address.
    struct TextSpace {
        segment: kotama::Segment,
        bytes: Vec<u8>,
        max_end: std::cell::RefCell<std::collections::BTreeMap<u64, u64>>,
    }

    impl kotama::AddressSpace for TextSpace {
        fn segments(&self) -> &[kotama::Segment] {
            std::slice::from_ref(&self.segment)
        }

        fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
            let end = rva + len as u64;
            let mut max_end = self.max_end.borrow_mut();
            let slot = max_end.entry(rva).or_insert(0);
            *slot = (*slot).max(end);
            drop(max_end);
            if !self.segment.contains(rva, len) {
                return None;
            }
            let offset = usize::try_from(rva.checked_sub(self.segment.rva)?).ok()?;
            self.bytes.get(offset..offset.checked_add(len)?)
        }
    }

    /// The walk reads each function to the next entry, not to its inferred size.
    /// Query A (0x1000, inferred size 4) so the pre-check reads only A; the loop
    /// then reads B (0x1020, inferred size 8) - to the section's end (0x1100) at
    /// the next-entry width, but only around 0x1030 at a `None` width. The
    /// reads are chunked, so B's size has to be far enough from the section's
    /// end for the two to differ: that is what pins the loop's width.
    #[test]
    fn xrefs_with_reads_a_function_to_the_next_entry_not_its_size() {
        let mut bytes = vec![0u8; 0x100];
        bytes[0x000] = 0xc3;
        bytes[0x020] = 0xc3;
        let text = TextSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 0x100,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
            max_end: std::cell::RefCell::new(std::collections::BTreeMap::new()),
        };
        let space: &dyn kotama::AddressSpace = &text;
        let entry = |rva: u64, size: u64| kotama::FunctionEntry {
            rva,
            size,
            size_inferred: true,
            name: None,
            evidence: std::collections::BTreeSet::new(),
        };
        let functions = vec![entry(0x1000, 4), entry(0x1020, 8)];
        let sections = vec![SectionInfo {
            name: ".text".to_owned(),
            rva: 0x1000,
            size: 0x100,
            executable: true,
        }];
        let module_id = kotama::ModuleId::from_bytes([7; 32]);
        let image = LiveImage {
            module_id,
            container: Container::Elf64,
            arch: Arch::X86_64,
            image_base: 0,
            entry_rva: Some(0x1000),
            sections: &sections,
            space,
        };
        xrefs_with(image, &functions, 0x1000).expect("the walk answers");
        let max_end = text.max_end.borrow();
        let b_high = max_end.get(&0x1020).copied();
        assert_eq!(
            b_high,
            Some(0x1100),
            "the read that starts at B ended at {b_high:?}; the loop should read B to the section's end (0x1100), not to its inferred size"
        );
    }
}
