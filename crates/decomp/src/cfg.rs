//! 基本块与边的结构模型：**已经算出来的控制流事实**，与伪 C 文本无关。
//!
//! 这里只有数据：没有坐标、没有像素、没有画法。发射文本是 ctx 另一侧的事
//! （[`super::emit`]），两者吃同一份 [`FunctionCfg`]，所以文本与边永远对得上。
//!
//! 三条不变量：
//!
//! 1. **无损**：[start, end) 连续覆盖函数体，块之间无缝无叠；每个洞都在
//!    [`FunctionCfg::incomplete`] 里显式声明，不靠「没有边」暗示。
//! 2. **诚实的边**：条件分支必须成对给出 cond-true / cond-false 两条边（未跳支
//!    今天在伪 C 里根本不存在）；调用与异常各有自己的边，不伪装成普通跳转。
//! 3. **确定性**：块按地址升序、边按 (from, kind 短名, to, insn, via 短名, 槽位) 升序，
//!    同一输入两次构造逐字节相同。
//!
//! 边界：只覆盖 x86 / x86_64（iced-x86 解码）。其余架构走
//! [`super::decompile_function`] 的指令清单，不产生 CFG。

/// 一条边的语义类别。
///
/// 与设计契约一一对应：fallthrough = 控制流默认延续；cond-true / cond-false =
/// 条件分支的两支；jump = 无条件直接跳转；indirect = 间接跳转（含跳转表手臂）；
/// call = 调用（可能指向函数外）；exception = 异常 / SEH handler。
///
/// `Return` / `Trap` **不发边**：没有可寻址目标，只体现在 terminator 里。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum EdgeKind {
    /// 顺序执行到下一条块。
    Fallthrough,
    /// 条件分支命中（taken）的一支。
    CondTrue,
    /// 条件分支未命中（not taken）的一支，即块内最后一条指令之后的地址。
    CondFalse,
    /// 无条件直接跳转。
    Jump,
    /// 间接跳转：跳转表恢复出的手臂，或恢复失败的未知目标。
    Indirect,
    /// 调用：目标通常在本函数体之外。
    Call,
    /// 异常 / SEH handler 转移。
    Exception,
}

impl EdgeKind {
    /// 稳定短名（进 JSON，也是排序键的一部分）。
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::Fallthrough => "fallthrough",
            Self::CondTrue => "cond-true",
            Self::CondFalse => "cond-false",
            Self::Jump => "jump",
            Self::Indirect => "indirect",
            Self::Call => "call",
            Self::Exception => "exception",
        }
    }
}

/// 一条边的产生方式。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum EdgeVia {
    /// 指令里直接编码的目标。
    Direct,
    /// 跳转表恢复出来的手臂。
    JumpTable,
    /// 异常目录（`.pdata` / `.xdata`）给出的 handler。
    ///
    /// 这是 `via` 值域的第三个（也是最后一个）成员：契约里 `via` 只有
    /// **direct / jump-table / exception-directory** 三个值，全部有生产者。
    ExceptionDirectory,
}

impl EdgeVia {
    /// 稳定短名（进 JSON）。
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::JumpTable => "jump-table",
            Self::ExceptionDirectory => "exception-directory",
        }
    }
}

/// 一条后继边。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Edge {
    /// 源块首地址。
    pub from: u64,
    /// 目标地址；目标可能不在本函数体内（`external` 为真）。
    pub to: u64,
    /// 边的语义类别。
    pub kind: EdgeKind,
    /// 产生这条边的指令地址（GUI 高亮 / 引用用的锚点）。
    ///
    /// 两个**例外**，都在契约里写明而不是靠猜：
    ///
    /// * `kind == Exception`：异常边是函数级事实，没有「产生它的指令」，取受保护
    ///   区间起点（即函数入口，= `from`）。它不是某条 call 的锚点。
    /// * `truncated` 时的末块：`terminator.insn` 是**最后一条已解码指令的地址**
    ///   （例如 `node 0x1120 end 0x112d terminator.insn=0x1120`），**不是**块尾地址
    ///   ——非法指令本身没有被解码成一个 `Insn`，它只体现在 `block.end` 上。
    pub insn: u64,
    /// 产生方式。
    pub via: EdgeVia,
    /// 目标是否落在本函数体之外（跨函数调用、尾调用、外部 handler）。
    pub external: bool,
    /// 跳转表手臂的序号；只有 `via == JumpTable` 时有值。
    ///
    /// **不是源表里的槽位偏移量**：目标是去重**并排序**后的地址（`BTreeSet`），
    /// 所以同一张表里两个槽位指向同一目标时只有一个手臂，序号也随之重新编号。
    /// 按「表项下标」读会读错分支编号。要以源表偏移定位，读 `table.base` +
    /// 自己按架构的字宽遍历，不要用这个字段。
    pub table_index: Option<u32>,
    /// 跳转表的置信度（0–100）；只有 `via == JumpTable` 时有值。
    pub confidence: Option<u8>,
}

/// 块的终结符类别。闭合枚举，覆盖 iced `FlowControl` 的并集。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum TerminatorKind {
    /// 块尾没有控制流指令，顺序落到下一块 / 函数尾。
    Fallthrough,
    /// 条件分支。
    CondBranch,
    /// 无条件直接跳转。
    Jump,
    /// 间接跳转（寄存器 / 内存目标）。
    IndirectJump,
    /// 调用；返回后继续顺序执行。
    Call,
    /// 间接调用。
    IndirectCall,
    /// 返回。
    Return,
    /// 中断 / trap 类（`int3`、`ud2` 之外的硬停）。
    Trap,
    /// 解码出无效指令。
    Invalid,
}

impl TerminatorKind {
    /// 该类终结符是否「控制流到此为止」——块尾不终结就到函数体末尾时用的判据。
    #[must_use]
    pub const fn is_open_ended(self) -> bool {
        matches!(
            self,
            Self::Fallthrough
                | Self::CondBranch
                | Self::Call
                | Self::IndirectCall
                | Self::IndirectJump
        )
    }

    /// 不变量谓词：这一类终结符必须有出边或一个洞。
    ///
    /// 只有 Return / Trap / Invalid 可以没有后继（控制流到此为止或没有可寻址目标）。
    /// 其余一切——含无条件跳转——悬空都是缺陷。比 is_open_ended 宽：后者判
    /// 「是否会落到下一条指令」，前者判「是否必须后继证据」。
    #[must_use]
    pub const fn requires_successor(self) -> bool {
        !matches!(self, Self::Return | Self::Trap | Self::Invalid)
    }

    /// 稳定短名（进 JSON）。
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::Fallthrough => "fallthrough",
            Self::CondBranch => "cond-branch",
            Self::Jump => "jump",
            Self::IndirectJump => "indirect-jump",
            Self::Call => "call",
            Self::IndirectCall => "indirect-call",
            Self::Return => "return",
            Self::Trap => "trap",
            Self::Invalid => "invalid",
        }
    }
}

/// 块内一条指令的锚（伪 C 与 JSON 共用同一份格式化文本）。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Insn {
    /// 指令地址。
    pub addr: u64,
    /// 指令字节长度（宽度可变架构下不能由地址差推）。
    // mutate: M2 (a byte length typed as an address)
    pub size: u8,
    /// 反汇编原文（`push rbp` / `jne 0x1060`）。
    pub text: String,
}

/// 一个基本块的终结信息。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Terminator {
    /// 终结符类别。
    pub kind: TerminatorKind,
    /// 终结指令的地址（块尾那条；`Fallthrough` 时 = 块内最后一条指令）。
    pub insn: u64,
    /// 助记符原文（`jne` / `call` / `jmp`），给学名与着色用，不规定画法。
    pub mnemonic: Option<String>,
    /// 静态可定的直接目标（条件 / 无条件直接跳转、直接调用）。
    pub target: Option<u64>,
}

/// 一个基本块：`[start, end)` 半开区间 + 指令条数 + 终结符。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Block {
    /// 块首地址（也是全文档唯一的块 id）。
    pub start: u64,
    /// 块尾地址（不含）。
    pub end: u64,
    /// 块内指令条数（宽度可变架构下不能由长度推出）。
    // mutate: M3 (a count typed as an address)
    pub insn_count: u32,
    /// 终结符。
    pub terminator: Terminator,
    /// 条件分支的条件码原文（`jne` / `je`）；非条件分支块为 `None`。
    pub branch_cond: Option<String>,
    /// 块内指令，按地址升序。发射文本读它；JSON 的 `insns` 段待接线。
    pub insns: Vec<Insn>,
    /// 该块是否在伪 C 里打出 `L_…:` 标签。
    ///
    /// 真基本块与历史标签集合**不是**同一个集合：历史上的领头算法不在间接跳转
    /// 之后切块，所以 `jmp reg` 后面的指令还挂在同一个标签下。CFG 按真基本块切
    /// （间接跳转是块尾），文本只在该打标签处打标签——两者靠这一位对齐，
    /// 于是「边是真的」与「文本在手臂恢复率不变时逐字节不变」可以同时成立。
    pub labelled: bool,
}

impl Block {
    /// 块是否非空。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// 函数体边界的事实与可信度。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bounds {
    /// 函数体绝对下界（= 函数入口 RVA）。
    pub start: u64,
    /// 函数体绝对上界（不含）。
    pub limit: u64,
    /// 长度是否来自「到下一个条目的距离」推断（而非符号 / `.pdata` 精确边界）。
    pub inferred: bool,
}

impl Bounds {
    /// 地址是否落在函数体内。
    #[must_use]
    pub const fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.limit
    }
}

/// 一个洞的原因。闭合枚举，机器可读，不靠注释。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum HoleReason {
    /// 间接跳转没能恢复出跳转表：后继未知。
    IndirectJumpUnrecovered,
    /// 解码在无效指令处停下。
    DecodeStopInvalid,
    /// 分支 / 跳转目标落在函数体上界之外（常见于推断边界偏小）。
    BranchOutsideBody,
    /// 跳转表的恢复不完整。
    ///
    /// 两条生产触发路径，都在用：
    ///
    /// * **相对表**：中段前探越过空洞后把跳过的槽位记进 `arms_dropped`（> 0），于是
    ///   这个洞出现 —— 真的丢手臂，不是假阳性。
    /// * **绝对表**：`arms_dropped` 恒 0，由 `confidence < 100` 触发（分母含收尾 miss）。
    ///   这是**已接受的已知假阳性**：`confidence` 的分母保留历史语义，因为它会被印进
    ///   伪 C 注释。
    ///
    /// 权威表述见 `docs/kotama.cfg.md` 的 `incomplete` 表。
    JumpTablePartial,
    /// 块尾没有终结指令就到了已发现函数体的末尾。
    FallsThroughEnd,
    /// 函数体读不出来（越界 / 不可读）。
    BodyUnreadable,
    /// 调用指令没有静态目标：iced 把 `syscall` / `sysenter` / `vmcall` / `seamcall`
    /// 与 `call far` 都归到 `FlowControl::Call`，其中只有近转移带可直接解码的目标。
    /// 这类块**不静默悬空**：后继无法枚举这件事必须写在洞清单里。
    CallTargetUnresolved,
    /// 无条件跳转没有静态目标（jmp far 一类的 EA 形态：选择子 + 偏移，不是近转移目标）。
    JumpTargetUnresolved,
}

impl HoleReason {
    /// 稳定短名（进 JSON）。
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::IndirectJumpUnrecovered => "indirect-jump-unrecovered",
            Self::DecodeStopInvalid => "decode-stop-invalid",
            Self::BranchOutsideBody => "branch-outside-body",
            Self::JumpTablePartial => "jump-table-partial",
            Self::FallsThroughEnd => "falls-through-end",
            Self::BodyUnreadable => "body-unreadable",
            Self::CallTargetUnresolved => "call-target-unresolved",
            Self::JumpTargetUnresolved => "jump-target-unresolved",
        }
    }
}

/// 一个洞：地址 + 原因 + 可选的相关指令锚点。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Hole {
    /// 洞所在的地址（块内未知后继的位置，或截断点）。
    pub at: u64,
    /// 原因。
    pub reason: HoleReason,
    /// 相关指令地址（`at` 本身通常就是那条指令）。
    pub insn: Option<u64>,
}

/// 一个恢复出的跳转表（从 [`super::jump_table`] 原样透传，供调用方判读）。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Table {
    /// 发起间接跳转的指令地址。
    pub at: u64,
    /// 表在映像里的基址。
    pub base: u64,
    /// 恢复出的目标（升序、去重、全部落在函数体内）。
    pub targets: Vec<u64>,
    /// 置信度（0–100）。相对表恒为 100（见 `jump_table` 的说明）。
    pub confidence: u8,
    /// 解析失败、因而没有成为手臂的槽位数。
    ///
    /// **两张表不对称**：相对表中段前探越过空洞后把跳过的槽位记在这里（**可达** `> 0`）；
    /// 绝对表没有前探（会改 `confidence` 的分母，而它被印进伪 C 注释），**恒为 0**。
    /// 表尾那个越界项始终是表尾、不是丢掉的手臂，所以干净收尾记 0。
    ///
    /// **`jump-table-partial` 不只由它触发**：判据是 `arms_dropped > 0 || confidence < 100`，
    /// 绝对表的 `confidence` 可 < 100。权威表述见 `docs/kotama.cfg.md`。
    pub arms_dropped: u32,
}

/// SEH / 异常事实的结构化形态（今天只出现在伪 C 注释里）。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExceptionFacts {
    /// 受保护的 `[begin, end)` 区间。
    pub begin: u64,
    /// 区间上界（不含）。
    pub end: u64,
    /// `.xdata` 里的 `UNWIND_INFO` 地址；0 = 无展开数据。
    pub unwind_info: u64,
    /// 异常处理例程地址（EHANDLER / UHANDLER）。
    pub handler: Option<u64>,
    /// 解析成功时的展开信息；`unwind_info` 非 0 但解析失败时仍为 `None`。
    pub unwind: Option<UnwindFacts>,
}

/// `UNWIND_INFO` 的展开事实（伪 C 的 `seh: unwind ...` 注释由它发射）。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnwindFacts {
    /// `UNWIND_INFO.Version`。
    pub version: u8,
    /// `UNWIND_INFO.Flags` 原始位。
    pub flags: u8,
    /// 函数 prolog 字节数。
    pub prolog_size: u8,
    /// 展开操作码数量。
    pub unwind_code_count: u8,
    /// 帧寄存器编号（0 = 无帧寄存器）。
    pub frame_register: u8,
    /// 帧寄存器缩放前的偏移。
    pub frame_offset: u8,
    /// `CHAININFO` 尾随的链式 `RUNTIME_FUNCTION`。
    pub chained: Option<ChainedFacts>,
}

/// `CHAININFO` 里的一条链式记录。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChainedFacts {
    /// 链式条目的起始地址。
    pub begin: u64,
    /// 链式条目的结束地址（不含）。
    pub end: u64,
    /// 链式条目的 `UNWIND_INFO` 地址。
    pub unwind_info: u64,
}

impl ExceptionFacts {
    /// 从 PE64 异常目录条目构造（类型转换集中在 cfg 模块，decomp 只认结构）。
    #[must_use]
    pub fn from_exception(exception: &kotama_image::ExceptionFunction) -> Self {
        let runtime = exception.runtime;
        Self {
            begin: u64::from(runtime.begin_rva),
            end: u64::from(runtime.end_rva),
            unwind_info: u64::from(runtime.unwind_info_rva),
            handler: exception
                .unwind
                .and_then(|unwind| unwind.handler_rva)
                .map(u64::from),
            unwind: exception.unwind.map(|unwind| UnwindFacts {
                version: unwind.version,
                flags: unwind.flags,
                prolog_size: unwind.prolog_size,
                unwind_code_count: unwind.unwind_code_count,
                frame_register: unwind.frame_register,
                frame_offset: unwind.frame_offset,
                chained: unwind.chained.map(|chained| ChainedFacts {
                    begin: u64::from(chained.begin_rva),
                    end: u64::from(chained.end_rva),
                    unwind_info: u64::from(chained.unwind_info_rva),
                }),
            }),
        }
    }
}

/// 一个函数的完整控制流图（**不含**任何文本或坐标）。
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FunctionCfg {
    /// 函数身份的 URI 形式（`kotama://<模块指纹>/<rva>`）。
    pub uri: String,
    /// 函数入口 RVA。
    // mutate: M1 (an address typed as a JSON number)
    pub rva: u64,
    /// 函数名（已知时）。
    pub name: Option<String>,
    /// 证据短名，升序（`sym` / `pdata` / …）。
    pub evidence: Vec<&'static str>,
    /// 函数体边界。
    pub bounds: Bounds,
    /// 基本块，按 `start` 升序。
    pub blocks: Vec<Block>,
    /// 边，按 (from, kind 短名, to, insn, via 短名, 槽位) 升序。
    pub edges: Vec<Edge>,
    /// 恢复出的跳转表，按 `at` 升序。
    pub tables: Vec<Table>,
    /// 洞清单，按 `(at, reason 短名)` 升序。
    pub incomplete: Vec<Hole>,
    /// 异常目录事实（PE64 `.pdata`）；没有就是 `None`。
    pub exception: Option<ExceptionFacts>,
    /// 函数体是否因为首条非法指令而被截断。
    pub truncated: bool,
    /// 函数体是否压根读不出来（越界 / 不可读）。
    pub unreadable: bool,
}

impl FunctionCfg {
    /// 找块（按 `start`）。
    #[must_use]
    pub fn block(&self, start: u64) -> Option<&Block> {
        self.blocks.iter().find(|block| block.start == start)
    }

    /// 给定边类别与源块，列出目标（测试与人工核对用）。
    #[must_use]
    pub fn successors(&self, from: u64, kind: EdgeKind) -> Vec<u64> {
        self.edges
            .iter()
            .filter(|edge| edge.from == from && edge.kind == kind)
            .map(|edge| edge.to)
            .collect()
    }
}

/// 从结构里取跳转表（发射与 JSON 都走这一条，不重新恢复）。
#[must_use]
pub fn table_of(cfg: &FunctionCfg, at: u64) -> Option<&Table> {
    cfg.tables.iter().find(|table| table.at == at)
}

/// 边排序键：确定性输出的唯一权威。
///
/// 次序 = (from, kind 的**契约短名**, to, insn, via 短名, 槽位)。用短名而不是
/// 枚举判别值：JSON 里消费者看到的是 `"cond-false"` / `"cond-true"`，契约声明的
/// 「按 (from, kind, to) 升序」也就必须是短名字典序——否则 `cond-true` 会排到
/// `cond-false` 前面（枚举顺序），序列化出来的数组与文档说的不是一回事。
///
/// 同一条指令产生的多条边因此有稳定次序，两次构造逐字节相同。
#[allow(clippy::type_complexity)]
pub(crate) fn edge_sort_key(edge: &Edge) -> (u64, &'static str, u64, u64, &'static str, u32) {
    (
        edge.from,
        edge.kind.short(),
        edge.to,
        edge.insn,
        edge.via.short(),
        edge.table_index.unwrap_or(u32::MAX),
    )
}

/// 边排序 + 去重。
///
/// 排序键见 [`edge_sort_key`]；排序后把整键相同的相邻边折叠掉。
///
/// **为什么需要去重**：归一化会把落在同一块中段的多个手臂折到该块首，理论上可产生
/// 整键相同的边。实测在现有语料上归一化从不产出重复键（排序键含 `table_index`，
/// 同目标的不同臂键本来就不同），所以这段是**防御性**的——它的存在由
/// `dedup_folds_identical_edges` 用合成重复边直接验证，不靠夹具。
pub(crate) fn sort_and_dedup_edges(edges: &mut Vec<Edge>) {
    edges.sort_by_key(edge_sort_key);
    edges.dedup_by(|a, b| edge_sort_key(a) == edge_sort_key(b));
}

#[cfg(test)]
mod tests {
    /// **`requires_successor` 的单元测试**：这个谓词此前零调用者、零测试——
    /// 测试刻意手写清单替代它，等于一条「写了不用的法律」。这里直接钉住四类取值。
    #[test]
    fn requires_successor_is_true_for_everything_but_the_three_terminal_kinds() {
        use crate::cfg::TerminatorKind as T;
        // 没有后继是合法的三类。
        for kind in [T::Return, T::Trap, T::Invalid] {
            assert!(!kind.requires_successor(), "{kind:?} may lack a successor");
        }
        // 其余全部必须后继（含 Jump —— `jmp far` 悬空只有它抓得到）。
        for kind in [
            T::Fallthrough,
            T::CondBranch,
            T::Jump,
            T::IndirectJump,
            T::Call,
            T::IndirectCall,
        ] {
            assert!(kind.requires_successor(), "{kind:?} must have a successor");
        }
    }

    /// **S2-3 回归钉**：四个枚举的 JSON 短名逐个钉死。
    ///
    /// 这些字符串是跨语言契约的全部词汇表：消费者按字面量 switch。改一个值
    /// （`indirect-call` → `indcall` 之类）不会有任何 Rust 调用点报错，只有下游
    /// 第一次读到旧值时才炸。所以这里逐值断言，新加变体也会在这里被迫登记。
    #[test]
    fn the_contract_vocabulary_is_pinned() {
        use crate::cfg::HoleReason as H;
        use crate::cfg::TerminatorKind as T;
        // terminator.kind —— 闭合枚举，9 值。
        assert_eq!(
            [
                T::Fallthrough,
                T::CondBranch,
                T::Jump,
                T::IndirectJump,
                T::Call,
                T::IndirectCall,
                T::Return,
                T::Trap,
                T::Invalid,
            ]
            .map(T::short),
            [
                "fallthrough",
                "cond-branch",
                "jump",
                "indirect-jump",
                "call",
                "indirect-call",
                "return",
                "trap",
                "invalid",
            ]
        );
        // edge.kind —— 七值。
        assert_eq!(
            [
                crate::cfg::EdgeKind::Fallthrough,
                crate::cfg::EdgeKind::CondTrue,
                crate::cfg::EdgeKind::CondFalse,
                crate::cfg::EdgeKind::Jump,
                crate::cfg::EdgeKind::Indirect,
                crate::cfg::EdgeKind::Call,
                crate::cfg::EdgeKind::Exception,
            ]
            .map(crate::cfg::EdgeKind::short),
            [
                "fallthrough",
                "cond-true",
                "cond-false",
                "jump",
                "indirect",
                "call",
                "exception",
            ]
        );
        // edge.via —— 三值（死变体 Indirect 已删）。
        assert_eq!(
            [
                crate::cfg::EdgeVia::Direct,
                crate::cfg::EdgeVia::JumpTable,
                crate::cfg::EdgeVia::ExceptionDirectory,
            ]
            .map(crate::cfg::EdgeVia::short),
            ["direct", "jump-table", "exception-directory"]
        );
        // incomplete.reason —— 八值，全部有生产者。
        assert_eq!(
            [
                H::IndirectJumpUnrecovered,
                H::DecodeStopInvalid,
                H::BranchOutsideBody,
                H::JumpTablePartial,
                H::FallsThroughEnd,
                H::BodyUnreadable,
                H::CallTargetUnresolved,
                H::JumpTargetUnresolved,
            ]
            .map(H::short),
            [
                "indirect-jump-unrecovered",
                "decode-stop-invalid",
                "branch-outside-body",
                "jump-table-partial",
                "falls-through-end",
                "body-unreadable",
                "call-target-unresolved",
                "jump-target-unresolved",
            ]
        );
    }
}
