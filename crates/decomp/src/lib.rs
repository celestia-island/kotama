//! P0 基本块级反编译：把一个函数发射成「CFG 骨架 + 地址锚注释」的伪 C。
//!
//! 形态（设计案 §4.4 的能力档位③起步，档位①②随 IR / 类型推断在 P1 落地）：
//!
//! ```text
//! /* kotama://<模块指纹>/<rva> name=main evidence=[sym] */
//! void main(void)
//! {
//! L_1040:
//!     /* 1040: push rbp */ ;
//!     /* 1046: jne 0x1060 */ goto L_1060;
//! L_1050:
//!     /* 1050: ret */ return;
//! }
//! ```
//!
//! 契约：每条指令带 `ip` 注释（GUI 高亮与智能体引用的锚）；块按地址排序；
//! `goto` 只对**函数内**直接转移发射；间接跳转先经 [`jump_table`] 恢复成多路后继，
//! 恢复出来就为每个目标建块并标注置信度，恢复不出来就诚实留注释。
//! 确定性：同一输入两次发射逐字节相同。
//!
//! 管线分两段，**文本只是结构的一种投影**：
//!
//! * [`build_cfg`] 解码 + 切块 + 造边，产出 [`FunctionCfg`] 这个结构化事实；
//!   **[cfg] 模块**是它的类型家（块 / 七类边 / 洞清单），不依赖 serde。
//! * [`emit_text`] 只吃 `&FunctionCfg`，不碰解码器。伪 C 因此与边永远同源，
//!   而文本对同一份结构的输出与拆分前**逐字节相同**（见测试区的金样断言）。
//!
//! 结构化之后才存在的三类事实，伪 C 表达不了：条件分支的**未跳支**（文本里只有
//! taken 那条 `goto`）、**块级调用边**、以及 **SEH handler 的异常边**——后者仍然
//! 不伪造函数内 `goto`。
//!
//! 已知边界：函数体上界依赖 `FunctionEntry` 的边界质量——精确边界（symtab / `.pdata`）
//! 时完全可靠；推断边界时调用方应传 `body_limit`（[`decompile_function_bounded`]），
//! 否则分支目标可能被判成「函数外」。PE 的精确边界要等 PDB 接入。

pub mod cfg;
pub mod jump_table;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use iced_x86::Decoder;
use iced_x86::DecoderOptions;
use iced_x86::FlowControl;
use iced_x86::Formatter as _;
use iced_x86::Instruction;
use iced_x86::Mnemonic;
use iced_x86::NasmFormatter;
use kotama::AddressSpace;
use kotama::FuncKey;
use kotama::FunctionEntry;
use kotama::ModuleId;
use kotama_image::Arch;
use kotama_image::ExceptionFunction;

pub use cfg::Block;
pub use cfg::Bounds;
pub use cfg::Edge;
pub use cfg::EdgeKind;
pub use cfg::EdgeVia;
pub use cfg::ExceptionFacts;
pub use cfg::FunctionCfg;
pub use cfg::Hole;
pub use cfg::HoleReason;
pub use cfg::Insn;
pub use cfg::Table;
pub use cfg::Terminator;
pub use cfg::TerminatorKind;

/// 单个函数的发射结果。
pub struct FunctionText {
    /// 函数身份的 URI 形式（`kotama://<模块指纹>/<rva>`）。
    pub uri: String,
    /// 伪 C 文本。
    pub text: String,
}

/// 发射一个函数的基本块级伪 C。
///
/// `size` 由 [`FunctionEntry::size`] 给出；越界 / 不可读 / 非法指令会诚实截断
/// 并在文本里注明，不假装成功。
#[must_use]
pub fn decompile_function(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
) -> FunctionText {
    decompile_function_bounded(space, module_id, arch, function, None)
}

/// 带函数体上界的发射。
///
/// `body_limit` = 函数体的绝对上界（不含），通常是「下一个已知函数的起点」或所在节尾。
/// 只在 `function.size_inferred` 为真时生效：推断出的长度常常偏小（相邻条目可能是
/// 被误认成函数的数据），按它切会把函数自己的分支判成「函数外」，CFG 直接断掉。
/// 有精确边界（symtab / `.pdata`）时一律尊重精确边界。
#[must_use]
pub fn decompile_function_bounded(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
    body_limit: Option<u64>,
) -> FunctionText {
    decompile_impl(space, module_id, arch, function, body_limit, &[])
}

/// 带 PE64 SEH sidecar 的函数发射。
///
/// `exceptions` 通常来自 `kotama_scan::exception_functions`；只取 BeginAddress 与当前
/// 函数入口相同的记录，不改变既有调用方，也不把 handler 假装成普通直接分支。
#[must_use]
pub fn decompile_function_bounded_with_exceptions(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
    body_limit: Option<u64>,
    exceptions: &[ExceptionFunction],
) -> FunctionText {
    decompile_impl(space, module_id, arch, function, body_limit, exceptions)
}
/// 构建一个函数的控制流图（纯结构，不发射任何文本）。
///
/// 返回 None 表示这个架构没有 x86 反编译器（[Arch::bitness] 为 0 的 lifter
/// 架构）：那时走 [decompile_function] 的指令清单，不伪造 CFG。
///
/// 与 [emit_text] 的分工：这里只产出事实（块 / 边 / 洞），文本发射是另一个纯
/// 函数，两者吃同一份 [FunctionCfg]，所以伪 C 与边永远对得上。
#[must_use]
pub fn build_cfg(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
    body_limit: Option<u64>,
    exceptions: &[ExceptionFunction],
) -> Option<FunctionCfg> {
    // An architecture without a decompiler gets an honest listing, not a panic.
    // iced-x86 unwinds on the zero bitness every lifter architecture reports,
    // so the x86 decoder must never be reached for them.
    if !matches!(arch, Arch::X86_64 | Arch::X86) {
        return None;
    }

    let exception = exceptions
        .iter()
        .find(|exception| u64::from(exception.runtime.begin_rva) == function.rva);
    let key = FuncKey::new(module_id, function.rva);
    let uri = key.to_string();
    let evidence: Vec<&'static str> = function.evidence.iter().map(|e| e.short()).collect();
    let exception_facts = exception.map(ExceptionFacts::from_exception);
    let bytes = match read_body(space, function, body_limit) {
        Some(bytes) => bytes,
        None => {
            return Some(FunctionCfg {
                uri,
                rva: function.rva,
                name: function.name.clone(),
                evidence,
                bounds: Bounds {
                    start: function.rva,
                    limit: function.rva,
                    inferred: function.size_inferred,
                },
                blocks: Vec::new(),
                edges: Vec::new(),
                tables: Vec::new(),
                incomplete: vec![Hole {
                    at: function.rva,
                    reason: HoleReason::BodyUnreadable,
                    insn: None,
                }],
                exception: exception_facts,
                truncated: false,
                unreadable: true,
            });
        }
    };

    // 解码并停在第一条非法指令（诚实截断）。
    let mut decoder = Decoder::with_ip(arch.bitness(), bytes, function.rva, DecoderOptions::NONE);
    let mut instructions: Vec<Instruction> = Vec::new();
    let mut truncated = false;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            truncated = true;
            break;
        }
        instructions.push(instruction);
    }

    let end_rva = function.rva + u64::try_from(bytes.len()).unwrap_or(0);
    // 间接跳转先恢复成跳转表：稠密 switch 的后继全靠它，不恢复 CFG 就断在这里。
    let tables = jump_table::recover(space, &instructions, function.rva, end_rva);
    let table_at = |ip: u64| tables.iter().find(|table| table.at == ip);

    // 两组集合，用途不同：
    //
    // * `labels` = **历史标签集合**，逐字搬自拆分前的发射循环。伪 C 的
    //   `L_…:` 行只能由它决定，否则文本就变了（它不在间接跳转之后切块）。
    // * `starts` = **真基本块边界** = 标签 ∪ 任何控制流指令之后的下一条。
    //   间接跳转 / 间接调用同样是块尾，把它们漏掉会让一个块里出现两个终结符，
    //   CFG 的边就挂错了块。
    let mut labels: BTreeSet<u64> = BTreeSet::new();
    labels.insert(function.rva);
    for instruction in &instructions {
        let next = instruction.next_ip();
        match instruction.flow_control() {
            FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch
            | FlowControl::Call => {
                if let Some(target) = direct_target(instruction) {
                    if target >= function.rva && target < end_rva {
                        labels.insert(target);
                    }
                }
                if next < end_rva {
                    labels.insert(next);
                }
            }
            FlowControl::IndirectBranch => {
                if let Some(table) = table_at(instruction.ip()) {
                    labels.extend(table.targets.iter().copied());
                }
            }
            FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception
                if next < end_rva =>
            {
                labels.insert(next);
            }
            _ => {}
        }
    }
    let mut starts = labels.clone();
    for instruction in &instructions {
        if instruction.flow_control() == FlowControl::Next {
            continue;
        }
        let next = instruction.next_ip();
        if next < end_rva {
            starts.insert(next);
        }
    }

    let bounds = Bounds {
        start: function.rva,
        limit: end_rva,
        inferred: function.size_inferred,
    };
    let mut formatter = NasmFormatter::new();
    let mut asm = String::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut incomplete: Vec<Hole> = Vec::new();
    if truncated {
        incomplete.push(Hole {
            at: instructions.last().map_or(end_rva, |last| {
                last.ip()
                    .saturating_add(u64::try_from(last.len()).unwrap_or(0))
            }),
            reason: HoleReason::DecodeStopInvalid,
            insn: instructions.last().map(Instruction::ip),
        });
    }

    for instruction in &instructions {
        let ip = instruction.ip();
        if starts.contains(&ip) {
            blocks.push(Block {
                start: ip,
                end: end_rva,
                insn_count: 0,
                terminator: Terminator {
                    kind: TerminatorKind::Fallthrough,
                    insn: ip,
                    mnemonic: None,
                    target: None,
                },
                branch_cond: None,
                insns: Vec::new(),
                labelled: labels.contains(&ip),
            });
        }
        // 解码顺序即地址顺序：只可能属于最后开的那一块。
        let Some(block) = blocks.last_mut() else {
            continue;
        };
        asm.clear();
        formatter.format(instruction, &mut asm);
        block.insns.push(Insn {
            addr: ip,
            size: u8::try_from(instruction.len()).unwrap_or(u8::MAX),
            text: asm.clone(),
        });
        block.insn_count = block.insn_count.saturating_add(1);
        block.terminator = terminator_of(instruction);
        if block.terminator.kind == TerminatorKind::CondBranch {
            block.branch_cond = block.terminator.mnemonic.clone();
        }
    }
    // 块尾地址 = 下一块首地址；最后一块到函数体末尾（含读不出的尾巴）。
    for index in 0..blocks.len() {
        let end = blocks.get(index + 1).map_or(end_rva, |next| next.start);
        blocks[index].end = end.max(blocks[index].start);
    }
    // 解码在非法指令处停下时，**不要**接管末块的终结符。
    //
    // 曾经的实现无条件把末块改成 `Invalid`，而 `emit_text` 对 `Invalid` 什么都不
    // 打印——截断体的 `return;` / `goto L_x;` / `/* branch outside function */` 与
    // 尾部注释全部消失，伪 C 不再逐字节不变（本 PR 的核心契约）。实测过：同一份
    // 截断夹具，旧实现 2519 字节，坏版本 2472 字节，只差那几行。
    //
    // 截断是**事实位**不是控制流：它记在 `FunctionCfg::truncated` 与
    // `incomplete[]` 的 `decode-stop-invalid` 洞里。`invalid` 这个枚举值由
    // `terminator_of` 在遇到 iced 判定的非法指令时产出，不在这里伪造。

    // ---- 边：块终结指令决定后继（return / trap / invalid 不发边） ----
    for block in &blocks {
        let Some(last) = block.insns.last() else {
            continue;
        };
        let terminator = &block.terminator;
        match terminator.kind {
            TerminatorKind::CondBranch => {
                if let Some(target) = terminator.target {
                    // 命中支：函数内是块到块，函数外是跨函数条件转移（判界偏小的信号）。
                    let external = !bounds.contains(target);
                    edges.push(Edge {
                        from: block.start,
                        to: target,
                        kind: EdgeKind::CondTrue,
                        insn: last.addr,
                        via: EdgeVia::Direct,
                        external,
                        table_index: None,
                        confidence: None,
                    });
                    if external {
                        incomplete.push(Hole {
                            at: last.addr,
                            reason: HoleReason::BranchOutsideBody,
                            insn: Some(last.addr),
                        });
                    }
                }
                // 未跳支：伪 C 里完全隐式（R1）；这里补成显式的一条边。
                let next = last.addr.saturating_add(u64::from(last.size));
                if next < end_rva {
                    edges.push(Edge {
                        from: block.start,
                        to: next,
                        kind: EdgeKind::CondFalse,
                        insn: last.addr,
                        via: EdgeVia::Direct,
                        external: false,
                        table_index: None,
                        confidence: None,
                    });
                } else {
                    incomplete.push(Hole {
                        at: last.addr,
                        reason: HoleReason::FallsThroughEnd,
                        insn: Some(last.addr),
                    });
                }
            }
            TerminatorKind::Jump => match terminator.target {
                Some(target) => edges.push(Edge {
                    from: block.start,
                    to: target,
                    kind: EdgeKind::Jump,
                    insn: last.addr,
                    via: EdgeVia::Direct,
                    external: !bounds.contains(target),
                    table_index: None,
                    confidence: None,
                }),
                // jmp far ptr16:32 一类：EA 形态没有可静态解码的近转移目标。
                // 与 call far 对称地记一个洞，不静默悬空。
                None => incomplete.push(Hole {
                    at: last.addr,
                    reason: HoleReason::JumpTargetUnresolved,
                    insn: Some(last.addr),
                }),
            },
            TerminatorKind::IndirectJump => match table_at(last.addr) {
                Some(table) => {
                    for (index, target) in table.targets.iter().copied().enumerate() {
                        // 这里发**原始**目标地址；块首归一化与 external 判定统一放在
                        // 发边循环之后那一段（见「统一归一化」）。两处都做会让归一化
                        // 有合取关系：单点删掉任何一处都还有另一处兜着，变异逃逸。
                        edges.push(Edge {
                            from: block.start,
                            to: target,
                            kind: EdgeKind::Indirect,
                            insn: last.addr,
                            via: EdgeVia::JumpTable,
                            // 这里发 `false`，让后置归一化统一判定 —— 与块首折叠用同一条
                            // 设计（一个判定点）。注意：这条**没有变异测试**证明它必要
                            // （两枪都绿），它只是让职责单一，不是可证伪的契约约束。
                            external: false,
                            table_index: Some(u32::try_from(index).unwrap_or(u32::MAX)),
                            confidence: Some(table.confidence),
                        });
                    }
                    // 「部分恢复」的判据 = `arms_dropped > 0 || confidence < 100`，两条都可达：
                    //
                    // * 相对表：中段前探越过空洞后把跳过的槽位记进 `arms_dropped`，于是这里
                    //   发出洞 —— 这是本 PR 新增的**真**触发路径（相对表的 `confidence` 恒 100
                    //   是历史文本语义，不变）。
                    // * 绝对表：`arms_dropped` 恒 0（没有中段前探），由 `confidence < 100`
                    //   触发 —— 那是已接受的已知假阳性：分母含收尾 miss，而它会被印进伪 C
                    //   注释，不能改。
                    //
                    // 两条合取仍由 `MUT:decomp-partial-predicate-drops-confidence` 钉住：谓词只判
                    // `arms_dropped > 0` 时，`a_confidence_below_one_hundred_emits_jump_table_partial`
                    // 失败。
                    if table.arms_dropped > 0 || table.confidence < 100 {
                        incomplete.push(Hole {
                            at: last.addr,
                            reason: HoleReason::JumpTablePartial,
                            insn: Some(last.addr),
                        });
                    }
                }
                None => incomplete.push(Hole {
                    at: last.addr,
                    reason: HoleReason::IndirectJumpUnrecovered,
                    insn: Some(last.addr),
                }),
            },
            // 直接调用：块级调用边（R2）——目标可以整条落在函数外。
            TerminatorKind::Call => match terminator.target {
                Some(target) => edges.push(Edge {
                    from: block.start,
                    to: target,
                    kind: EdgeKind::Call,
                    insn: last.addr,
                    via: EdgeVia::Direct,
                    external: !bounds.contains(target),
                    table_index: None,
                    confidence: None,
                }),
                // syscall / call far 一类：没有可直接解码的目标。不静默悬空。
                None => incomplete.push(Hole {
                    at: last.addr,
                    reason: HoleReason::CallTargetUnresolved,
                    insn: Some(last.addr),
                }),
            },
            // 返回 / trap / 无效指令：没有可寻址目标，也不会有后继。
            TerminatorKind::Return | TerminatorKind::Trap | TerminatorKind::Invalid => {}
            // 调用与间接跳转已在各自分支里建过边；顺序边在 match 之后统一补。
            TerminatorKind::Fallthrough | TerminatorKind::IndirectCall => {}
        }
        // 顺序边：块尾如果不终结（fallthrough / 调用返回 / 间接跳转落到表外），
        // 控制流就默认延续到下一条指令。伪 C 里这一半是隐式的——这正是
        // EdgeKind::Fallthrough 存在的理由（契约 §4.3(b)：普通顺延用 fallthrough）。
        //
        // 条件分支不在此列：它的延续边是 `cond-false`，语义更强，上面已经发过。
        // 间接跳转只在跳转表没恢复出来时才顺延——恢复到手臂就不是顺序执行了。
        let indirect_fell_through =
            terminator.kind == TerminatorKind::IndirectJump && table_at(last.addr).is_none();
        let wants_sequential = match terminator.kind {
            TerminatorKind::CondBranch | TerminatorKind::IndirectJump => false,
            kind => kind.is_open_ended(),
        } || indirect_fell_through;
        if wants_sequential {
            let next = last.addr.saturating_add(u64::from(last.size));
            // 顺序边的落点必须是**某个块的首地址**。解码在非法指令处停下时，
            // `last.addr + size` 可能根本不是已解码指令的地址（截断点就在那里），
            // 于是这条边会指向「既没有 node、又没标 external、还落在源块自己的
            // 区间里」的地址——直接违反 docs 里 `to 总是块首地址` 的不变量。
            let is_block_start = blocks.iter().any(|block| block.start == next);
            // `next < end_rva` 是死集项：块首一定 < end_rva（块由已解码指令构成），
            // 所以 `is_block_start` 已蕴含它。两路复核实测删掉它 全部 全绿。
            debug_assert!(!is_block_start || next < end_rva);
            if is_block_start {
                edges.push(Edge {
                    from: block.start,
                    to: next,
                    kind: EdgeKind::Fallthrough,
                    insn: last.addr,
                    via: EdgeVia::Direct,
                    external: false,
                    table_index: None,
                    confidence: None,
                });
            } else if matches!(
                terminator.kind,
                TerminatorKind::Fallthrough
                    | TerminatorKind::IndirectCall
                    | TerminatorKind::IndirectJump
            ) {
                // 落点不是块首（截断点就在那里）：**不发边**，记这个洞。
                //
                // 实测归属（上一版凭想象写的三种归属都是错的）：
                //
                // * `is_block_start`：去掉它 → every_hole_reason_is_produced_with_its_exact_address 红。
                //   MUT:decomp-sequential-ignores-block-start
                // * `next < end_rva`：被 `is_block_start` 蕴含，删掉 全部 全绿 —— 死集项，已删。
                // * 自环的真正守卫是上面 `retain_mut` 里的 `decoded_end` 过滤器。
                //   MUT:decomp-undecoded-tail-folds-to-block-start → a_truncated_body_never_emits_a_self_loop 红。
                //
                // 不为「落在未解码尾巴」单独补 `decode-stop-invalid`：截断本身已在
                // `truncated` 分支于同址记过一条，再推一次就是 `(at, reason)` 完全
                // 相同的重复条目——那是重复声明，不是更多信息。
                incomplete.push(Hole {
                    at: last.addr,
                    reason: HoleReason::FallsThroughEnd,
                    insn: Some(last.addr),
                });
            }
        }
    }

    // 稀疏尾：最后一个块没终结就到头了。洞已经在上面按「块尾地址 == end_rva」
    // 记过（at = 终结指令地址），这里只在它**没有**被记过时补一条，避免同一件事
    // 在 incomplete[] 里出现两个地址不同的条目。
    if let Some(last_block) = blocks.last() {
        let already = incomplete
            .iter()
            .any(|hole| hole.reason == HoleReason::FallsThroughEnd);
        if last_block.terminator.kind.is_open_ended() && !already {
            incomplete.push(Hole {
                at: end_rva,
                reason: HoleReason::FallsThroughEnd,
                insn: None,
            });
        }
    }

    // 异常边（R3）：SEH handler 是函数级事实，不生成假块；挂在入口块上。
    if let Some(handler) = exception_facts.and_then(|facts| facts.handler) {
        edges.push(Edge {
            from: function.rva,
            to: handler,
            kind: EdgeKind::Exception,
            insn: function.rva,
            via: EdgeVia::ExceptionDirectory,
            external: !bounds.contains(handler),
            table_index: None,
            confidence: None,
        });
    }

    // ---- 统一归一化：每条边的 to 必须是块首，否则标 external ----
    //
    // 契约（docs/kotama.cfg.md）：「`to` 总是块首地址，除非 `external: true`」。
    // 之前只有 IndirectJump 与 sequential 两路做了这件事，cond-true / cond-false /
    // call / jump 的目标在**推断函数体边界**下都可能落在某个块的中间指令上或体外，
    // 于是渲染器拿到既没有 node、`external` 又是 false 的悬空边。
    //
    // 放在发边循环之后统一处理，而不是在每个分支里各写一遍：新增发边点时不会漏。
    //
    // **一个必须避开的坑**：截断时 `end_rva` 覆盖到未解码的尾巴，而末块的
    // `[start, end)` 一直延伸到 `end_rva`。若把「落在未解码区间」的目标也折成
    // 块首，就会折回**源块自己**，产出一条 `1000 -> 1000` 的自环假边，渲染成假回边。
    // 所以先算「已解码上界」，落在它之后的目标**不发边**（截断这件事已经由
    // `decode-stop-invalid` 洞声明）。
    let decoded_end = instructions
        .last()
        .map_or(function.rva, |last| last.next_ip());
    let block_starts: BTreeSet<u64> = blocks.iter().map(|block| block.start).collect();
    // 被丢掉的边必须留下一个洞，否则那一块就成了「既无边、也无洞」的悬空块。
    // 这条曾经漏掉 `Jump`：`jmp +0x0d` 的目标落进未解码尾巴时边被删、补洞分支又不覆盖
    // Jump，于是 build_cfg 在**合法输入**上触发 debug_assert panic。
    // 记下被丢边的 **(目标, 指令, kind)**：补洞时要按 kind 选 reason，
    // 否则被丢的 `Call` 边会被标成「跳转目标」——语义是错的。
    // 用集合而不是 Vec：两条边（cond-true / cond-false）可以落到**同一个**未解码地址，
    // 直接 push 会产出两个 `(at, reason, insn)` 完全相同的洞 —— 那正是本文件别处
    // 明令禁止的「重复声明」。`jz +0` + 两个 0xff 就是这种形态。
    let mut dropped: std::collections::BTreeSet<(u64, u64, bool)> = Default::default();
    edges.retain_mut(|edge| {
        if block_starts.contains(&edge.to) {
            return true;
        }
        // 未解码区间（截断掉的尾巴）：目标地址不是任何一条已解码指令的地址。
        if edge.to >= decoded_end && edge.to < end_rva {
            dropped.insert((edge.to, edge.insn, edge.kind == EdgeKind::Call));
            return false;
        }
        match blocks
            .iter()
            .find(|block| block.start <= edge.to && edge.to < block.end)
        {
            // 落在本函数某个块的中段：归到该块首（语义上仍是函数内转移）。
            Some(block) => {
                edge.to = block.start;
                true
            }
            // 不在任何块里：函数外（尾调用 / 跨函数条件转移 / 表项指向别处）。
            None => {
                edge.external = true;
                true
            }
        }
    });
    for (at, insn, is_call) in dropped {
        // 目标（call 的被调地址 / jump 的落点）落在未解码尾巴 ⇒ 那个地址不可寻址。
        // reason 按**边的来源**分流：call 边记 call-target-unresolved，其余（jump /
        // 条件分支 / 间接跳转手臂）记 jump-target-unresolved。
        let reason = if is_call {
            HoleReason::CallTargetUnresolved
        } else {
            HoleReason::JumpTargetUnresolved
        };
        incomplete.push(Hole {
            at,
            reason,
            insn: Some(insn),
        });
    }
    // 归一化可能把多条边折到同一个目标（同块内的两个手臂），去重保持确定性。
    // 生产调用点（此前这个谓词只有单元测试、零调用者，等于「写了不用的法律」）：
    // 除 return / trap / invalid 外，每个终结符都必须有出边或一个洞。
    // 这是构建期自检，不是测试断言——越早炸越好。
    debug_assert!(
        blocks.iter().all(|block| {
            if !block.terminator.kind.requires_successor() {
                return true;
            }
            edges.iter().any(|edge| edge.from == block.start)
                || incomplete.iter().any(|hole| {
                    hole.insn == Some(block.terminator.insn)
                        || hole.at == block.start
                        || hole.at == block.end
                })
        }),
        "every non-terminal block must carry an out-edge or a hole"
    );
    cfg::sort_and_dedup_edges(&mut edges);

    // 洞序与边序用同一条论证：契约的排序键是**契约短名**，不是枚举判别值。
    // 消费者在 JSON 里看到的是 `"falls-through-end"` / `"indirect-jump-unrecovered"`，
    // 按判别值排会让同址两条洞的次序与文档写的字典序相反（3277 份真 CFG 里 4 份可观测）。
    incomplete.sort_by_key(|hole| (hole.at, hole.reason.short()));
    Some(FunctionCfg {
        uri,
        rva: function.rva,
        name: function.name.clone(),
        evidence,
        bounds,
        blocks,
        edges,
        tables: tables
            .iter()
            .map(|table| Table {
                at: table.at,
                base: table.base,
                targets: table.targets.clone(),
                confidence: table.confidence,
                arms_dropped: table.arms_dropped,
            })
            .collect(),
        incomplete,
        exception: exception_facts,
        truncated,
        unreadable: false,
    })
}

/// 发射一个函数的伪 C 文本；只吃 FunctionCfg，不再碰解码器。
///
/// 契约：对同一份 `FunctionCfg`，输出与拆分前实现**逐字节相同**——标签行、空行、
/// 注释形态、`goto` 文本、尾注与截断头全部不变。金样断言钉住这一点：
/// `tests/golden/` 里的四份 `-O2` 车道全文 + `truncated_body.txt` 的截断体。
///
/// **范围**：这是「给定 CFG」的性质。跳转表中段前探会让部分车道的 CFG 多出手臂，
/// 那些车道端到端的伪 C 因此会变——有意为之，允许列表在
/// `tests/golden/arm_manifest.txt`，契约条文见 `docs/kotama.cfg.md`「零漂移门」。
/// 金样覆盖的四条 `-O2` 车道不在漂移面内。
#[must_use]
pub fn emit_text(cfg: &FunctionCfg) -> FunctionText {
    let name = cfg
        .name
        .clone()
        .unwrap_or_else(|| format!("sub_{:x}", cfg.rva));
    let mut out = String::with_capacity(1024);
    if cfg.unreadable {
        let _ = writeln!(out, "/* {} name={name} */", cfg.uri);
        let _ = writeln!(out, "void {name}(void)");
        let _ = writeln!(out, "{{");
        write_seh(&mut out, cfg.exception.as_ref());
        let _ = writeln!(out, "    /* ERROR: unreadable body at {:x} */", cfg.rva);
        let _ = writeln!(out, "}}");
        return FunctionText {
            uri: cfg.uri.clone(),
            text: out,
        };
    }

    let body_hint = if cfg.truncated {
        "  /* truncated at invalid instruction */"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "/* {} name={name} evidence=[{}] */",
        cfg.uri,
        cfg.evidence.join(",")
    );
    let _ = writeln!(out, "void {name}(void){body_hint}");
    let _ = writeln!(out, "{{");
    write_seh(&mut out, cfg.exception.as_ref());

    let mut first = true;
    for block in &cfg.blocks {
        // 空行与标签只属于「历史标签集合」的成员；真基本块边界可能比标签集更细
        // （间接跳转之后），那些块不打断文本流——这是文本逐字节不变的前提。
        if block.labelled {
            if !first {
                out.push('\n');
            }
            first = false;
            let _ = writeln!(out, "L_{:x}:", block.start);
        }
        for insn in &block.insns {
            let _ = writeln!(out, "    /* {:x}: {} */ ;", insn.addr, insn.text);
        }
        let terminator = &block.terminator;
        match terminator.kind {
            TerminatorKind::Return => {
                let _ = writeln!(out, "    return;");
            }
            TerminatorKind::CondBranch => {
                if let Some(target) = terminator.target {
                    if cfg.bounds.contains(target) {
                        let _ = writeln!(out, "    goto L_{target:x};");
                    } else {
                        let _ = writeln!(out, "    /* branch outside function -> {target:x} */");
                    }
                }
            }
            TerminatorKind::Jump => {
                if let Some(target) = terminator.target {
                    if cfg.bounds.contains(target) {
                        let _ = writeln!(out, "    goto L_{target:x};");
                    } else {
                        let _ = writeln!(out, "    /* tail jump -> {target:x} */");
                    }
                } else {
                    let _ = writeln!(out, "    /* indirect jump */");
                }
            }
            TerminatorKind::IndirectJump => match cfg::table_of(cfg, terminator.insn) {
                Some(table) => {
                    // 多路后继：C 里一行 goto 表达不了，逐行列出并标注置信度。
                    let _ = writeln!(
                        out,
                        "    /* switch via jump table {:x} (confidence {}%, {} targets) */",
                        table.base,
                        table.confidence,
                        table.targets.len()
                    );
                    for target in &table.targets {
                        let _ = writeln!(out, "    goto L_{target:x}; /* switch arm */");
                    }
                }
                None => {
                    let _ = writeln!(out, "    /* indirect jump: table not recovered */");
                }
            },
            TerminatorKind::Call
            | TerminatorKind::IndirectCall
            | TerminatorKind::Trap
            | TerminatorKind::Invalid
            | TerminatorKind::Fallthrough => {}
        }
    }
    // 稀疏尾：块没终结就到头了。
    //
    // 条件必须与拆分前**逐字**等价。旧实现判的是「最后一条指令不是
    // Return / UnconditionalBranch / Interrupt / Exception」——注意它把
    // 普通指令（`Next`）也算进「没终结」，所以以 `nop` 之类收尾的块同样打印这句。
    // 这里用同一组排除，而不是复用 `is_open_ended()`：后者回答的是「是否会落到
    // 下一条指令」，与「旧实现在这里打不打印」不是同一个问题（`Jump` 就不在其中，
    // 而旧实现也不打印；`Fallthrough` 两者一致）。
    if cfg.blocks.last().is_some_and(|block| {
        !matches!(
            block.terminator.kind,
            TerminatorKind::Return
                | TerminatorKind::Jump
                | TerminatorKind::Trap
                | TerminatorKind::Invalid
        )
    }) {
        let _ = writeln!(out, "    /* falls through end of discovered body */");
    }
    let _ = writeln!(out, "}}");
    FunctionText {
        uri: cfg.uri.clone(),
        text: out,
    }
}

/// 把一条解码出来的指令映射成终结符（正反映射照拆分前的发射循环）。
fn terminator_of(instruction: &Instruction) -> Terminator {
    let mut formatter = NasmFormatter::new();
    let mut mnemonic = String::new();
    formatter.format_mnemonic(instruction, &mut mnemonic);
    let kind = match instruction.flow_control() {
        FlowControl::ConditionalBranch => TerminatorKind::CondBranch,
        FlowControl::UnconditionalBranch => TerminatorKind::Jump,
        FlowControl::IndirectBranch => TerminatorKind::IndirectJump,
        FlowControl::Call => TerminatorKind::Call,
        FlowControl::IndirectCall => TerminatorKind::IndirectCall,
        FlowControl::Return => TerminatorKind::Return,
        FlowControl::Interrupt => TerminatorKind::Trap,
        // iced 的 `Exception` 是 UD0/UD1/UD2 这一族：架构定义了「在这里断掉」，
        // 不是解码器读不懂。它既不是普通 trap 也不是返回，故单独记 `invalid`。
        // （真正的解码截断是另一件事：那是 `truncated` 位 + decode-stop-invalid 洞。）
        FlowControl::Exception => TerminatorKind::Invalid,
        FlowControl::Next | FlowControl::XbeginXabortXend => TerminatorKind::Fallthrough,
    };
    Terminator {
        kind,
        insn: instruction.ip(),
        mnemonic: Some(mnemonic),
        target: direct_target(instruction),
    }
}

fn decompile_impl(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
    body_limit: Option<u64>,
    exceptions: &[ExceptionFunction],
) -> FunctionText {
    match build_cfg(space, module_id, arch, function, body_limit, exceptions) {
        Some(cfg) => emit_text(&cfg),
        None => lifter_listing(space, module_id, arch, function),
    }
}

/// 发射确定性的 SEH sidecar；handler 仍是 RVA，不伪造函数内 goto。
///
/// 吃的是结构化的 [ExceptionFacts]（不是 `kotama_image` 的目录类型），
/// 所以文本与 CFG 的 `exception` 段必然同源。
fn write_seh(out: &mut String, exception: Option<&ExceptionFacts>) {
    let Some(exception) = exception else { return };
    let _ = writeln!(
        out,
        "    /* seh: runtime=[0x{:x},0x{:x}) unwind=0x{:x} */",
        exception.begin, exception.end, exception.unwind_info
    );
    if let Some(unwind) = exception.unwind {
        let _ = writeln!(
            out,
            "    /* seh: unwind version={} flags=0x{:02x} prolog={} codes={} frame={}:{} */",
            unwind.version,
            unwind.flags,
            unwind.prolog_size,
            unwind.unwind_code_count,
            unwind.frame_register,
            unwind.frame_offset
        );
        if let Some(handler) = exception.handler {
            let _ = writeln!(out, "    /* seh: handler=0x{handler:x} (external RVA) */");
        }
        if let Some(chained) = unwind.chained {
            let _ = writeln!(
                out,
                "    /* seh: chained runtime=[0x{:x},0x{:x}) unwind=0x{:x} */",
                chained.begin, chained.end, chained.unwind_info
            );
        }
    } else if exception.unwind_info != 0 {
        let _ = writeln!(out, "    /* seh: unwind metadata unavailable */");
    }
}

/// 读取函数体：优先整段；跨节时截到所在节尾，且永不越过声明/推断上界。
fn read_body<'a>(
    space: &'a dyn AddressSpace,
    function: &FunctionEntry,
    body_limit: Option<u64>,
) -> Option<&'a [u8]> {
    // 精确边界优先；推断边界才看调用方给的上界。
    let size = match (function.size_inferred, body_limit) {
        (true, Some(limit)) if limit > function.rva => limit - function.rva,
        _ => function.size,
    };
    let whole = usize::try_from(size).unwrap_or(usize::MAX);
    if let Some(bytes) = space.read(function.rva, whole) {
        return Some(bytes);
    }
    let limit = space
        .segment_at(function.rva)?
        .end()
        .saturating_sub(function.rva);
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if whole <= limit {
        return None;
    }
    // 精确边界和 body_limit 都是硬上界；段更长也绝不能多读。
    space.read(function.rva, whole.min(limit))
}

/// 直接 rel 转移目标；间接返回 `None`。
fn direct_target(instruction: &Instruction) -> Option<u64> {
    use iced_x86::OpKind;
    match instruction.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(instruction.near_branch_target())
        }
        _ => None,
    }
}

/// 便捷断言用：mnemonic 是否为 call（测试里核对 goto/return 计数）。
#[allow(dead_code)]
fn is_call(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Call
}

/// A function on an architecture the x86 decompiler does not serve: the
/// lifted instructions as a listing, with the same URI and name header the
/// pseudo-C output carries, so a consumer can tell what it is looking at.
///
/// This is not a decompilation and does not pretend to be one. The lifter has
/// already resolved control flow; the listing is that structure, one
/// instruction per line, and the first line says it is a listing.
fn lifter_listing(
    space: &dyn AddressSpace,
    module_id: ModuleId,
    arch: Arch,
    function: &FunctionEntry,
) -> FunctionText {
    let key = FuncKey::new(module_id, function.rva);
    let uri = key.to_string();
    let fallback_name = format!("sub_{:x}", function.rva);
    let name = function.name.as_deref().unwrap_or(&fallback_name);
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "/* kotama://{module_id}/{:x} name={name} */",
        function.rva
    );
    let _ = writeln!(
        out,
        "/* {}: instruction listing; no decompiler for this architecture */",
        arch.short()
    );
    let Some(bytes) = read_body(space, function, None) else {
        let _ = writeln!(out, "/* ERROR: unreadable body at {:x} */", function.rva);
        return FunctionText { uri, text: out };
    };
    let instructions: Vec<(u64, u8, String)> = match arch {
        a if a.is_aarch64() => kotama_lift_a64::lift(bytes, function.rva)
            .0
            .into_iter()
            .map(|i| (i.address, 4, i.text))
            .collect(),
        a if a.is_riscv64() => kotama_lift_riscv::lift(bytes, function.rva)
            .into_iter()
            .map(|i| (i.address, i.width, i.text))
            .collect(),
        a if a.is_riscv32() => {
            kotama_lift_riscv::lift_with(bytes, function.rva, kotama_lift_riscv::Xlen::Rv32)
                .into_iter()
                .map(|i| (i.address, i.width, i.text))
                .collect()
        }
        a if a.is_arm32() => {
            let mode = if function.rva & 1 == 1 {
                kotama_lift_arm::Mode::Thumb
            } else {
                kotama_lift_arm::Mode::Arm
            };
            kotama_lift_arm::lift(bytes, function.rva & !1, mode)
                .into_iter()
                .map(|i| (i.address, u8::try_from(i.width).unwrap_or(u8::MAX), i.text))
                .collect()
        }
        _ => Vec::new(),
    };
    if instructions.is_empty() {
        let _ = writeln!(out, "/* no lifter for {}; nothing to list */", arch.short());
    }
    for (address, width, text) in &instructions {
        let _ = writeln!(out, "  {address:#x}  {text}");
        let _ = width;
    }
    FunctionText { uri, text: out }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotama_image::LoadedModule;

    fn fixture(rel: &str) -> Option<std::path::PathBuf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated")
            .join(rel);
        if path.exists() {
            Some(path)
        } else if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
            panic!(
                "required fixture missing: {}; run tools/build_fixtures.py",
                path.display()
            );
        } else {
            None
        }
    }

    #[test]
    fn emits_blocks_gotos_and_returns_with_anchors() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        // 注意：`dense`/`sparse` 是 static，-O2 下会被内联进 main——所以锚定 main，
        // 跳转表结构会以内联形态出现在 main 的 CFG 里。
        let dense = functions
            .iter()
            .find(|f| f.name.as_deref() == Some("main"))
            .unwrap();
        let space = module.address_space();
        let id = module.module_id();
        let text = decompile_function(&space, id, module.arch, dense).text;
        // 稠密 switch 应该有多个基本块标签与跳转。
        assert!(text.contains("L_"));
        assert!(text.contains("goto L_"));
        assert!(text.contains("return;"));
        // 地址锚：注释里至少出现函数首地址。
        assert!(text.contains(&format!("{:x}:", dense.rva)));
    }

    #[test]
    fn emits_switch_arms_for_a_recovered_jump_table() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|f| f.name.as_deref() == Some("main"))
            .unwrap();
        let space = module.address_space();
        let text = decompile_function(&space, module.module_id(), module.arch, main).text;
        // 稠密 switch 的 10 个分支必须都出现在伪 C 里。
        assert!(
            text.contains("switch via jump table"),
            "expected a recovered jump table in:\n{text}"
        );
        let arms = text.matches("switch arm").count();
        assert_eq!(arms, 10, "fixture has 10 cases, got {arms} arms");
        // 每个 arm 目标都得有对应标签，否则 CFG 是断的。
        for line in text.lines().filter(|l| l.contains("switch arm")) {
            let label = line
                .split("goto L_")
                .nth(1)
                .and_then(|rest| rest.split(';').next())
                .expect("arm line carries a label");
            assert!(
                text.contains(&format!("L_{label}:")),
                "arm target L_{label} has no block"
            );
        }
    }

    struct StaticSpace {
        segment: kotama::Segment,
        bytes: Vec<u8>,
    }

    impl AddressSpace for StaticSpace {
        fn segments(&self) -> &[kotama::Segment] {
            std::slice::from_ref(&self.segment)
        }

        fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
            if !self.segment.contains(rva, len) {
                return None;
            }
            let offset = usize::try_from(rva.checked_sub(self.segment.rva)?).ok()?;
            self.bytes.get(offset..offset.checked_add(len)?)
        }
    }

    /// 合成一份「相对偏移表」函数体：`lea` → `movsxd` → `add` → `jmp <reg>`，表在 `0x2000`。
    ///
    /// ```text
    /// 0x1000  48 8d 05 f9 0f 00 00   lea rax,[rip+0xff9]   ; 基址 = 0x2000
    /// 0x1007  48 63 0c 90            movsxd rcx,[rax+rdx*4]
    /// 0x100b  48 01 c1               add rcx,rax
    /// 0x100e  ff e1                  jmp rcx
    /// 0x1010  c3                     ret
    /// 0x1011  c3                     ret
    /// 0x1012  c3                     ret
    /// ```
    ///
    /// 函数体 = `[0x1000, 0x1013)`；表项是「目标 − 0x2000」的 `i32` 小端。表与代码在
    /// 同一个节里（`segment_at(0x2000)` 因此可用），节开到 `0x2010` 以容下 4 项。
    fn relative_table_space(entries: &[i32]) -> StaticSpace {
        let mut bytes = vec![0u8; 0x1010];
        bytes[0..7].copy_from_slice(&[0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00]);
        bytes[7..11].copy_from_slice(&[0x48, 0x63, 0x0c, 0x90]);
        bytes[11..14].copy_from_slice(&[0x48, 0x01, 0xc1]);
        bytes[14..16].copy_from_slice(&[0xff, 0xe1]);
        bytes[0x10..0x13].fill(0xc3);
        for (index, entry) in entries.iter().enumerate() {
            let at = 0x1000 + index * 4;
            bytes[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
        StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 0x1010,
                perms: kotama::Perms {
                    read: true,
                    write: true,
                    execute: true,
                },
            },
            bytes,
        }
    }

    /// 相对表的**中段空洞**：前探越过空洞继续收手（走生产路径 `recover`，窗口 = 8）。
    ///
    /// 表 = `[0x1010, 0x1011, 0x2000(越界), 0x1012]`：第三项解出来落在函数体外，第四项
    /// 又回到体内 —— 这是空洞，不是表尾。开前探后三条手臂全在、`arms_dropped = 1`，
    /// 并在 `jmp` 处发 `jump-table-partial`（判据 = `arms_dropped > 0 || confidence < 100`）。
    ///
    /// MUT:jump-table-relative-gap-lookahead — 把 `RELATIVE_GAP_LOOKAHEAD` 改成 0（关掉
    /// 前探）：手臂只剩两条、`arms_dropped` 回到 0，本测试与漂移清单钉同时失败。
    /// MUT:jump-table-relative-dropped-always-zero — 把 `arms_dropped` 写回常量 0：
    /// 本测试的 `arms_dropped` 断言与洞向量断言失败。
    #[test]
    fn a_relative_table_recovers_past_a_mid_gap() {
        let space = relative_table_space(&[-0xff0, -0xfef, 0x0, -0xfee]);
        let function = FunctionEntry {
            rva: 0x1000,
            size: 0x13,
            size_inferred: false,
            name: Some("gap_switch".into()),
            evidence: std::collections::BTreeSet::new(),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x5a; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .expect("x86 has a graph");
        assert_eq!(cfg.tables.len(), 1, "exactly one relative table");
        let table = &cfg.tables[0];
        assert_eq!(table.at, 0x100e);
        assert_eq!(table.base, 0x2000);
        assert_eq!(
            table.targets,
            vec![0x1010, 0x1011, 0x1012],
            "the gap must not swallow the arms behind it"
        );
        assert_eq!(
            table.confidence, 100,
            "relative tables keep the historical 100"
        );
        assert_eq!(
            table.arms_dropped, 1,
            "one slot between the arms is undecodable"
        );
        // 精确向量：这个函数上只有这一条洞。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![(0x100e, HoleReason::JumpTablePartial)],
            "a dropped arm must be declared, and it is the only hole here"
        );
        let text = emit_text(&cfg).text;
        assert_eq!(
            text.matches("switch arm").count(),
            3,
            "all three arms must reach the pseudo C:\n{text}"
        );
        assert!(
            text.contains("L_1012:"),
            "the recovered arm behind the gap must get a label:\n{text}"
        );
    }

    /// 前探窗口的边界，以及「表尾不计入丢弃」。用测试缝直接探表，不起整个 CFG。
    ///
    /// 表 = `[hit, miss, miss, hit]`：窗口 1 看不到第二个 miss 后面的手臂（仍按表尾
    /// 收尾），窗口 2 才把它算成中段空洞（丢 2 槽）。干净表尾（后面全是表外数据）
    /// 即使前探开着也不记 `arms_dropped`。
    ///
    /// MUT:jump-table-relative-tail-counted-as-dropped — 在「没重新命中」的分支也
    /// `dropped += probe`：干净表尾那条断言失败。
    #[test]
    fn the_lookahead_window_bounds_a_gap_and_never_counts_the_tail() {
        // [0x1010, 0x3000, 0x3001, 0x1012]：两个槽位的空洞。
        let space = relative_table_space(&[-0xff0, 0x1000, 0x1001, -0xfee]);
        assert_eq!(
            crate::jump_table::probe_relative_for_test(&space, 0x100e, 0x2000, 0x1000, 0x1013, 1),
            None,
            "a one-slot window cannot see past a two-slot gap"
        );
        let table =
            crate::jump_table::probe_relative_for_test(&space, 0x100e, 0x2000, 0x1000, 0x1013, 2)
                .expect("a two-slot gap closes at window 2");
        assert_eq!(table.targets, vec![0x1010, 0x1012]);
        assert_eq!(table.arms_dropped, 2, "both gap slots are dropped arms");
        // 干净表尾：[0x1010, 0x1011, 0x3000, 0x3001] —— 后面两项都在表外。
        let space = relative_table_space(&[-0xff0, -0xfef, 0x1000, 0x1001]);
        let table =
            crate::jump_table::probe_relative_for_test(&space, 0x100e, 0x2000, 0x1000, 0x1013, 8)
                .expect("two hits make a table");
        assert_eq!(table.targets, vec![0x1010, 0x1011]);
        assert_eq!(
            table.arms_dropped, 0,
            "data after the table is a table end, not a dropped arm"
        );
    }

    /// 前探**不越过第一项**：一个命中都没有时仍判「这不是表」。
    ///
    /// 表项 = `[表外, 0x1011, 0x1012]`。若前探在 `hit == 0` 时也启动，就会把任意
    /// rodata 认成一张两条手臂的表 —— 那正是「保守，宁可漏也不乱认」要挡的形态。
    ///
    /// MUT:jump-table-relative-lookahead-before-first-hit — 删掉 `if hit == 0 { break }`
    /// 这条守卫：本测试从 `None` 变成 `Some`，失败。
    #[test]
    fn a_relative_table_whose_first_entry_misses_is_still_not_a_table() {
        let space = relative_table_space(&[0x1000, -0xfef, -0xfee]);
        assert_eq!(
            crate::jump_table::probe_relative_for_test(&space, 0x100e, 0x2000, 0x1000, 0x1013, 8),
            None,
            "no first hit, no table -- even with the lookahead armed"
        );
    }

    #[test]
    fn seh_sidecar_emits_runtime_unwind_handler_and_chain() {
        use kotama_image::{RuntimeFunction, UnwindInfo};

        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 1,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes: vec![0xc3],
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 1,
            size_inferred: false,
            name: Some("seh_main".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Pdata]),
        };
        let exception = ExceptionFunction {
            runtime: RuntimeFunction {
                begin_rva: 0x1000,
                end_rva: 0x1001,
                unwind_info_rva: 0x2000,
            },
            unwind: Some(UnwindInfo {
                version: 1,
                flags: 1,
                prolog_size: 4,
                unwind_code_count: 1,
                frame_register: 5,
                frame_offset: 1,
                handler_rva: Some(0x1040),
                chained: Some(RuntimeFunction {
                    begin_rva: 0x1040,
                    end_rva: 0x1060,
                    unwind_info_rva: 0,
                }),
            }),
        };
        let id = ModuleId::from_bytes([0; 32]);
        let exceptions = [exception];
        let first = decompile_function_bounded_with_exceptions(
            &space,
            id,
            Arch::X86_64,
            &function,
            None,
            &exceptions,
        )
        .text;
        assert!(first.contains("seh: runtime=[0x1000,0x1001) unwind=0x2000"));
        assert!(first.contains("prolog=4 codes=1 frame=5:1"));
        assert!(first.contains("handler=0x1040 (external RVA)"));
        assert!(first.contains("chained runtime=[0x1040,0x1060) unwind=0x0"));
        assert!(!first.contains("goto L_1040"));
        let second = decompile_function_bounded_with_exceptions(
            &space,
            id,
            Arch::X86_64,
            &function,
            None,
            &exceptions,
        )
        .text;
        assert_eq!(first, second);
    }

    #[test]
    fn exact_body_never_requests_beyond_declared_end() {
        struct SpySpace {
            segment: kotama::Segment,
            max_requested: std::cell::Cell<usize>,
        }
        impl AddressSpace for SpySpace {
            fn segments(&self) -> &[kotama::Segment] {
                std::slice::from_ref(&self.segment)
            }

            fn read(&self, _rva: u64, len: usize) -> Option<&[u8]> {
                self.max_requested.set(self.max_requested.get().max(len));
                None
            }
        }

        let space = SpySpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 0x100,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            max_requested: std::cell::Cell::new(0),
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 8,
            size_inferred: false,
            name: None,
            evidence: std::collections::BTreeSet::new(),
        };
        let text = decompile_function_bounded(
            &space,
            ModuleId::from_bytes([0; 32]),
            Arch::X86_64,
            &function,
            None,
        )
        .text;
        assert!(text.contains("unreadable body"));
        assert_eq!(space.max_requested.get(), 8);
    }

    #[test]
    fn real_pe64_seh_facts_reach_decompiler_sidecar() {
        let Some(path) = fixture("x86_64-windows-gnu/-O2/loops.exe") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let exceptions = kotama_scan::exception_functions(&module);
        let function = functions
            .iter()
            .find(|function| {
                exceptions.iter().any(|exception| {
                    u64::from(exception.runtime.begin_rva) == function.rva
                        && exception.unwind.is_some()
                })
            })
            .expect("a pdata function with xdata");
        let text = decompile_function_bounded_with_exceptions(
            &module.address_space(),
            module.module_id(),
            module.arch,
            function,
            None,
            &exceptions,
        )
        .text;
        assert!(text.contains("seh: runtime=["));
        assert!(text.contains("seh: unwind version="));
    }

    /// **逐字节不变（金样钉，真对照）**：伪 C 文本必须与**拆分前（HEAD）的实现**
    /// 对同一夹具的产出完全相同。
    ///
    /// 金样文件 `tests/golden/*.txt` 是用 HEAD 的 `decompile_function_bounded`
    /// 跑出来的原文，`include_str!` 内嵌——不是「再发一次比一次」那种自洽断言。
    /// 它们覆盖 `labels` 与 `starts` 的真实分岔点：
    ///
    /// * `loops` 有 `jmp reg`（间接跳转），HEAD 不在此切块 ⇒ 少了 `starts` 那份
    ///   切分就会丢掉 `/* indirect jump: table not recovered */` 之后的行；
    /// * `switch` 有 10 条 `switch arm`，稠密跳转表手臂必须逐条对上；
    /// * `indirect` / `libexports` 覆盖间接调用与导出函数形态。
    ///
    /// 夹具变了就重取金样，不要改断言。
    #[test]
    fn pseudo_c_text_is_byte_identical_to_the_pre_split_output() {
        for (lane, golden) in [
            (
                "x86_64-linux-gnu/-O2/loops",
                include_str!("../tests/golden/x86_64-linux-gnu_-O2_loops.txt"),
            ),
            (
                "x86_64-linux-gnu/-O2/switch",
                include_str!("../tests/golden/x86_64-linux-gnu_-O2_switch.txt"),
            ),
            (
                "x86_64-linux-gnu/-O2/indirect",
                include_str!("../tests/golden/x86_64-linux-gnu_-O2_indirect.txt"),
            ),
            (
                "x86_64-linux-gnu/-O2/libexports.so",
                include_str!("../tests/golden/x86_64-linux-gnu_-O2_libexports.txt"),
            ),
        ] {
            let Some(path) = fixture(lane) else {
                eprintln!("skip: fixtures not built");
                return;
            };
            let module = LoadedModule::parse(&std::fs::read(&path).unwrap()).unwrap();
            let functions = kotama_scan::discover(&module);
            // 金样按 `main` 取；共享库夹具没有 `main`，取第一个导出函数。
            let target = functions
                .iter()
                .find(|entry| entry.name.as_deref() == Some("main"))
                .unwrap_or_else(|| functions.first().expect("a function"));
            let limit = functions
                .iter()
                .find(|entry| entry.rva > target.rva)
                .map(|entry| entry.rva);
            let text = decompile_function_bounded(
                &module.address_space(),
                module.module_id(),
                module.arch,
                target,
                limit,
            )
            .text;
            assert_eq!(
                text, golden,
                "{lane}: pseudo-C drifted from the pre-split golden"
            );
        }
    }

    /// 含**间接跳转**的合成夹具：`labels` 与 `starts` 在这里真正分岔。
    ///
    /// 回归钉：把 `starts` 退回成 `labels.clone()`（= 不按真块边界切），文本会丢掉
    /// 表未恢复的间接跳转之后那几行，本测试对 `jmp rax` 后的 `nop` 断言失败。
    #[test]
    fn an_indirect_jump_keeps_the_historical_label_set() {
        // mov eax,0; jmp rax; nop; nop; ret
        let bytes = vec![0xb8, 0x00, 0x00, 0x00, 0x00, 0xff, 0xe0, 0x90, 0x90, 0xc3];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x3000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x3000,
            size: 10,
            size_inferred: false,
            name: Some("switcher".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x77; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        let text = emit_text(&cfg).text;
        // 伪 C 里必须有那句「表没恢复」的注释——它属于历史标签集合那一块。
        assert!(
            text.contains("/* indirect jump: table not recovered */"),
            "the un-recovered indirect jump comment must survive:\n{text}"
        );
        // 间接跳转之后的两条 nop 与 ret 仍然在文本里（真块边界切分不得漏行）。
        assert!(text.contains("3007: nop"), "{text}");
        assert!(text.contains("3009: ret"), "{text}");
        // 图里间接跳转是块尾：3007 是**独立块**（旧实现不会在这里切块）。
        let after = cfg
            .block(0x3007)
            .expect("a block right after the indirect jump");
        assert_eq!(after.start, 0x3007);
        // 这条间接跳转没恢复出跳转表，所以它必须有顺序边或一个洞——不许悬空。
        let out_edges = cfg.edges.iter().filter(|e| e.from == 0x3005).count();
        let holes = cfg
            .incomplete
            .iter()
            .filter(|h| h.insn == Some(0x3005))
            .count();
        assert!(
            out_edges > 0 || holes > 0,
            "an unresolved indirect jump must have an out-edge or a hole"
        );
        // 而文本里**没有**为它打标签（历史集合不含 0x3007）——这正是两组集合分开的证明。
        assert!(
            !text.contains("L_3007:"),
            "the historical label set must not gain a label after an indirect jump:\n{text}"
        );
    }
    /// **R1 的行为钉**：条件分支必须成对给出 cond-true 与 cond-false。
    ///
    /// 伪 C 里 jcc 只有一句 `goto L_xxx;`，未跳支完全靠块在文本里的先后顺序——
    /// 从文本反解析就会静默丢掉一半边。这条测试证明结构里两支都在。
    #[test]
    fn a_conditional_branch_yields_both_edges() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|entry| entry.name.as_deref() == Some("main"))
            .unwrap();
        let cfg = build_cfg(
            &module.address_space(),
            module.module_id(),
            module.arch,
            main,
            None,
            &[],
        )
        .unwrap();

        let mut sites = 0usize;
        for block in &cfg.blocks {
            if block.terminator.kind != TerminatorKind::CondBranch {
                continue;
            }
            sites += 1;
            let terminator = block.terminator.insn;
            let taken = cfg.successors(block.start, EdgeKind::CondTrue);
            let not_taken = cfg.successors(block.start, EdgeKind::CondFalse);
            assert_eq!(taken.len(), 1, "cond-true at {terminator:x}");
            assert_eq!(not_taken.len(), 1, "cond-false at {terminator:x}");
            assert_eq!(
                taken[0],
                block
                    .terminator
                    .target
                    .expect("a direct conditional target"),
                "cond-true must be the branch target at {terminator:x}"
            );
            // 未跳支 = 条件指令之后的那条指令：这才是文本里隐式丢掉的那一半。
            assert_eq!(
                not_taken[0],
                block.insns.last().unwrap().addr + u64::from(block.insns.last().unwrap().size),
                "cond-false must be the fall-through instruction at {terminator:x}"
            );
            // 两条边的锚点都是同一条条件指令。
            for edge in cfg
                .edges
                .iter()
                .filter(|edge| edge.from == block.start && edge.kind == EdgeKind::CondFalse)
            {
                assert_eq!(edge.insn, terminator, "cond-false anchor");
            }
        }
        assert!(sites > 0, "fixture has a conditional branch");
    }

    /// **R2 的行为钉**：块级调用边存在，且目标落在函数外时带 `external`。
    #[test]
    fn a_direct_call_yields_a_block_level_call_edge() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|entry| entry.name.as_deref() == Some("main"))
            .unwrap();
        let cfg = build_cfg(
            &module.address_space(),
            module.module_id(),
            module.arch,
            main,
            None,
            &[],
        )
        .unwrap();
        let calls: Vec<&Edge> = cfg
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Call)
            .collect();
        assert!(!calls.is_empty(), "main calls out; expected a call edge");
        for call in &calls {
            assert_eq!(call.via, EdgeVia::Direct);
            assert!(
                !cfg.bounds.contains(call.to),
                "a call target outside the body must be reported"
            );
            assert!(call.external, "out-of-body call must be external");
        }
    }

    /// **R3 的行为钉**：SEH handler 发成 exception 边，而不是伪造一个函数内块。
    #[test]
    fn a_seh_handler_yields_an_exception_edge_not_a_block() {
        use kotama_image::{RuntimeFunction, UnwindInfo};

        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 1,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes: vec![0xc3],
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 1,
            size_inferred: false,
            name: Some("seh_main".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Pdata]),
        };
        let exceptions = [ExceptionFunction {
            runtime: RuntimeFunction {
                begin_rva: 0x1000,
                end_rva: 0x1001,
                unwind_info_rva: 0x2000,
            },
            unwind: Some(UnwindInfo {
                version: 1,
                flags: 1,
                prolog_size: 4,
                unwind_code_count: 1,
                frame_register: 5,
                frame_offset: 1,
                handler_rva: Some(0x1040),
                chained: None,
            }),
        }];
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0; 32]),
            Arch::X86_64,
            &function,
            None,
            &exceptions,
        )
        .unwrap();
        let exception = cfg
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::Exception)
            .expect("a handler produces an exception edge");
        assert_eq!(exception.to, 0x1040);
        assert_eq!(exception.via, EdgeVia::ExceptionDirectory);
        assert!(exception.external);
        // 不伪造块：handler 地址不在 blocks 里。
        assert!(
            cfg.block(0x1040).is_none(),
            "handler must not become a block"
        );
        // 文本也不伪造函数内 goto（与拆分前一致）。
        let text = emit_text(&cfg).text;
        assert!(!text.contains("goto L_1040"), "{text}");
        assert!(
            text.contains("seh: handler=0x1040 (external RVA)"),
            "{text}"
        );
    }

    /// 结构本身是确定性的：两次构造逐字段相同（边的排序键由 cfg 模块统一）。
    #[test]
    fn the_graph_itself_is_deterministic() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|entry| entry.name.as_deref() == Some("main"))
            .unwrap();
        let build = || {
            build_cfg(
                &module.address_space(),
                module.module_id(),
                module.arch,
                main,
                None,
                &[],
            )
            .unwrap()
        };
        assert!(build() == build());
    }

    /// **S1 的行为钉**：每个「控制流默认延续」的块必须有一条出边**或**一个洞。
    ///
    /// 这条测试存在的理由正是旧缺陷的反向证据：复核者把 fallthrough 边补上后
    /// 整套测试仍然全绿——说明当时没有任何断言会因为缺这条边而红。这里把
    /// 「不许静默悬空」变成可机械检查的谓词，并同时要求在真实语料上成立。
    #[test]
    fn every_open_ended_block_has_an_out_edge_or_a_hole() {
        for (lane, function) in [
            ("x86_64-linux-gnu/-O2/loops", "main"),
            ("x86_64-linux-gnu/-O2/switch", "main"),
            ("x86_64-linux-gnu/-O2/indirect", "main"),
            ("x86_64-windows-gnu/-O2/loops.exe", "main"),
        ] {
            let Some(path) = fixture(lane) else {
                eprintln!("skip: fixtures not built");
                return;
            };
            let module = LoadedModule::parse(&std::fs::read(&path).unwrap()).unwrap();
            let functions = kotama_scan::discover(&module);
            // PE 夹具不保留 `main` 这个名字（CRT 入口在前），有则用、无则取第一个。
            let target = functions
                .iter()
                .find(|entry| entry.name.as_deref() == Some(function))
                .unwrap_or_else(|| functions.first().expect("a discovered function"));
            let limit = functions
                .iter()
                .filter(|entry| entry.rva > target.rva)
                .map(|entry| entry.rva)
                .next();
            let cfg = build_cfg(
                &module.address_space(),
                module.module_id(),
                module.arch,
                target,
                limit,
                &kotama_scan::exception_functions(&module),
            )
            .expect("x86 has a graph");
            assert!(!cfg.blocks.is_empty(), "{lane}");
            for block in &cfg.blocks {
                // **独立 oracle：字面枚举清单**，不复用被测的 `requires_successor()`。
                //
                // 复用谓词等于让测试与被测对象同源：把 CondBranch/Call/IndirectCall 从
                // 谓词里删掉（=把不变量变宽）时，两边一起变宽，测试照样全绿。这里把
                // 「允许没有后继」的三类写死，谓词怎么改都不会掩盖违规。
                if matches!(
                    block.terminator.kind,
                    TerminatorKind::Return | TerminatorKind::Trap | TerminatorKind::Invalid
                ) {
                    continue;
                }
                let out_edges = cfg
                    .edges
                    .iter()
                    .filter(|edge| edge.from == block.start)
                    .count();
                // 洞可以挂在终结指令上，也可以挂在函数体末尾。
                let holes = cfg
                    .incomplete
                    .iter()
                    .filter(|hole| {
                        hole.insn == Some(block.terminator.insn) || hole.at == cfg.bounds.limit
                    })
                    .count();
                assert!(
                    out_edges > 0 || holes > 0,
                    "{lane}: block {:x} ends open (kind {:?}) with no out-edge and no hole",
                    block.start,
                    block.terminator.kind
                );
            }
        }
    }

    /// **S1 的具体形态**：调用之后的顺序边真的存在（复核者的 `c_call_mid` 探针）。
    ///
    /// 回归钉：把 `TerminatorKind::Call` 从顺序边分支里摘掉，这条必红。
    #[test]
    fn a_call_block_falls_through_to_its_successor() {
        // push rbp; call rel32; nop; ret
        let mut bytes = vec![0x55, 0xe8, 0x00, 0x00, 0x00, 0x00];
        bytes.push(0x90);
        bytes.push(0xc3);
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 8,
            size_inferred: false,
            name: Some("caller".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0xcd; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // 调用边 + 顺序边：两条都要有。
        let call = cfg
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::Call)
            .expect("a call edge");
        assert_eq!(
            call.to, 0x1006,
            "call rel32 0 lands on the next instruction"
        );
        let sequential = cfg.successors(0x1000, EdgeKind::Fallthrough);
        assert_eq!(
            sequential,
            vec![0x1006],
            "the instruction after a call is reachable by fall-through"
        );
        // 顺序边真的把 CFG 连起来：call 之后那块必须有入边。
        let after = cfg.block(0x1006).expect("a block after the call");
        assert!(
            cfg.edges.iter().any(|edge| edge.to == after.start),
            "the block after a call must have an incoming edge"
        );
    }

    /// **S2-1 的回归钉**：没有静态目标的调用（syscall / call far）记一个洞，
    /// 不能既不建边也不留痕。
    #[test]
    fn a_call_without_a_static_target_records_a_hole() {
        // syscall (0f 05) 被 iced 归到 FlowControl::Call 但没有近转移操作数。
        let bytes = vec![0x0f, 0x05, 0xc3];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x2000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x2000,
            size: 3,
            size_inferred: false,
            name: Some("sys".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0xef; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        assert!(
            cfg.incomplete
                .iter()
                .any(|hole| hole.reason == HoleReason::CallTargetUnresolved),
            "an unresolved call target must be declared, got {:?}",
            cfg.incomplete
        );
        // 它仍然顺延到下一条指令（syscall 之后继续执行）。
        assert_eq!(cfg.successors(0x2000, EdgeKind::Fallthrough), vec![0x2002]);
    }

    /// **B：`incomplete[]` 的逐 reason 行为钉**。
    ///
    /// 旧覆盖只有 `assert!(document["incomplete"].is_array())`——只验类型，删洞
    /// 变异全绿。这里用合成夹具把每种 reason 的 `(at, reason)` 精确钉住。
    #[test]
    fn every_hole_reason_is_produced_with_its_exact_address() {
        // --- indirect-jump-unrecovered：jmp rax，且前面没有 lea/add 可供恢复 ---
        let cfg = build_synthetic(&[0xff, 0xe0, 0x90, 0xc3], 0x4000, [0x11; 32], false);
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![(0x4000, HoleReason::IndirectJumpUnrecovered)],
            "a bare jmp rax is an unrecovered indirect jump"
        );

        // --- call-target-unresolved：syscall（无近转移操作数） ---
        let cfg = build_synthetic(&[0x0f, 0x05, 0xc3], 0x4100, [0x22; 32], false);
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![(0x4100, HoleReason::CallTargetUnresolved)],
            "syscall has no static target"
        );

        // --- branch-outside-body：条件分支目标落在函数体外 ---
        // cmp eax,1; jne +0x7f（远超出 8 字节函数体）
        let cfg = build_synthetic(
            &[0x83, 0xf8, 0x01, 0x75, 0x7f, 0xc3, 0x90, 0x90],
            0x4200,
            [0x33; 32],
            false,
        );
        // 精确向量而不是 `.any`：与同文件其他洞断言同一条理由。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![
                (0x4203, HoleReason::BranchOutsideBody),
                (0x4207, HoleReason::FallsThroughEnd),
            ],
            "a branch past the body is declared exactly once"
        );

        // --- decode-stop-invalid：非法字节截断 ---
        let cfg = build_synthetic(&[0x90, 0xff, 0xff, 0xff], 0x4300, [0x44; 32], false);
        // **精确向量**，不是 `.any`：`.any` 会掩盖同址重复的洞（曾经就有两个
        // `(0x4301, decode-stop-invalid)`），也让「洞序」这条契约无从校验。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            // 两条洞，各说一件事、地址不同，都不重复：
            //   0x4300 的块尾没有终结语义，它的顺延落点（0x4301）不是块首
            //          → falls-through-end；
            //   0x4301 解码停在非法字节上 → decode-stop-invalid。
            vec![
                (0x4300, HoleReason::FallsThroughEnd),
                (0x4301, HoleReason::DecodeStopInvalid),
            ],
            "the truncated body's holes, verbatim"
        );
        assert!(cfg.truncated, "the truncated flag must be set");
        // 截断**不**接管终结符：末块保持解码到的东西，文本才与拆分前一致。
        // `invalid` 现在由 terminator_of 对 iced 的 Exception（UD0/UD1/UD2）产出。
        assert_ne!(
            cfg.blocks.last().unwrap().terminator.kind,
            TerminatorKind::Invalid,
            "truncation must not rewrite the terminator"
        );

        // --- body-unreadable：地址空间读不到 ---
        struct Empty;
        impl AddressSpace for Empty {
            fn segments(&self) -> &[kotama::Segment] {
                &[]
            }
            fn read(&self, _rva: u64, _len: usize) -> Option<&[u8]> {
                None
            }
        }
        let function = FunctionEntry {
            rva: 0x4400,
            size: 4,
            size_inferred: false,
            name: None,
            evidence: Default::default(),
        };
        let cfg = build_cfg(
            &Empty,
            ModuleId::from_bytes([0x55; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        assert!(cfg.unreadable);
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![(0x4400, HoleReason::BodyUnreadable)],
        );
    }

    /// 构造一个纯合成的 x86-64 函数体并建图（-- 不依赖 fixtures/generated）。
    fn build_synthetic(
        bytes: &[u8],
        rva: u64,
        fingerprint: [u8; 32],
        size_inferred: bool,
    ) -> FunctionCfg {
        let space = StaticSpace {
            segment: kotama::Segment {
                rva,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes: bytes.to_vec(),
        };
        let function = FunctionEntry {
            rva,
            size: bytes.len() as u64,
            size_inferred,
            name: Some("synthetic".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        build_cfg(
            &space,
            ModuleId::from_bytes(fingerprint),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .expect("x86 has a graph")
    }

    /// **C：边排序契约的行为钉**。
    ///
    /// 契约声明「按 (from, kind 短名, to, insn, via 短名, 槽位) 升序」，旧测试全是「跑两次
    /// 比两次」——任何稳定但错序都通过。这里直接对排序键断言单调。
    #[test]
    fn edges_are_sorted_by_the_declared_key() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|entry| entry.name.as_deref() == Some("main"))
            .unwrap();
        let cfg = build_cfg(
            &module.address_space(),
            module.module_id(),
            module.arch,
            main,
            None,
            &[],
        )
        .unwrap();
        assert!(cfg.edges.len() > 10, "a switch has many edges");
        for pair in cfg.edges.windows(2) {
            let left = cfg::edge_sort_key(&pair[0]);
            let right = cfg::edge_sort_key(&pair[1]);
            assert!(
                left <= right,
                "edges out of order: {:?} then {:?}",
                pair[0],
                pair[1]
            );
        }
        // 主键是 from（不是 to）：源块地址必须非降。
        for pair in cfg.edges.windows(2) {
            assert!(pair[0].from <= pair[1].from, "from must be the primary key");
        }
    }

    /// **S2-5 回归钉**：`jmp far`（EA 形态，无近转移目标）必须有洞或出边，
    /// 不许静默悬空——与 `call far` 对称。
    #[test]
    fn a_far_jump_without_a_near_target_records_a_hole() {
        // ea 00 00 00 00 08 00 = jmp far 0008:00000000（ptr16:32）
        let bytes = vec![0xea, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x5000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x5000,
            size: 7,
            size_inferred: false,
            name: Some("far".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x9a; 32]),
            Arch::X86,
            &function,
            None,
            &[],
        )
        .unwrap();
        let block = cfg.block(0x5000).expect("the entry block");
        assert_eq!(block.terminator.kind, TerminatorKind::Jump);
        assert!(
            block.terminator.target.is_none(),
            "the EA form has no near target"
        );
        let out = cfg.edges.iter().filter(|e| e.from == 0x5000).count();
        let hole = cfg
            .incomplete
            .iter()
            .any(|h| h.reason == HoleReason::JumpTargetUnresolved);
        assert!(
            out > 0 || hole,
            "a far jump with no near target must not dangle: edges={:?} holes={:?}",
            cfg.edges,
            cfg.incomplete
        );
    }

    /// **S1-4 回归钉**：完整恢复的表**不得**报 `jump-table-partial`。
    ///
    /// 这是上一轮的假阳性：`switch` 的 10/10 条手臂全恢复（confidence 100），但表尾
    /// 紧跟的格式串 "switch: %d %d\n" 的前 4 字节被解码成一个越界「偏移」，旧实现
    /// 把那个**表尾**当成了「丢掉一条手臂」，于是每张完整恢复的相对表都带
    /// arms_dropped=1 + 一个洞（复核实测：58 张表里 18 张这样）。
    #[test]
    fn a_fully_recovered_table_does_not_claim_a_partial_recovery() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let main = functions
            .iter()
            .find(|entry| entry.name.as_deref() == Some("main"))
            .unwrap();
        let cfg = build_cfg(
            &module.address_space(),
            module.module_id(),
            module.arch,
            main,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(cfg.tables.len(), 1, "the dense switch has one table");
        let table = &cfg.tables[0];
        assert_eq!(table.targets.len(), 10, "all ten arms are recovered");
        assert_eq!(table.confidence, 100);
        assert_eq!(
            table.arms_dropped, 0,
            "a table whose arms are all in-body dropped nothing"
        );
        assert!(
            !cfg.incomplete
                .iter()
                .any(|hole| hole.reason == HoleReason::JumpTablePartial),
            "a fully recovered table must not carry jump-table-partial: {:?}",
            cfg.incomplete
        );
    }

    /// **S1-d 回归钉**：以 `ud2`（UD0/UD1/UD2 → `TerminatorKind::Invalid`）收尾的块
    /// **不得**打印尾注。
    ///
    /// 拆分前的判据排除了 `FlowControl::Exception`，所以这种块后面没有那行
    /// 「falls through end of discovered body」。上一轮我曾在条件里加 `|| Invalid`
    /// 兜底，靠的是「全部夹具里没有 UD2 收尾的块」——这条测试把那个运气堵掉。
    ///
    /// MUT:decomp-trailer-includes-invalid — 把 Invalid 从尾注排除集拿掉 → 本测试失败。
    #[test]
    fn a_ud2_terminated_block_prints_no_trailer() {
        // 90 (nop) ; 0f 0b (ud2)
        let bytes = vec![0x90, 0x0f, 0x0b];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x7000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x7000,
            size: 3,
            size_inferred: false,
            name: Some("u".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x77; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            cfg.blocks.last().unwrap().terminator.kind,
            TerminatorKind::Invalid,
            "ud2 is an architecture-defined undefined instruction"
        );
        let text = emit_text(&cfg).text;
        assert!(
            !text.contains("falls through end of discovered body"),
            "a ud2-terminated block must not print the trailer:\n{text}"
        );
    }

    /// **S1-a 回归钉**：截断体的伪 C 与拆分前**逐字节**相同。
    ///
    /// 金样 `tests/golden/truncated_body.txt` 是 `dfd1b8d` 的实现在这份合成夹具上
    /// 的输出（夹具 = 内存里的 6 个字节，不依赖 `fixtures/generated`，任何机器可复算）。
    ///
    /// MUT:decomp-truncated-overrides-terminator — 把无条件的 `Invalid` 覆盖放回去时，
    /// 本测试与 `every_hole_reason_is_produced_with_its_exact_address` 一起红。
    /// （实测：同一次变异下 `a_truncated_body_never_emits_a_self_loop` **保持绿**——它的夹具不带截断头行。）
    #[test]
    fn a_truncated_body_keeps_the_pre_split_text() {
        // push rbp; mov rbp,rsp; 然后非法字节 0xff 0xff。
        let bytes = vec![0x55, 0x48, 0x89, 0xe5, 0xff, 0xff];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x12c0,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x12c0,
            size: 6,
            size_inferred: false,
            name: Some("f".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x31; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        assert!(cfg.truncated, "the invalid byte truncates the body");
        assert_eq!(
            emit_text(&cfg).text,
            include_str!("../tests/golden/truncated_body.txt"),
            "a truncated body must match the pre-split golden byte for byte"
        );
    }

    /// 一个函数的**臂数画像**：`(前探开, 前探关)`，格式为按 `base` 升序的
    /// `0x<base>:<手臂数>`（逗号分隔，没有表就是空串）。
    ///
    /// 「前探开」走**生产** `jump_table::recover`（窗口 = 生产常量），「前探关」走
    /// `recover_with_lookahead(.., 0)`。两个值不同才叫「漂移函数」——清单里的每一行
    /// 都是这样测出来的，不是抽样记快照。
    fn arm_profile(module: &LoadedModule, function: &FunctionEntry) -> (String, String) {
        // 只有 x86 有伪 C（`build_cfg` 对 lifter 架构返回 None），所以只有 x86 车道的
        // 文本会因跳转表恢复而变。非 x86 一律空画像，免得把别处的字节误读成表。
        if !matches!(module.arch, Arch::X86_64 | Arch::X86) {
            return (String::new(), String::new());
        }
        let space = module.address_space();
        let bytes = match space.read(
            function.rva,
            usize::try_from(function.size).unwrap_or(usize::MAX),
        ) {
            Some(bytes) => bytes,
            None => return (String::new(), String::new()),
        };
        let mut decoder = Decoder::with_ip(
            module.arch.bitness(),
            bytes,
            function.rva,
            DecoderOptions::NONE,
        );
        let mut instructions = Vec::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                break;
            }
            instructions.push(instruction);
        }
        let end = function.rva.saturating_add(function.size);
        let profile = |tables: Vec<crate::jump_table::JumpTable>| -> String {
            let mut counts: std::collections::BTreeMap<u64, usize> = Default::default();
            for table in &tables {
                *counts.entry(table.base).or_insert(0) += table.targets.len();
            }
            counts
                .iter()
                .map(|(base, count)| format!("0x{base:x}:{count}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let with = profile(crate::jump_table::recover(
            &space,
            &instructions,
            function.rva,
            end,
        ));
        let without = profile(crate::jump_table::recover_with_lookahead(
            &space,
            &instructions,
            function.rva,
            end,
            0,
        ));
        (with, without)
    }

    /// **漂移清单**：`tests/golden/arm_manifest.txt` 每一行都是**实测会漂移**的函数。
    ///
    /// 契约（`docs/kotama.cfg.md`「零漂移门」段）：相对跳转表的中段前探会让一部分车道的
    /// 伪 C 变长，零漂移门因此从「全量逐字节相同」收窄为「**允许列表内可不同，其余仍
    /// 逐字节相同**」。这份清单**就是**允许列表的唯一来源：`tools/zerodrift.py` 只读它的
    /// 车道列，门对任何未列入的 DIFF 仍然失败。
    ///
    /// 每行的判据是**可证伪**的：`recover` 与 `recover_with_lookahead(.., 0)` 两次的臂数
    /// 必须不同（否则这行不是漂移函数），且实测值必须等于清单里的 `rva` / `base:arms`。
    /// 前探窗口或回看逻辑一变，这里就红 —— 正确反应是重新测量，不是放宽断言。
    ///
    /// 完备性在**另一条**测试里：`the_manifest_lists_every_drift_function_in_the_corpus` 把
    /// 整个语料的漂移行集扫出来与本清单比**相等**。两条一起才算钉住，一条只管一个方向。
    /// 全文金样覆盖的四条 `-O2` 车道不在漂移面内（前探对它们没有影响，见
    /// `pseudo_c_text_is_byte_identical_to_the_pre_split_output`）。
    ///
    /// MUT:jump-table-relative-gap-lookahead — 把 `RELATIVE_GAP_LOOKAHEAD` 改成 0：两侧
    /// 臂数相同，本测试在 `assert_ne!` 上失败（同一变异下完备性那条也红：它扫不到漂移行）。
    #[test]
    fn every_manifest_row_is_a_measured_drift_function() {
        let manifest = include_str!("../tests/golden/arm_manifest.txt");
        let mut checked = 0usize;
        let mut lanes: std::collections::BTreeSet<&str> = Default::default();
        for line in manifest.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let lane = fields.next().expect("lane");
            let rva = fields.next().expect("rva");
            let expected = fields.next().expect("tables");
            lanes.insert(lane);
            let Some(path) = fixture(lane) else {
                eprintln!("skip: fixtures not built");
                return;
            };
            let address =
                u64::from_str_radix(rva.trim_start_matches("0x"), 16).expect("rva is hex");
            let module = LoadedModule::parse(&std::fs::read(&path).unwrap()).unwrap();
            let functions = kotama_scan::discover(&module);
            let Some(function) = functions.iter().find(|entry| entry.rva == address) else {
                panic!("{lane}: no function at {rva}");
            };
            let (with, without) = arm_profile(&module, function);
            assert_ne!(
                with, without,
                "{lane} @ {rva}: the manifest claims a drift function, but the arm counts are identical with and without the lookahead"
            );
            assert_eq!(
                with, expected,
                "{lane} @ {rva}: measured arm counts drifted"
            );
            checked += 1;
        }
        assert!(
            checked >= 8,
            "the manifest should pin several drift functions, got {checked}"
        );
        assert!(
            lanes.len() >= 2,
            "drift functions must span lanes, got {:?}",
            lanes
        );
    }

    /// 清单规模的硬断言（对应门的 `EXPECTED_FIXTURES`，两者一起改）。
    ///
    /// 它钉的**不是**清单内容对不对（内容由同头复算得出，天然自洽），而是「规模不许静默变」：
    /// 改前探窗口、换语料、放宽判据，都会先撞上这两个数，逼人显式重订并说明理由。
    ///
    /// MUT:manifest-scale-constants — 把任一常数改成相邻值（例如 `EXPECTED_MANIFEST_ROWS` 198 → 197）：
    /// 完备性测试在对应断言上失败。`EXPECTED_CORPUS_CONTAINERS` 同时是两张魔数表是否同步的机械校验。
    const EXPECTED_MANIFEST_LANES: usize = 20;
    const EXPECTED_MANIFEST_ROWS: usize = 198;
    /// 按魔数枚举到的语料容器数；与 `tools/zerodrift.py` 的 `EXPECTED_FIXTURES` 同值（114，
    /// 即构建夹具时**不带** `KOTAMA_LD64` / `KOTAMA_LLVM_STRIP` 的语料）。
    const EXPECTED_CORPUS_CONTAINERS: usize = 114;

    /// 与零漂移门同口径的容器判定：只看**文件头魔数**（文件名会说谎，`.so` 也可能是
    /// 链接脚本）。
    ///
    /// **两张表是手工同步的**（这里与 `tools/zerodrift.py` 的 `MAGICS`），没有共读也没有
    /// 源码解析式校验（那类断言是 PR1 明确剥掉的 meta 钉）。唯一机械校验是
    /// [`EXPECTED_CORPUS_CONTAINERS`]，而且它**只覆盖语料里真的出现过的魔数**：本语料 114 条
    /// 的普查是 ELF 65 / `MZ` 48 / **Mach-O 64 位小端** 1（`cf fa ed fe`，arm64），删掉这三条
    /// 里的任何一条都会让计数对不上；另外四个条目（Mach-O 32 位大端 / 32 位小端 / 64 位大端 /
    /// universal）**一个都没出现**，删掉它们不会在这条路径上红，只能靠手工同步。
    fn is_executable_container(path: &std::path::Path) -> bool {
        use std::io::Read as _;
        const MAGICS: [&[u8]; 7] = [
            b"\x7fELF",
            b"MZ",
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
        ];
        let Ok(mut file) = std::fs::File::open(path) else {
            return false;
        };
        let mut head = [0u8; 4];
        if file.read_exact(&mut head).is_err() {
            return false;
        }
        MAGICS.iter().any(|magic| head.starts_with(magic))
    }

    fn walk_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk_files(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    /// 清单**完备性**：语料里每一个漂移函数都必须在清单里（且清单里没有别的东西）。
    ///
    /// 与 `every_manifest_row_is_a_measured_drift_function` 互补：那条钉「清单里每行都是
    /// 真漂移」，这条钉「真漂移一行都没漏」。两条一起 = 清单行集 == 实测漂移行集。
    ///
    /// 扫描口径与门一致：按**魔数**枚举容器（与 `tools/zerodrift.py` 的 `MAGICS` 同表），
    /// 只对 x86 / x86_64 模块算（伪 C 只对它们存在），逐函数比「生产窗口 vs 窗口 0」的臂数。
    /// 这条会整个语料跑一遍（本机实测约二十秒量级），换来的是「完备」这句话可复算。
    ///
    /// **台架绑定（已知边界）**：三个规模常数（`EXPECTED_CORPUS_CONTAINERS` /
    /// `EXPECTED_MANIFEST_LANES` / `EXPECTED_MANIFEST_ROWS`）与本清单绑的都是 **Linux 台架
    /// （zig）语料**。Windows 台架的语料含 msvc 车道、条数与字节数都不同，那里跑
    /// `cargo test -p kotama-decomp` 会先在这三个数上红（**推断，未在 Windows 实测**）；
    /// 该台架要按自己的语料重订这三个数与清单 —— 与门的 `--expect-fixtures=` /
    /// `--expect-corpus=` 是同一条口径。
    ///
    /// MUT:manifest-completeness-missing-row — 删掉清单任意一行，本测试失败
    /// （实测：删一行 → 只有这条红，正向那条仍绿 —— 两个方向确实各管一边）。
    #[test]
    fn the_manifest_lists_every_drift_function_in_the_corpus() {
        let Some((containers, measured)) = measure_corpus_drift() else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let mut listed: Vec<(String, u64, String)> = Vec::new();
        for line in include_str!("../tests/golden/arm_manifest.txt").lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let lane = fields.next().expect("lane");
            let rva = fields.next().expect("rva");
            let tables = fields.next().expect("tables");
            listed.push((
                lane.to_owned(),
                u64::from_str_radix(rva.trim_start_matches("0x"), 16).expect("rva is hex"),
                tables.to_owned(),
            ));
        }
        // 清单必须按 (lane, rva) 升序。排序**单独**断言，不只比集合：两行互换时集合仍然相等，
        // 下面的 `contains` 会算出 missing/extra 都为空，报错文案指向错误的位置。
        let mut sorted = listed.clone();
        sorted.sort();
        if listed != sorted {
            let first = listed
                .iter()
                .zip(sorted.iter())
                .position(|(a, b)| a != b)
                .unwrap_or(0);
            panic!(
                "the manifest must stay sorted by (lane, rva): row {first} is {:?}, expected {:?}",
                listed[first], sorted[first]
            );
        }
        // 规模硬断言（对应门的 `EXPECTED_FIXTURES`）。`containers` 是两张魔数表是否同步的
        // 机械校验：Rust 侧少一个魔数，枚举数就少于门声明的语料数。
        let lanes: std::collections::BTreeSet<&str> =
            listed.iter().map(|row| row.0.as_str()).collect();
        assert_eq!(
            listed.len(),
            EXPECTED_MANIFEST_ROWS,
            "the manifest row count changed; re-measure and update EXPECTED_MANIFEST_ROWS deliberately"
        );
        assert_eq!(
            lanes.len(),
            EXPECTED_MANIFEST_LANES,
            "the manifest lane count changed; re-measure and update EXPECTED_MANIFEST_LANES deliberately"
        );
        assert_eq!(
            containers, EXPECTED_CORPUS_CONTAINERS,
            "the magic-byte enumeration must see the same corpus the gate sees (EXPECTED_FIXTURES \
             in tools/zerodrift.py); the two magic tables are manually synced"
        );
        assert!(
            !measured.is_empty(),
            "the corpus scan found no drift function at all; either the lookahead is off or \
             the corpus is empty"
        );
        if measured != listed {
            let missing: Vec<_> = measured
                .iter()
                .filter(|row| !listed.contains(row))
                .collect();
            let extra: Vec<_> = listed
                .iter()
                .filter(|row| !measured.contains(row))
                .collect();
            panic!(
                "the manifest must equal the corpus drift set: {} measured, {} listed; \
                 missing from the manifest: {:?}; listed but not drifting: {:?}",
                measured.len(),
                listed.len(),
                &missing[..missing.len().min(5)],
                &extra[..extra.len().min(5)],
            );
        }
    }

    /// 语料普查（与门同口径），返回 `(容器数, 漂移行集)`：完备性测试拿它比清单，
    /// 重生成器 [`print_drift_manifest_for_regen`] 拿它印清单——两处共用这一份实现。
    /// 夹具未造时答 `None`，由调用方打 skip 行。
    type DriftRow = (String, u64, String);

    fn measure_corpus_drift() -> Option<(usize, Vec<DriftRow>)> {
        let root = fixture(".")?;
        let mut files = Vec::new();
        walk_files(&root, &mut files);
        files.sort();
        let mut containers = 0usize;
        let mut measured: Vec<DriftRow> = Vec::new();
        for path in files {
            if !is_executable_container(&path) {
                continue;
            }
            containers += 1;
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(module) = LoadedModule::parse(&bytes) else {
                continue;
            };
            if !matches!(module.arch, Arch::X86_64 | Arch::X86) {
                continue;
            }
            let lane = path
                .strip_prefix(&root)
                .expect("walked path is under the corpus root")
                .to_string_lossy()
                .replace('\\', "/");
            for function in kotama_scan::discover(&module) {
                let (with, without) = arm_profile(&module, &function);
                if with != without {
                    measured.push((lane.clone(), function.rva, with));
                }
            }
        }
        measured.sort();
        Some((containers, measured))
    }

    /// **清单重生成器**（`#[ignore]`，只在重订清单时手跑）：
    /// `cargo test -p kotama-decomp --lib -- --ignored --nocapture print_drift_manifest_for_regen`
    /// 把漂移行集按清单格式印到 stdout，并保留现清单的头注释；重定向覆盖
    /// `tests/golden/arm_manifest.txt` 后，再跑两条清单测试并核对 `EXPECTED_*` 三个常数。
    /// 口径就是完备性测试的 [`measure_corpus_drift`]，不是另一份实现。夹具须先用
    /// `tools/build_fixtures.py --host-samples` 造齐（114 个容器，不带 `KOTAMA_LD64`）；
    /// 夹具产物与树在磁盘上的位置无关（见 `build_fixtures.py` 的 `ZIG_REPRO_FLAGS`），
    /// 所以在任何检出里重订得到的都是同一份清单。
    #[test]
    #[ignore = "regenerates tests/golden/arm_manifest.txt; run explicitly with --ignored --nocapture"]
    fn print_drift_manifest_for_regen() {
        let Some((_containers, measured)) = measure_corpus_drift() else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let header = include_str!("../tests/golden/arm_manifest.txt")
            .lines()
            .take_while(|line| line.starts_with('#'))
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        print!("{header}");
        for (lane, rva, tables) in measured {
            println!("{lane} 0x{rva:x} {tables}");
        }
    }

    /// **自环假边回归钉**：截断体的边不许折回源块自身。
    ///
    /// 统一归一化曾把「落在未解码尾巴里」的目标折成块首，而末块的 `[start,end)`
    /// 一直延伸到 `end_rva` —— 于是折回源块，产出 `1000 -> 1000` 的自环，
    /// 渲染器会画成假回边。现在落在未解码区间的目标**不发边**（洞已声明截断）。
    ///
    /// 三个形态都来自复核者的最小复现。
    ///
    /// MUT:decomp-undecoded-tail-folds-to-block-start — 去掉 `decoded_end` 判断，
    /// 本测试失败（自环边重新出现）。
    #[test]
    fn a_truncated_body_never_emits_a_self_loop() {
        let cases: [(&str, Vec<u8>); 3] = [
            // je +4，目标落进未解码的 0xff 尾巴
            ("cond", vec![0x74, 0x04, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // jmp +4
            ("jump", vec![0xeb, 0x04, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            // call rel32：**被调地址** 0x1006 落进尾巴（返回点 0x1005 仍在已解码区）
            ("call", vec![0xe8, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff]),
        ];
        for (label, bytes) in cases {
            let space = StaticSpace {
                segment: kotama::Segment {
                    rva: 0x1000,
                    size: bytes.len() as u64,
                    perms: kotama::Perms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                },
                bytes,
            };
            let function = FunctionEntry {
                rva: 0x1000,
                size: 8,
                size_inferred: false,
                name: Some("selfloop".into()),
                evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
            };
            let cfg = build_cfg(
                &space,
                ModuleId::from_bytes([0x5c; 32]),
                Arch::X86_64,
                &function,
                None,
                &[],
            )
            .unwrap();
            for edge in &cfg.edges {
                assert!(
                    !(edge.from == edge.to && !edge.external),
                    "{label}: self-loop edge {:x} -> {:x} ({:?})",
                    edge.from,
                    edge.to,
                    edge.kind
                );
            }
        }
    }

    /// 落点不变量：`fallthrough` / `cond-false` 的 `to` 必须等于**源块的 end**。
    ///
    /// 这条必须用一个**能让该边存活**的形态：截断体的顺序边会被「未解码尾巴不发边」
    /// 过滤器删掉，用它来验落点等于空转（循环一次都不执行）。这里把未解码字节放在
    /// 函数体外（精确 `size` 只覆盖解码完的指令），于是顺序边存活。
    ///
    /// MUT:decomp-sequential-targets-block-start — 把顺序边的 `to` 改成源块首，本测试失败。
    #[test]
    fn sequential_edges_land_on_the_source_block_end() {
        // test eax,eax ; je +2 ; nop ; nop ; ret —— 三个块：
        //   0x1000 cond-branch  → cond-true 0x1004 / cond-false 0x1004
        //   0x1004 fallthrough  → 0x1005（落点是块首，边存活）
        //   0x1005 ret
        //
        // 关键是**末块之前那块**以普通指令收尾，于是 `last.addr+size = 0x1005 < end_rva`
        // 且 0x1005 是块首 —— fallthrough 边真的会发出来。之前那版夹具里末块就在体尾，
        // fallthrough 根本不产生，只剩 cond-false 撑着 `checked`，等于对半条分支空转。
        let bytes = vec![0x85, 0xc0, 0x74, 0x02, 0x90, 0x90, 0xc3];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 7,
            size_inferred: false,
            name: Some("landing".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x5d; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // 两个计数分开：任何一类一条都没有，就说明那一类在本夹具上是空转的。
        let mut fallthrough = 0usize;
        let mut cond_false = 0usize;
        for edge in &cfg.edges {
            match edge.kind {
                EdgeKind::Fallthrough => fallthrough += 1,
                EdgeKind::CondFalse => cond_false += 1,
                _ => continue,
            }
            let source = cfg.block(edge.from).expect("source block");
            assert_eq!(
                edge.to, source.end,
                "{:?} from {:x} must land on the source block end ({:x}), got {:x}",
                edge.kind, edge.from, source.end, edge.to
            );
        }
        assert!(
            fallthrough > 0,
            "PROBE no fallthrough edge survived; that half of the assertion is vacuous"
        );
        assert!(
            cond_false > 0,
            "PROBE no cond-false edge survived; that half of the assertion is vacuous"
        );
    }

    /// **S2-b 回归钉**：洞按 `(at, reason 短名)` 升序，与边的排序同一条论证。
    ///
    /// 删掉那一行 sort 或改回枚举判别值，本测试失败。
    #[test]
    fn holes_are_sorted_by_the_declared_key() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/vtable") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let mut seen = 0usize;
        for function in functions.iter().take(80) {
            let Some(cfg) = build_cfg(
                &module.address_space(),
                module.module_id(),
                module.arch,
                function,
                None,
                &[],
            ) else {
                continue;
            };
            for pair in cfg.incomplete.windows(2) {
                let left = (pair[0].at, pair[0].reason.short());
                let right = (pair[1].at, pair[1].reason.short());
                assert!(left <= right, "holes out of order: {left:?} then {right:?}");
            }
            seen += 1;
        }
        assert!(seen > 10, "enough functions to be meaningful, got {seen}");
    }

    /// **dedupe 的直接测试**：向 `sort_and_dedup_edges` 喂**整键相同的合成边**。
    ///
    /// 上一版这条测试跑真夹具并断言「无重复键」——归一化在全部语料上从不产出重复键，
    /// 所以删掉 `dedup_by` 它照样绿，是空钉。这里直接构造重复边，去重与否可观测。
    ///
    /// MUT:decomp-drop-edge-dedupe — 删掉 `edges.dedup_by(...)`，本测试失败（剩 2 条）。
    #[test]
    fn dedup_folds_identical_edges() {
        let edge = Edge {
            from: 0x1000,
            to: 0x1010,
            kind: EdgeKind::Jump,
            insn: 0x1004,
            via: EdgeVia::Direct,
            external: false,
            table_index: None,
            confidence: None,
        };
        let mut edges = vec![edge.clone(), edge.clone(), edge.clone()];
        cfg::sort_and_dedup_edges(&mut edges);
        assert_eq!(edges.len(), 1, "identical edges must fold to one");

        // 只差 `table_index` 的两条边**不能**被折叠（不同手臂，键不同）。
        let mut arms = vec![
            Edge {
                table_index: Some(0),
                ..edge.clone()
            },
            Edge {
                table_index: Some(1),
                ..edge.clone()
            },
        ];
        cfg::sort_and_dedup_edges(&mut arms);
        assert_eq!(arms.len(), 2, "distinct table arms must survive");
    }

    /// **panic 回归钉**：`Jump` 目标落进未解码尾巴时，必须留下一个洞。
    ///
    /// 复核的最小复现：`eb 0d` + 12×`90` + `ff ff`。`jmp +0x0d` 的目标
    /// (`0x1002+0x0d = 0x100f`) 落在未解码尾巴里，边被过滤器删掉；补洞分支那时只覆盖
    /// `Fallthrough|IndirectCall|IndirectJump`，于是该块既无边也无洞，
    /// `build_cfg` 的 debug_assert 在**合法输入**上 panic。
    ///
    /// MUT:decomp-dropped-edge-leaves-no-hole — 删掉 `dropped` 那段补洞，本测试失败。
    #[test]
    fn a_jump_into_an_undecoded_tail_leaves_a_hole() {
        let mut bytes = vec![0xeb, 0x0d];
        bytes.extend(std::iter::repeat_n(0x90, 12));
        bytes.extend([0xff, 0xff]);
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 16,
            size_inferred: false,
            name: Some("jump_tail".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        // debug 档下这里曾经 panic。
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x7e; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // **精确向量，不是 `.any`**：`.any` 会让「两个同址重复洞」也绿——
        // 那正是这一轮要防的形态（`74 00 ff ff` 曾产出两个相同的 JumpTargetUnresolved）。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            // 三条洞各说一件事，地址互不相同：
            //   0x100d —— 末块（12 个 nop 的末尾）顺延落点不是块首；
            //   0x100e —— 解码在两个 0xff 处停下；
            //   0x100f —— jmp 的目标落在未解码尾巴里，边被丢弃。
            vec![
                (0x100d, HoleReason::FallsThroughEnd),
                (0x100e, HoleReason::DecodeStopInvalid),
                (0x100f, HoleReason::JumpTargetUnresolved),
            ],
            "the dropped jump edge leaves exactly one hole at its target"
        );
    }

    /// **绝对表的 `arms_dropped` 钉**：正常收尾时 `arms_dropped` 必须是 0。
    ///
    /// 它曾在 `break` 之前 `decoded += 1`，于是终止扫描的那一项 miss 被算成「丢掉的手臂」，
    /// 每张正常收尾的绝对表都带 `arms_dropped >= 1`。
    ///
    /// `confidence` **故意保留历史语义**（含收尾 miss 的分母）：它被印进伪 C 注释，
    /// 改了就是改文本。因此绝对表**仍会**发 `jump-table-partial`（`confidence < 100`），
    /// 这是**已接受的已知假阳性**——本钉只保证 `arms_dropped` 不再重复计入。
    ///
    /// MUT:jump-table-absolute-counts-tail-miss — 在 `jump_table.rs` 的绝对表分支把
    /// `arms_dropped: 0` 改成 `arms_dropped: (decoded - hit) as u32`（`decoded`/`hit` 是
    /// `usize`，字段是 `u32`，须带 `as u32`），本测试失败。
    #[test]
    fn an_absolute_table_that_ends_cleanly_drops_nothing() {
        // 8 字节表项 x2 命中，第 3 项越界（表尾）——扫描在它之前已经收尾。
        let mut bytes = Vec::new();
        bytes.extend(0x1010u64.to_le_bytes());
        bytes.extend(0x1020u64.to_le_bytes());
        bytes.extend(0xdead_beefu64.to_le_bytes());
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x2000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: false,
                },
            },
            bytes,
        };
        let table =
            crate::jump_table::probe_absolute_for_test(&space, 0x5000, 0x2000, 0x1000, 0x1100)
                .expect("two in-body targets make a table");
        assert_eq!(table.targets.len(), 2);
        assert_eq!(
            table.arms_dropped, 0,
            "a clean table end is not a dropped arm"
        );
        assert!(
            table.confidence < 100,
            "confidence keeps its historical denominator (the tail miss counts), got {}",
            table.confidence
        );
    }

    /// **call 边被丢时必须记 call-target-unresolved**，不是 jump-target-unresolved。
    ///
    /// 复核的最小复现：`e8 01 00 00 00 ff ff` @0x1000 —— 返回点是 `0x1005`，
    /// **被调地址**是 `0x1006`，后者落在未解码尾巴（`decoded_end = 0x1005`）里。
    /// 被丢的边 `to` = 被调地址，洞记在 `0x1006`；reason 曾一律写成「跳转目标未解析」。
    ///
    /// MUT:decomp-dropped-call-labelled-as-jump — 把 reason 固定成
    /// `JumpTargetUnresolved`，本测试失败。
    #[test]
    fn a_dropped_call_edge_is_named_as_a_call() {
        let bytes = vec![0xe8, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 7,
            size_inferred: false,
            name: Some("call_tail".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x8a; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // **精确向量**（`.any` 会让同址重复洞也绿 —— 同一份文件已因此改过一次）。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            // 三条洞各说一件事：解码在 0xff 处停下（0x1005）、call 的**被调地址**
            // 落在未解码尾巴里（0x1006）、末块顺延落点不是块首（0x1007）。
            vec![
                (0x1005, HoleReason::DecodeStopInvalid),
                (0x1006, HoleReason::CallTargetUnresolved),
                (0x1007, HoleReason::FallsThroughEnd),
            ],
            "a dropped call edge is call-target-unresolved, and nothing else"
        );
    }

    /// **同址重复洞的回归钉**：两条边落到同一个未解码地址时，只留一个洞。
    ///
    /// `jz +0` 后面跟两个非法字节 —— `cond-true` 与 `cond-false` 都指向 `0x1002`，
    /// 两条边都被丢弃。用 `Vec` 时会 push 两个完全相同的 `(at, reason, insn)`，
    /// 这正是本文件别处明令禁止的「重复声明」。
    ///
    /// 上一条 `eb 0d` 的夹具只产生**一条**被丢边，去重路径从不执行，所以它无法证伪
    /// 去重本身；这条可以。
    ///
    /// MUT:decomp-dropped-holes-not-deduped — 把 `BTreeSet` 改回 `Vec`，本测试失败。
    #[test]
    fn two_edges_into_the_same_undecoded_address_leave_one_hole() {
        let bytes = vec![0x74, 0x00, 0xff, 0xff];
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 4,
            size_inferred: false,
            name: Some("same_target".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0x9c; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // 精确向量：同址只出现一次。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            vec![
                (0x1002, HoleReason::DecodeStopInvalid),
                (0x1002, HoleReason::JumpTargetUnresolved),
                (0x1004, HoleReason::FallsThroughEnd),
            ],
            "one hole per (address, reason), never two identical entries"
        );
    }

    /// **`jump-table-partial` 的 `confidence < 100` 分支必须走生产谓词**。
    ///
    /// 上一版的钉只调 `probe_absolute_for_test` 再断言结构体字段，末条
    /// `arms_dropped > 0 || confidence < 100` 是前两条的恒真推论 —— 把
    /// `build_cfg` 的 `if table.arms_dropped > 0 || table.confidence < 100`
    /// 削成 `if table.arms_dropped > 0` 时它**照绿**。
    ///
    /// 这里走完整 `build_cfg`：`ff 25`（`jmp qword [rip+disp32]`）指向 0x2000 的
    /// 绝对表，表里两项命中体内、第三项越界收尾 → 该表 `confidence < 100`。
    ///
    /// MUT:decomp-partial-predicate-drops-confidence — 谓词只判 `arms_dropped > 0`
    /// 时本测试失败（洞消失）。
    #[test]
    fn a_confidence_below_one_hundred_emits_jump_table_partial() {
        // 0x1000: ff 25 fa 0f 00 00   jmp qword [rip+0xffa] -> 0x2000
        // 表在 rva 0x2000 = **偏移 0x1000**（`bytes` 从 0x1000 起算）。
        let mut bytes = vec![0xff, 0x25, 0xfa, 0x0f, 0x00, 0x00];
        bytes.resize(0x1000, 0x90);
        // 两命中 + 一越界：0x1010 / 0x1020 在体内，第三项越界。
        bytes.extend(0x1010u64.to_le_bytes());
        bytes.extend(0x1020u64.to_le_bytes());
        bytes.extend(0xdead_beefu64.to_le_bytes());
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: bytes.len() as u64,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes,
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 0x1000,
            size_inferred: false,
            name: Some("abs_table".into()),
            evidence: std::collections::BTreeSet::from([kotama::Evidence::Symtab]),
        };
        let cfg = build_cfg(
            &space,
            ModuleId::from_bytes([0xa7; 32]),
            Arch::X86_64,
            &function,
            None,
            &[],
        )
        .unwrap();
        // 前提：确实恢复出这张表，且它的 confidence < 100。
        let table = cfg
            .tables
            .iter()
            .find(|table| table.base == 0x2000)
            .expect("the absolute table at 0x2000 is recovered");
        assert!(
            table.confidence < 100,
            "a tail miss must lower confidence, got {}",
            table.confidence
        );
        assert_eq!(table.arms_dropped, 0, "the tail miss is not a dropped arm");
        // 生产谓词必须因此发洞。**精确向量**，不是 `.any`：同址出现两个同 reason 的洞时
        // `.any` 仍会绿（本文件已因此改过三处）。
        assert_eq!(
            cfg.incomplete
                .iter()
                .map(|hole| (hole.at, hole.reason))
                .collect::<Vec<_>>(),
            // 0x1000 = `ff 25` 的地址（跳转表 partial）；0x1fff = 末块顺延到函数体末尾。
            vec![
                (0x1000, HoleReason::JumpTablePartial),
                (0x1fff, HoleReason::FallsThroughEnd),
            ],
            "confidence < 100 produces exactly one jump-table-partial at the jump"
        );
    }
    #[test]
    fn emission_is_deterministic() {
        let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let module = LoadedModule::parse(&std::fs::read(path).unwrap()).unwrap();
        let functions = kotama_scan::discover(&module);
        let target = functions
            .iter()
            .find(|f| f.name.as_deref() == Some("main"))
            .unwrap();
        let space = module.address_space();
        let id = module.module_id();
        let first = decompile_function(&space, id, module.arch, target).text;
        let second = decompile_function(&space, id, module.arch, target).text;
        assert_eq!(first, second);
    }

    /// A function on a lifter architecture comes back as an instruction listing
    /// with the same URI header the pseudo-C carries, not a panic. Before this
    /// the x86 decoder was reached with bitness 0 and `analyze --decompile`
    /// unwound on every A64, RISC-V and ARM binary.
    ///
    /// mutate: decomp-gate-removed (dropping the gate sends each of these
    /// through iced-x86, which unwinds — the test fails on the panic).
    #[test]
    fn a_lifter_architecture_yields_a_listing_not_a_panic() {
        for (lane, stem, arch) in [
            ("aarch64-elf", "elf", "aarch64"),
            ("riscv64-norvc", "norvc", "riscv64"),
            ("riscv32-c", "rvc", "riscv32"),
            ("arm-thumb", "thumb", "arm"),
        ] {
            let Some(path) = fixture(&format!("cross/{lane}/{stem}")) else {
                eprintln!("skip: {lane} not built");
                continue;
            };
            let bytes = std::fs::read(&path).unwrap();
            let module = kotama_image::LoadedModule::parse(&bytes).unwrap();
            assert_eq!(module.arch.short(), arch, "{lane}");
            let functions = kotama_scan::discover(&module);
            assert!(!functions.is_empty(), "{lane}");
            let function = &functions[0];
            let space = module.address_space();
            let text =
                decompile_function(&space, ModuleId::from_bytes([0; 32]), module.arch, function);
            assert!(text.text.contains("instruction listing"), "{lane}");
            assert!(text.text.contains(arch), "{lane}");
            let listed = text.text.lines().filter(|l| l.starts_with("  0x")).count();
            assert!(listed > 0, "{lane}: a listing with no instructions");
            assert!(text.uri.starts_with("kotama://"), "{lane}");
        }
    }

    /// An architecture with neither a decompiler nor a lifter says so in the
    /// text instead of pretending or panicking.
    #[test]
    fn an_unsupported_architecture_says_so_in_the_text() {
        let space = StaticSpace {
            segment: kotama::Segment {
                rva: 0x1000,
                size: 16,
                perms: kotama::Perms {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            bytes: vec![0u8; 16],
        };
        let function = FunctionEntry {
            rva: 0x1000,
            size: 16,
            size_inferred: false,
            name: None,
            evidence: Default::default(),
        };
        let text = decompile_function(
            &space,
            ModuleId::from_bytes([0; 32]),
            Arch::Other("mips"),
            &function,
        );
        assert!(text.text.contains("no lifter for mips"), "{}", text.text);
        assert!(!text.text.contains("ERROR"), "{}", text.text);
    }
}
