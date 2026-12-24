# kotama.cfg/1 — 控制流图数据契约

> 本文是 `kotama cfg` 输出格式的**唯一家**。改动字段 / 枚举语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 坐标与确定性

- 地址一律小写 `0x%x` **字符串**（64 位 RVA 装不进 JS 的 53 位安全整数）。
  **两个例外**：`uri` 里的 RVA 是无前缀小写 hex（`kotama://<32 字节 id>/14b0`）；
  `module.id` 是 64 个 hex 字符（32 字节）的字符串，不是地址。
- **除地址外的整数都是 JSON number**：size / covered / bitness / insn_count / blocks_total /
  blocks_returned / index / arms_dropped / confidence / layout.rank 的值 都是 number（它们不是地址——地址才用字符串）。
- 节点按 `start` 升序；边按 `(from, kind 短名, to, insn, via 短名, 槽位)` 升序；
  `incomplete[]` 按 `(at, reason 短名)` 升序。同一输入两次输出**逐字节相同**。
- `Hole.at` 是截断点 = 末条已解码指令的 `next_ip`；**函数第一条指令就非法**时没有
  「末条已解码指令」，`at` 退化为 `bounds.limit`（= `end_rva`）。**本版语料有 1 例**：
  `x86-windows-gnu/-O0/indirect.exe` 的 `0x7cdb4`（`nodes: []`，`covered: 4`，
  `bounds.limit: 0x7cdb8`，洞 `at == bounds.limit`）。
- **不存在坐标**：没有像素、宽高、颜色。`layout` 是建议，可整段丢弃。

## 前向兼容

1. 消费者**必须忽略不认识的成员**。
2. 不认识的枚举值按 `unknown` 渲染，不得拒绝整个文档。
3. 只有「删字段 / 改语义 / 改类型」才升 `/N`；加字段与加枚举值**不升版**。

`terminator.kind`、`edge.kind`、`edge.via`、`incomplete.reason`、`symbols.kind`
均为 **open enum**。

## 顶层

```
schema, module, function, page, nodes[], edges[], symbols[], layout, incomplete[]
```

- `module` = `{id, container, arch, bitness, base?}`。`container` 取 `elf64` /
  `elf32` / `pe64` / `pe32` / `macho64` / `macho32` / `coff` 等（容器名，不是
  「elf / pe」二值）。`base` 是**可选**的：文件投影给链接期基址（PIE 为
  `0x0`）；活体投影（`func_detail`）**缺省**——那是 ASLR 装载地址，不上线
  （#258）。消费方不得依赖 `base` 在场。
- `function` = `{uri, rva, name, size, covered, size_inferred, truncated, evidence[],
  bounds{trust, limit}}`。`size` 是条目声称的长度（`size_inferred` 时为推断值）；
  `bounds.trust` ∈ `exact` / `inferred`；`name` 在未发现符号时是 **`null`**（字段始终出现）。
  `covered` 是 CFG **实际覆盖**的字节数（= `bounds.limit - rva`）。两者在推断边界
  下可以不一致，消费方按 `covered` 判断覆盖范围。
- `page` = `{cursor, blocks_total, blocks_returned, complete, next}`。
  `cursor` 三种情形：非空页 = 本页首块地址；空页 = 回显调用方给的 `--cursor`；
  两者都没有时 = 函数入口 RVA。越界游标返回空页 + `complete: true`；落在块内的
  游标回退到**包含它的块**；`next` 只在 `complete: false` 时非空，且一定是块首地址。
  **越界判据**：越过**最后一个块**即越界（包含函数体内未解码的尾巴）；`cursor` 小于首块但
  在体内时仍从第一页开始。
  **哪些数组分页**：`nodes` / `edges` 按页切；`symbols` / `layout` / `incomplete`
  **每页都是整函数的**（不随 `--page-size` 缩小）。消费方不要按「所有数组都切页」读。
  `edges` 的切法 = **源块（`from`）落在本页**；目标可以在页外，它的 node 在别的页里。
- `layout` = `{rank, order}`。`rank` 是**最长路径分层**的层号（回边不参与分层），
  同层的块并列；`order` 是层内按地址升序。`rank` 的键是十六进制**字符串**，
  **键序无语义**。删掉整段不影响语义。

## node

`{id, start, end, insn_count, terminator, branch_cond?}`

`id` = 块首地址，全文档唯一且跨页稳定；**非 `external` 时** `edge.to` 只引用它。

`terminator` = `{kind, insn, mnemonic?, target?}`，`kind` ∈

| 值 | 含义 |
| --- | --- |
| `fallthrough` | 块尾没有控制流指令 |
| `cond-branch` | 条件分支 |
| `jump` | 无条件直接跳转 |
| `indirect-jump` | 寄存器 / 内存目标的间接跳转 |
| `call` | 直接调用 |
| `indirect-call` | 间接调用 |
| `return` | 返回 |
| `trap` | 显式陷阱（`int3` 一类） |
| `invalid` | 架构定义的未定义指令（`ud0/ud1/ud2`）；**解码截断不产出本值** |

`terminator.insn` 一般 = 终结指令地址。唯一的例外是 `truncated` 时的末块：它是**最后一条
已解码指令的地址**（例如 `node 0x1120 end 0x112d terminator.insn=0x1120`），不是块尾地址 ——
非法指令本身没有被解码成指令，它只体现在 `block.end` 上。

> **覆盖口径**：本版语料里 `truncated=true` 的条目共 **10 个**（5 条车道）：
> `{x86_64,x86}-windows-gnu/{O0,O2}/libexports.dll` 各 2 个（`exported_rodata`、
> `__mingw_module_is_dll`），以及 `x86-windows-gnu/-O0/indirect.exe` 的 `sub_7cdb4` / `sub_7cdb8`。
> 零漂移门**正对这 10 个条目做逐字节比较**，所以这条例外被语料覆盖，不只是合成夹具。

## edge

`{from, to, kind, insn, via, external?, table?, confidence?}`

`edge.insn` 是产生这条边的**指令**地址。例外：`exception` 边是函数级事实，没有
「产生它的指令」，取受保护区间起点（即函数入口，也就是 `from`）作为锚点。
`kind` ∈ `fallthrough` / `cond-true` / `cond-false` / `jump` / `indirect` / `call` /
`exception`。`via` ∈ `direct` / `jump-table` / `exception-directory`。

- `to` **总是块首地址**，除非 `external: true`。跳转表手臂若落在块内部，已归到
  包含它的块首；确实不在任何块内才标 `external`。
- `table` = `{base, index, arms_dropped}`。`index` 是**去重排序后**的手臂序号，
  **不是源表槽位偏移**：同一目标去重后序号会重编号。要按源表定位请从 `base`
  自行遍历。
- `confidence` 对**绝对表**有意义（命中比例）；相对表恒为 100，只表示「表被认出
  来了」（它是历史文本语义，会被印进伪 C 注释，不改）。部分恢复这个事实看
  `arms_dropped` 与 `incomplete[]` 两条。
- `return` / `trap` / `invalid` **不发边**（没有可寻址目标）。
- **两种表的扫描不对称（本版契约）**：两者都在第一个越界项处收尾 —— 那通常是紧跟表
  后面的数据（格式串 / 指针表），不是手臂。区别在于收尾**之后**：
  - **相对表**带**中段前探**：越过越界项再看 8 项（`RELATIVE_GAP_LOOKAHEAD`）。若在
    窗口内重新命中体内目标，说明那次越界是**表中段的空洞**而不是表尾：跳过的槽位记进
    `arms_dropped`（**可达** `> 0`），并继续收下后续手臂。代价是多恢复的手臂会改变
    伪 C 里 `goto L_…; /* switch arm */` 的条数 —— 这是本版**有意**放宽的契约，见
    「零漂移门与允许列表」。
  - **绝对表没有前探**：它的 `confidence` 分母含收尾 miss，而那个数被印进伪 C 注释，
    前探会改文本。所以绝对表的 `arms_dropped` **恒为 0**。

## incomplete

`[{at, reason, insn?}]`，`reason` ∈

| 值 | 何时出现 |
| --- | --- |
| `indirect-jump-unrecovered` | 间接跳转且跳转表没恢复出来 |
| `decode-stop-invalid` | 解码在非法指令处停下 |
| `branch-outside-body` | 分支目标落在函数体外 |
| `jump-table-partial` | 跳转表的恢复不完整。判据 = `arms_dropped > 0` **或** `confidence < 100`。**两条都可达**：相对表因中段空洞记出 `arms_dropped > 0`（真丢了手臂）；绝对表因收尾 miss 使 `confidence < 100`（已接受的已知假阳性——分母保留历史语义） |
| `falls-through-end` | 块尾顺延到了函数体末尾 |
| `body-unreadable` | 函数体读不出来 |
| `call-target-unresolved` | 调用没有静态目标（`syscall` / `call far`），**或被调地址落在未解码尾巴里、调用边被丢弃** |
| `jump-target-unresolved` | 跳转没有静态目标（`jmp far` 的 EA 形态），**或目标落在未解码尾巴里、边被丢弃** |

**不变量**：除 `return` / `trap` / `invalid` 外，每个终结符必须有出边或一个洞。

## symbols

`[{addr, name, kind, source}]`，`kind` 目前只发 `function`（函数入口 + 符号表里的
直接调用目标）。`source` 是证据短名（`sym` / `pdb` / `pdata` / …）。

## 零漂移门与允许列表（评审契约）

`tools/zerodrift.py` 拿当前 head 与基线逐车道比伪 C 的**字节**。相对表中段前探首次让
伪 C **有意**变化，所以门的判据随之收窄：

- **允许列表内可不同，其余仍逐字节相同。** 允许列表 = `crates/decomp/tests/golden/arm_manifest.txt`
  的**车道列**（第 1 列）。被允许的差异逐条打印 `ALLOW: <lane>` 并计入 `ALLOWED=`。
- **列表外的任何差异仍然硬失败**：`FAIL: <lane> drifted outside the allowlist`，rc=1。
  rc=1 另有几种**与允许列表无关**的来源（都在 `run_gate` 里）：单侧失败、枚举容器数与
  `EXPECTED_FIXTURES` 不符、语料形态摘要与 `EXPECTED_CORPUS` 不符、有车道两侧都失败被跳过。
  rc=2 是用法 / provenance / 基线导出 / head 导出 / 清单缺失，rc=4 是门自己坏了（构建失败、
  模块宽于 `DECOMPILE_LIMIT`、导出与 commit 不符、kind 与 arch 不一致）。
- 汇总行里的 `OK:` 语义 = 「没有列表外差异」（`UNLISTED=0`），**不是**「`DIFF=0`」。
  形如 `OK: FIXTURES=<n> SAME=<n> DIFF=<n> ALLOWED=<n> UNLISTED=0 SKIPPED=0 ALLOWLIST=<n> …`，
  其中 `ALLOWLIST` = 清单的**车道数**（不是行数：一行 = 一个函数，一条车道可有十几行）。
- **允许的单位是车道，门不判差异成因。** 列内车道上任何伪 C 漂移都进 `ALLOWED` ——
  包括与跳转表无关的改动。所以 `ALLOWED=20` 只说明漂移落在声明的车道上，不说明漂移
  是前探造成的。
- **清单随 head 交付，所以实现与清单同改时，门加上同头的 Rust 测试只证明自洽。** 它能证明「这个 head
  与基线的差异**全部落**在它自己声明的车道上」，不能分辨「有意放宽」与「自洽地一起改大」。同一 PR 里的
  三条 Rust 测试（逐行复算 `every_manifest_row_is_a_measured_drift_function`、整语料完备性
  `the_manifest_lists_every_drift_function_in_the_corpus`、规模硬断言 `EXPECTED_MANIFEST_LANES` /
  `EXPECTED_MANIFEST_ROWS` / `EXPECTED_CORPUS_CONTAINERS`）是**同头第二道复算**，不是独立证据：期望值
  由同一个 head 的生产函数现算，所以把前探窗口 8 → 12 并同步重算清单，门与这三条会**同时全绿**（复核
  实测）。真正的独立证据只有三条：与**固定基线**的比较（Δ 面看得见）、人工读实现与清单增量、以及四条
  `-O2` 金样（只在那几条车道被波及时才响）。
- 允许列表随 head 一起进 `git archive`：门读的是**被审对象自己交上来的**声明；
  清单缺失 = rc=2（门坏了），不是「没有允许」。
- 清单每一行由 `kotama-decomp` 的 `every_manifest_row_is_a_measured_drift_function` 复算：
  同一进程内用生产前探窗口（`jump_table::recover`）与 `recover_with_lookahead(.., 0)` 各恢复
  一次，**臂数不同**才算漂移函数，且实测值必须等于清单里的 `rva` / `base:arms`。
  所以清单不是「抽样快照」：关掉前探，任何一行都立刻不再漂移。
- `--selftest` 由 master（#219）的二十态扩到**二十六态**，新增六条都钉允许列表：只取车道列
  （21）、`judge_diffs` 分流（22）、汇总行前缀与退出码（23），以及**三条整门态**（24 列内漂移
  → rc=0 且打 `ALLOW:` / 25 列外漂移 → rc=1 且打 `FAIL:` / 26 head 里没有清单 → rc=2
  且在**任何构建之前**退出）。24-26 走的是生产路径（`allowlist=None`，从 head 导出读清单），
  因此上一轮那条「纯函数被钉住、调用点不在自测面内」的边界在本 PR 里**已经被钉掉**。

**边界**：`emit_text` 对**同一份 CFG** 的输出仍与拆分前逐字节相同；变的是 CFG 本身在某些
车道上多出手臂。四条 `-O2` 金样车道（`switch` / `loops` / `indirect` / `libexports`）不在
漂移面内，它们的金样仍逐字节钉住拆分前的文本。

## 本波未实现（消费者不要按规格书假设存在）

- `source_map`（行级映射需读 DWARF / PDB 行表）
- `nodes[].insns`（逐指令）：**未实现，也没有对应旗标**（`--cfg-insns` 不存在）
- `layout.loops`（回边清单）

以上字段**不会出现**在 `kotama.cfg/1` 的输出里；按不变量 1 忽略即可。
