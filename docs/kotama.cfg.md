# kotama.cfg/1 — 控制流图数据契约

> 本文是 `kotama cfg` 输出格式的**唯一家**。改动字段 / 枚举语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 坐标与确定性

- 地址一律小写 `0x%x` **字符串**（64 位 RVA 装不进 JS 的 53 位安全整数）。
- 节点按 `start` 升序；边按 `(from, kind 短名, to, insn, via 短名, 槽位)` 升序；
  `incomplete[]` 按 `(at, reason)` 升序。同一输入两次输出**逐字节相同**。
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

- `module` = `{id, container, arch, bitness, base}`。`container` 取 `elf64` /
  `elf32` / `pe64` / `pe32` / `macho64` / `macho32` / `coff` 等（容器名，不是
  「elf / pe」二值）。
- `function` = `{uri, rva, name, size, covered, size_inferred, truncated, evidence[],
  bounds{trust, limit}}`。`size` 是条目声称的长度（`size_inferred` 时为推断值）；
  `covered` 是 CFG **实际覆盖**的字节数（= `bounds.limit - rva`）。两者在推断边界
  下可以不一致，消费方按 `covered` 判断覆盖范围。
- `page` = `{cursor, blocks_total, blocks_returned, complete, next}`。越界游标返回
  空页 + `complete: true`；落在块内的游标回退到**包含它的块**；`next` 只在
  `complete: false` 时非空。
- `layout` = `{rank, order}`。`rank` 是**最长路径分层**的层号（回边不参与分层），
  同层的块并列；`order` 是层内按地址升序。`rank` 的键是十六进制**字符串**，
  **键序无语义**。删掉整段不影响语义。
`page.cursor` 有三种情形：非空页 = 本页首块地址；空页 = 回显调用方给的 `--cursor`；
没有给游标且函数没有块 = 函数入口 RVA。`next` 只在 `complete: false` 时非空，且一定是一个块首地址。

## node

`{id, start, end, insn_count, terminator, branch_cond?}`

`id` = 块首地址，全文档唯一且跨页稳定；`edge.to` 只引用它。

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

1. `exception` 边的锚点取受保护区间起点（函数入口），不是某条 call。
2. `truncated` 时末块的 `terminator.insn` 是**最后一条已解码指令的地址**
   （例如 `node 0x1120 end 0x112d terminator.insn=0x1120`）。它**不是**块尾地址，
   因为非法字节本身没有被解码成指令。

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
  来了」。部分恢复这个事实看 `arms_dropped` 与 `incomplete[]`。
- `return` / `trap` / `invalid` **不发边**（没有可寻址目标）。

  **相对表的边界**：跳转表扫描在第一个越界项处收尾（那通常是紧跟表后面的数据，
  不是手臂），所以相对表不会产出 `arms_dropped`，也不会报 `jump-table-partial`。
  表中段若真有解不出的槽位，本版**不检测**——那需要中段前探 + 手臂复活，属独立能力。
  解码截断**不**产生 `invalid`：它只置 `function.truncated` 与 
  `incomplete[]` 的 `decode-stop-invalid` 洞，末块终结符保持解码到的东西。

## incomplete

`[{at, reason, insn?}]`，`reason` ∈

| 值 | 何时出现 |
| --- | --- |
| `indirect-jump-unrecovered` | 间接跳转且跳转表没恢复出来 |
| `decode-stop-invalid` | 解码在非法指令处停下 |
| `branch-outside-body` | 分支目标落在函数体外 |
| `jump-table-partial` | 跳转表有解不出的槽位（`arms_dropped > 0`）。**只有绝对表**会触发；相对表的部分恢复本版不检测（见下） |
| `falls-through-end` | 块尾顺延到了函数体末尾 |
| `body-unreadable` | 函数体读不出来 |
| `call-target-unresolved` | 调用没有静态目标（`syscall` / `call far`） |
| `jump-target-unresolved` | 跳转没有静态目标（`jmp far` 的 EA 形态） |

**不变量**：除 `return` / `trap` / `invalid` 外，每个终结符必须有出边或一个洞。

## symbols

`[{addr, name, kind, source}]`，`kind` 目前只发 `function`（函数入口 + 符号表里的
直接调用目标）。`source` 是证据短名（`sym` / `pdb` / `pdata` / …）。

## 本波未实现（消费者不要按规格书假设存在）

- `source_map`（行级映射需读 DWARF / PDB 行表）
- `nodes[].insns`（逐指令；`--cfg-insns` 未接线）
- `layout.loops`（回边清单）

以上字段**不会出现**在 `kotama.cfg/1` 的输出里；按不变量 1 忽略即可。