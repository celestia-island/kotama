# kotama.cfg/1 — 控制流图数据契约

> 本文是 `kotama cfg` 输出格式的**唯一家**。改动字段 / 枚举语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 坐标与确定性

- 地址一律小写 `0x%x` **字符串**（64 位 RVA 装不进 JS 的 53 位安全整数）。
  **两个例外**：`uri` 里的 RVA 是无前缀小写 hex（`kotama://<32 字节 id>/14b0`）；
  `module.id` 是 64 个 hex 字符（32 字节）的字符串，不是地址。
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

- `module` = `{id, container, arch, bitness, base}`。`container` 取 `elf64` /
  `elf32` / `pe64` / `pe32` / `macho64` / `macho32` / `coff` 等（容器名，不是
  「elf / pe」二值）。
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
  来了」。部分恢复这个事实看**绝对表的 `confidence`** 与 `incomplete[]`。
- `return` / `trap` / `invalid` **不发边**（没有可寻址目标）。
- **两种表的边界**：跳转表扫描在第一个越界项处收尾（那通常是紧跟表后面的数据，
  不是手臂），所以相对表与绝对表**都不会**产出 `arms_dropped`（本版两张表恒为 0）。
  表中段若真有解不出的槽位，本版**不检测**——那需要中段前探 + 手臂复活，属独立能力。

## incomplete

`[{at, reason, insn?}]`，`reason` ∈

| 值 | 何时出现 |
| --- | --- |
| `indirect-jump-unrecovered` | 间接跳转且跳转表没恢复出来 |
| `decode-stop-invalid` | 解码在非法指令处停下 |
| `branch-outside-body` | 分支目标落在函数体外 |
| `jump-table-partial` | 跳转表的恢复不完整。判据 = `arms_dropped > 0` **或** `confidence < 100`。**本版相对表与绝对表的 `arms_dropped` 均为 0**（`arms_dropped > 0` 不可达），实际触发只看 `confidence < 100`：相对表恒 100 不触发，绝对表因收尾 miss 进分母可 < 100 → 触发（已接受的已知假阳性） |
| `falls-through-end` | 块尾顺延到了函数体末尾 |
| `body-unreadable` | 函数体读不出来 |
| `call-target-unresolved` | 调用没有静态目标（`syscall` / `call far`），**或被调地址落在未解码尾巴里、调用边被丢弃** |
| `jump-target-unresolved` | 跳转没有静态目标（`jmp far` 的 EA 形态），**或目标落在未解码尾巴里、边被丢弃** |

**不变量**：除 `return` / `trap` / `invalid` 外，每个终结符必须有出边或一个洞。

## symbols

`[{addr, name, kind, source}]`，`kind` 目前只发 `function`（函数入口 + 符号表里的
直接调用目标）。`source` 是证据短名（`sym` / `pdb` / `pdata` / …）。

## 本波未实现（消费者不要按规格书假设存在）

- `source_map`（行级映射需读 DWARF / PDB 行表）
- `nodes[].insns`（逐指令）：**未实现，也没有对应旗标**（`--cfg-insns` 不存在）
- `layout.loops`（回边清单）

以上字段**不会出现**在 `kotama.cfg/1` 的输出里；按不变量 1 忽略即可。
