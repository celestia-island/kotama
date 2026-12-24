# kotama.hex/1 — 映像字节窗口数据契约

> 本文是 `kotama hex` 输出格式的**唯一家**。改动字段 / 语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 顶层

```
schema, module, rva, len, bytes, segment
```

- `schema` = `"kotama.hex/1"`（结构不兼容才加一）。
- `module` 与其它三个契约的 `module` **同一份形状**（`{id, container, arch, bitness, base?}`——`base` 可选，活体投影缺省，#258）。
- `rva`：窗口起点，小写 `0x%x` **字符串**。
- `len`：**实际读到**的字节数（JSON number）——不是请求值。少于请求的 `len` 表示窗口越过了已映射段的尾部，被诚实截掉，不补零。
- `bytes`：小写 hex 字符串，每字节两个字符，长度恒等于 `2 * len`。
- `segment`：覆盖 `rva` 的那个节 `{rva, size, read, write, execute}`——**任何有字节背书的节**（含 `.rodata` / `.data` 等非可执行节），权限位是真实的；`null` = 起点不在任何有字节背书的节里（ELF 头、`.bss` 这类无背书的节、映像外），此时 `len` 为 0。

## 读窗口的规则

- 请求的 `len` 在 `1..=65536`（与 `live_read` 同上限）；0 或超限是参数错误，不是空窗口。
- 从 `rva` 起读到请求的 `len` 或**当前节的尾部**（取小）。文件地址空间按节（PE 段 / ELF 节）背书，一次读必须完整落在一个背书范围内；所以：起点不在任何**有字节背书**的节里（ELF 头、`.bss` 这类 NOBITS 节、节间空隙）→ 读 0 字节；窗口越过节尾 → 诚实截到节尾，**不跨节续读**（跨节会假装连续）。读 0 字节不是错误，`len` 为 0、`bytes` 为空。想看 ELF 头这类不在节里的字节，本工具读不到（地址空间按节背书是既有设计）。
- 同一输入两次输出**逐字节相同**。

## 没有的东西

- 不含 ASCII 列、不含地址栏：那是渲染器的事；本契约只给字节。
- 不含「哪个函数/节包含这个地址」——要函数用 `kotama.functions/1`，要节用 `kotama analyze`。
- 不含坐标、像素、颜色。

## 前向兼容

1. 消费者**必须忽略不认识的成员**。
2. 只有「删字段 / 改语义 / 改类型」才升 `/N`；加字段不升版。

## 谁产生它

- `kotama hex <path> --rva <rva> [--len N]`（CLI；`--len` 缺省 256）。
- `kotama_cfg::hex_window(&LoadedModule, rva, len)`（库投影）。

JSON 形状由 `kotama-contract` 承载（`crates/contract/src/hex.rs`；TS 绑定自动生成，禁手写）。
