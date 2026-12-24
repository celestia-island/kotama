# kotama.functions/1 — 函数表数据契约

> 本文是 `kotama functions` 输出格式的**唯一家**。改动字段 / 语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 顶层

```
schema, module, count, functions[]
```

- `schema` = `"kotama.functions/1"`（结构不兼容才加一）。
- `module` 与 `kotama.cfg/1` 的 `module` **同一份形状**（`{id, container, arch, bitness, base?}`），
  两处不各说各话：`id` 是模块内容指纹（64 个 hex 字符，不是地址），`base` 是小写 `0x%x` 地址字符串、**可选**（活体投影缺省，#258——见 `kotama.cfg/1`）。
- `count` = `functions.len()`（JSON number）。
- `functions[]` 按入口 **RVA 升序**（`discover` 的输出已升序）。同一输入两次输出**逐字节相同**。

## 一行 `functions[]`

```
rva, name, size, size_inferred, evidence[]
```

- `rva`：入口 RVA，小写 `0x%x` **字符串**（地址）。
- `name`：符号名；未发现符号时是 `null`（字段始终出现）。
- `size`：条目声称的长度（字节，JSON number）。`size_inferred` 为真时是推断值（到下一个条目的距离），常偏小。
- `size_inferred`：长度是否来自推断（到下一个条目的距离）而不是精确边界；精确边界来自 `sym` / `dynsym` / `dwarf` / `pdb` / `pdata` / `eh_frame`。`unwind` 只加证据、不设 `size`。
- `evidence[]`：证据短名（`Evidence::short()` 的 14 个值：`sym` / `dynsym` / `dwarf` / `pdb` / `pdata` / `unwind` / `eh_frame` / `entry` / `call` / `pointer` / `immediate` / `function_starts` / `tls_callback` / `prologue`），**open enum**，按枚举序（不是字典序）。

## 没有的东西

- **不含 CFG**：块与边是 `kotama.cfg/1` 的事（建 CFG 对上千函数的二进制太贵）。
- 不含 `covered` / `bounds` / `truncated`（那三个要建 CFG，只在 `kotama.cfg/1` 的 `function` 里）。
- 不含坐标、像素、颜色。

## 前向兼容

1. 消费者**必须忽略不认识的成员**。
2. 不认识的枚举值按 `unknown` 渲染，不得拒绝整个文档。
3. 只有「删字段 / 改语义 / 改类型」才升 `/N`；加字段与加枚举值**不升版**。

## 谁产生它

- `kotama functions <path>`（CLI）。
- `kotama-cfg::functions(&LoadedModule)`（库投影；`kotama cfg` 的 `project` 同一步 `load_module`）。

JSON 形状由 `kotama-contract` 承载（`crates/contract/src/functions.rs`；TS 绑定自动生成，禁手写）。
