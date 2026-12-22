# kotama.pseudo/1 — 函数伪 C 数据契约

> 本文是 `kotama pseudo` 输出格式的**唯一家**。改动字段 / 语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 顶层

```
schema, module, function, uri, text
```

- `schema` = `"kotama.pseudo/1"`（结构不兼容才加一）。
- `module` 与 `kotama.cfg/1` / `kotama.functions/1` 的 `module` **同一份形状**（`{id, container, arch, bitness, base}`）。
- `function` 是 `kotama.functions/1` 的行（`FunctionRowJson`：`rva` / `name` / `size` / `size_inferred` / `evidence[]`）。
- `uri`：函数身份（`kotama://<模块 id>/<rva hex>`，无 `0x` 前缀的小写 hex——与 `kotama.cfg/1` 的 `function.uri` 同）。
- `text`：伪 C 原文（`emit_text` 的输出，**不裁剪**；截断与洞由文本自己写明）。

## 确定性

同一输入两次输出**逐字节相同**（无时间戳、无随机）。

## 选函数

`--function <rva>`（`0x` hex 或十进制）：按 RVA 选中该函数（函数体内的地址也算命中，同 `kotama cfg`）；
缺省 = 发现的第一个函数。找不到时退出 2（`kotama: no function at …`）。

## 没有的东西

- 不含 CFG 结构（块 / 边 / 洞）：那是 `kotama.cfg/1`；伪 C 是它的文本视图。
- 不含坐标、像素、颜色。

## 前向兼容

1. 消费者**必须忽略不认识的成员**。
2. 只有「删字段 / 改语义 / 改类型」才升 `/N`；加字段不升版。

## 谁产生它

- `kotama pseudo <path> [--function <rva>]`（CLI）。
- `kotama-cfg::pseudo(&LoadedModule, Option<u64>)`（库投影）。

JSON 形状由 `kotama-contract` 承载（`crates/contract/src/pseudo.rs`；TS 绑定自动生成，禁手写）。
