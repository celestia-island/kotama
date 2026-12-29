# kotama.scan/1 — 扫描结果数据契约

> 本文是桌面 `scan_start` / `scan_next` 命令输出格式的**唯一家**。改动字段 / 语义时改这里；
> 前端与其它消费者只读这里，不读 PR 描述。

## 顶层

```
schema, scan_id, hits, count, truncated, unreadable_pages
```

- `schema` = `"kotama.scan/1"`（结构不兼容才加一）。
- `scan_id`：`scan_start` 铸造的扫描 id；`scan_next` 沿用同一个 id。
- `hits`：命中地址数组，每项是小写 `0x%x` 字符串（不是 JSON number：64 位地址不进 JS number）。
- `count`：命中数（= `hits.len()`，JSON number）。
- `truncated`：候选集是否撞过命中上限（`MAX_HITS`）；为 true 时 `hits` 只是前缀。
- `unreadable_pages`：读不进来的页数；这些页上的候选集不完整，与 `truncated` 分开报。

## 来源与规则

- 桌面 `scan_start` / `scan_next` 命令：第一次 `scan_start` 会通过 `kotama-server` 打开该 pid 的只读会话
  （`s<pid>`），再调用 `tools/call` 的 `scan_start` / `scan_next`；desktop 把工具返回的同名 JSON 加上
  `schema` 后按本契约发给 UI。
- `scan_next` 的 `kind` 是 `unchanged | changed | increased | decreased`；`times` 可选，1..=16，缺省 1。
- `truncated` 与 `unreadable_pages` 都只陈述「不完整」，但原因不同：前者是命中上限保险丝，后者是读页失败；
  视图必须分开显示。
- 单次结果内 `hits` 按地址升序、无时间戳；活体内存会变，两次扫描的结果不保证相同。

## 没有的东西

- 不含被扫描的值、值类型或新旧值：类型由首次 `scan_start` 的 `kind`（u32 / i32 / u64 / f32 / bytes）决定，
  值由调用方自己保存。
- 不含目标进程名与模块字段；`hits` 本身就是目标进程的**绝对虚拟地址**（不是 RVA），结果没有单独的基址字段。

## 桌面命令参数（Tauri wire）

- `invoke("scan_start", { pid, kind, value })`：`pid`、`kind`、`value` 都是**字符串**；`kind` 是 `u32 | i32 | u64 | f32 | bytes`。`u32`/`i32` 接受十进制或小写 `0x` 十六进制（`i32` 可带负号）；`f32` 接受有限的十进制数；`u64` 接受十进制或小写 `0x` 十六进制，仍以字符串形式转发给服务器；`bytes` 为非空 hex 字符串（具体 hex/长度校验由服务器给出错误）。
- `invoke("scan_next", { scan_id, kind, times? })`：`scan_id`、`kind` 是字符串；`times` 是可选数字（1..=16）；`kind` 是 `unchanged | changed | increased | decreased`。

## 前向兼容

1. 消费者**必须忽略不认识的成员**。
2. 只有「删字段 / 改语义 / 改类型」才升 `/N`；加字段不升版。

## 谁产生它

- `kotama-desktop` 的 `scan_start` / `scan_next` Tauri 命令（`crates/desktop/src/scan.rs`），以及消费它的扫描视图（`crates/desktop/ui/src/ScanPage.vue` + `scan.ts`）。
- `kotama-server` 的 `tools/call` `scan_start` / `scan_next` 返回同一组字段（尚无 `schema`；桌面命令补上）。
- CLI `kotama live scan` 的 JSON 输出共享 `hits / count / truncated / unreadable_pages` 四个字段（不带
  `scan_id` / `schema`，按 CLI 输出格式）。

JSON 形状由 `kotama-contract` 承载（`crates/contract/src/scan.rs`；TS 绑定自动生成，禁手写）。
