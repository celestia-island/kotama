# AGENTS.md — kotama 不变量

> 规则本体来自工作区 `/mnt/codespace/AGENTS.md`；本文件只写本仓特有、且**改动时应先读**的约束。

## 提交署名

- 作者/提交者一律 = 伊欧 `<langyo.china@gmail.com>`。
- 智能体经手的提交追加尾注 `Co-authored-by: demiurge <demiurge@celestia.world>`——额外署名，不顶替作者。

## 分支与远端（2026-11-24 起开源）

- `origin` = `github.com/celestia-island/kotama`（公开仓）；`master` 单主干，只经 PR + squash merge 前进。
- 迭代一律经 `wt_new.py` 新建 feature worktree/分支；本地 `dev` 分支已随收敛删除。

## 许可边界（硬约束）

- 本仓许可 = SySL 1.0（`LICENSE`）。
- **禁 AGPL / GPL / LGPL 的 Rust 依赖**：`deny.toml` 的 allow-list 是判据，`just licenses` 必须绿。
- **外接反编译引擎一律独立进程**：Ghidra headless（Apache-2.0）只经子进程与文件交互，不链接、不 vendored、
  不进本仓树。若将来引入 Frida-gum 这类上游 C 库，按工作区「vendored 上游副本」登记。
- **参考实现是参考，不是依赖**：`retour`（BSD-2-Clause）允许读实现与抄结构；抄进本仓的代码就是本仓代码，
  PR 里写明出处与改动点。直接依赖一个预发布线需要理由（`dep-spec` 的预发布豁免）。

## 通用性边界（硬约束，2026-11-26 起）

- **本仓只收通用能力，禁入任何具体作品/引擎世代的专属内容**：模块名、类型名、特性名、CLI 子命令、
  文档与注释、测试夹具一律**按格式命名**（如 SWF / DDS / TGA），不得出现作品名、系列名、
  工作室名或「某某代引擎」之类的指向。
- **引擎/工作室专属格式一律放 `examples/engine-formats`**（非发布学习 crate，`publish = false`，带独立
  `engine-formats-cli` 二进制），**不进 `kotama-resource` 正式包、不进正式 CLI 子命令**。正式包只保留
  厂商中立格式（SWF / VBS / DOS COM / DDS / TGA）。这样工具包不会被误读为针对某个产品。
- 具体目标的适配代码**刻意留到接触该工程时按需编写**，落在本仓之外；本仓不预留、不备份、不 vendored。
- 提交前自查已机械化：`just genericity`（= `tools/genericity_scan.py` + 自测）扫 rs/toml/md/json/yml/py/ts/js/c/cpp/h，作品名/系列名/工作室名/引擎世代的词表在脚本里显式列出、可审计；`examples/engine-formats` 是唯一允许命中的位置。该配方已进 `just gate`，命中即红。新增禁词改脚本，不靠记忆。
- 违反此边界的改动按许可越界同级处理：先删干净、再讨论泛化。

## 门禁

`just gate` = `cargo fmt --check` → `cargo clippy --workspace --all-targets -- -D warnings`
（外加 `kotama-resource` / `kotama-cli` / `kotama-engine-formats` 三个 `--all-features` 腿）→
`just genericity`（作品名扫描 + 自测）→ `hook-body-lint` → `fixture-selftest` →
`skip-audit-selftest` → `bench-selftest` → `cargo test --workspace` → `cargo deny check licenses bans sources`。`just skip-audit`（gate 后跑）不只审 skip 白名单，**也判运行绿**：非零退出、任何 `test result: FAILED` 行、`error: <lane> failed`（test / doctest / bench——没打 summary 就死的二进制；红报告点名要重跑的 lane）、行首裸 `FAILED.`（summary 前缀被并发输出吃掉）、或零测试通过都是红审计（2026-12-25 前只读 skip 行——红二进制 / 空 shim 只要 skip 都在白名单就答 ok）。

- **一台台架绿不等于另一台绿**（2026-11-29 实踩）：`#[cfg]` 出来的平台专属代码只在本平台编译——
  #192 的 `kotama-host` 在 Windows 全绿、在 Linux 编不过（`alloc_remote` 只有 `cfg(windows)` 函数体；
  `hook_e2e.rs` 缺文件级 `cfg`），#187–#192 没有一个在 Linux 上验证过。合并前在**两个台架**各跑一次
  `cargo clippy --workspace --all-targets`，门禁至少在一侧全跑。
- **Linux 台架**没有 `just` 也没有 `python` 别名：按 `justfile` 配方逐条用 `python3` 手工执行；
  `KOTAMA_REQUIRE_FIXTURES=1` 让各 crate 的 `fixture()` 在夹具缺失时失败而不是跳过（只约束走这个
  辅助函数的测试），`KOTAMA_ZIG` / `KOTAMA_WINE` 指向下文的路径。**多车道候选**（同一测试接受 msvc
  或 gnu 两对之一）按**存在性**探每条车道；一条都不在时才把 `fixture()` 问给**每台主机都能造**的那条
  车道——对造不出的车道问它会在回退之前就 panic，于是「缺的构建」与「走错车道」分得开。必答的是
  **一整对**（映像 + 伴生 PDB，两者都须是普通文件、不跟随 symlink）：缺哪半点名哪半，半在位但不是
  普通文件则报错点名那条车道的目录；不设 `KOTAMA_REQUIRE_FIXTURES` 则 skip，并在文案里说明是哪一半在。

`ci.yml` 仅 `workflow_dispatch`（编译 + deny 道，自托管 runner）；`depspec-lint` / `family-versions` /
`verify-versions` 在 `master` 推送时跑。

## 代码边界（crate 契约）

- **上游优先，不搓轮子**（2026-12-23 用户裁决）：写任何基础设施之前先查 `_ledger/upstream-capabilities.md` 与 kirino / plana / evernight——配置走 `kirino-config`，远程执行 / 终端 / 屏幕流走 evernight（单一 `/ws` JSON-RPC：`Command.Exec` / `SSH.Exec` / `SSH.Spawn` / `Terminal.Spawn` / `RDP.*`），传输走 plana。上游缺的能力**先在上游实现**再消费，本仓不另写一份。只有属于本仓领域的概念（对目标进程的能力、映像投影）才落在这里。
- 根包 `kotama`（`src/lib.rs`）：纯身份与数据（模块指纹、函数身份、地址空间 trait）。
  **无 I/O、无 `unsafe`**。是库形态的唯一入口——外部以库调用 kotama 时依赖的就是它。
- 静态管线（`scan` / `lift` / `decomp`）：输入 `AddressSpace`，输出可序列化事实；**必须确定性**
  （排序稳定、无时间戳、同一输入两次输出逐字节相同），否则差分与知识库复用全部失效。
  **回看前一字节必须带守卫**（`offset >= 1 && matches!(bytes[offset - 1], …)` 或 `bytes.get(offset - 1)`）：执行段第一个字节前面没有字节，`bytes[offset - 1]` 在段首对 `usize` 下溢（debug 报 subtract overflow、release 报 `index out of bounds`，都是 rc=101；clippy 抓不到——L14638 是 14 处回看漏的 1 处）。**但段首本身就是边界**（与 `has_structural_boundary` 的「或节首」同一条规则）：`offset == 0 ||` 是语义不是补丁，`.plt.got` 首项就是 `jmp [iat]`，要认。
- `kotama-payload`（注入载荷，cdylib + rlib）：登记点（`.init_array` / DllMain）**只做登记**——
  Linux 用裸 `pthread_create` 起线程（loader lock 里不碰 std 锁）；后续 hook 回调内**禁止**
  分配、加锁、I/O 与阻塞（lock-free ring 车道随 hook 原语引入）；写方法与宿主 capability
  门禁成对开放。
- `kotama-host`：会话与注入。**唯一**打开目标进程句柄的地方（`TargetProcess` / `Session`）；两个**静态孪生**（2026-12-25，无进程、任何平台）：`file_functions(path)`（`discover` 对解析后的文件，= `TargetProcess::module_functions` 的静态侧）与 `file_evidence(path, rva, rule)`（`origin`，= `evidence_origin` 的静态侧）——文件的符号 / unwind 表在、活体没有；`file_evidence_of(&LoadedModule, rva, rule)` 对调用方已装载的模块（**带伴生 PDB**）——server 的 `evidence_get` 走它；host 重导出 `LoadedModule`（registry 经它命名）。`Session::module_facts(module_id)`（`TargetProcess::module_facts`）给一个活体模块的 ELF 事实：容器 / 架构 / 入口 / PT_LOAD 段 / `DT_NEEDED` 库名 / 符号级导入名——**从程序头与 PT_DYNAMIC 读**（`LiveElf` + `dynamic_info(file_image)`），从目标**现在**的内存读、不读磁盘。**活体 ELF 没有节头表**（在文件末尾的 non-LOAD 区、不映射）：节级名字、symtab 不可得；但 **PT_DYNAMIC 里的 dynsym 是可读的**——`dynamic_info(file_image)` 按程序头读 `DT_NEEDED`（库名）与**真正的导入**——`DynamicInfo.imports` 只收 GOT 形重定位所指、且 dynsym 条目 **undefined**（`st_shndx == 0`）的符号名（排序去重、不带库名）；`symbol_relocations` 仍是全部 GOT 槽（PIC 对自身定义的全局也走 GOT——对一个共享库，槽里大半是它自己的符号；`time_probe` 要的是槽，不要这个判定）。`ModuleFacts` 的 `imports` 来自前者。`object` 的 imports/exports/dynsym 全经 `SHT_DYNSYM`，对活体恒空——`LoadedModule::parse(file_image)` 给不出 sections/imports（`file_image` 只够 `dynamic_info` 用）。要节级事实走磁盘文件（`kotama-cfg` 的 `load_module`）。`Session::module_functions(module_id)`：活体函数表——`discover_with(ScanView{…}, &LiveElf)`，与 CLI `live analyze` 同一条管线（节表取 PT_LOAD 合成的 `LOAD`、符号表全空，证据来自入口点 / 调用目标 / 指向可执行段的指针 / 序言目标——`.pdata` 是 PE 专属，活体 ELF 到不了）；`live_image(module_id)`（**公开**，`Session::live_image` 同）是 facts / functions 共用的定位半段（指纹反查 + 读时核 id），也给 CFG / 伪 C 的消费方：返回的 `LiveElf` 自带此刻的字节快照、不含句柄、可跨线程。`Session::write_module(module_id, rva, bytes)` 是 `write_apply` 那道门：按 `module_id` 反查映像基址、`rva` 从基址起算（`resolve_module` 与 `read_module` 同一口径），再经 `write_bytes` 的写描述符——**`ModuleInfo.base` 是可执行段起点、不是映像 bias**，rva 换算要用 `live_image().base`（#295 测试实证）。`Session::plan_hook(entry_module, entry_rva, hook_module, hook_rva)` 转发 `TargetProcess::plan_hook`（只读；非 Linux 桩 `Unsupported`）；`Session::evidence_origin(module_id, rva, rule)` 转发 `TargetProcess::evidence_origin`（`kotama_scan::origin::origin_with` 在此刻的活体映像上；非 Linux 桩 `Unsupported`）；`Session::trace_module(module_id, rva, duration)` 转发 `TargetProcess::trace_module`（INT3 断点计数；单次 `live_image` 同时给地址与段权限；只附加主线程，多线程目标 `TraceError::Refused`；断点只落在可执行段 `NotCode`；`attach` 内的线程守卫类型化 `AttachError::MultiThreaded` → `Refused`，`run` 的「停不下来」`RunError::Stuck` → `TraceError::Stuck`（无地址）；`Detach` 带 `DetachError`（host crate 根）——按构造无地址，恢复断点的带地址文案随 `HostError` 丢弃、不上线）。`live_elf` 模块**无条件**（`LiveElf` 是纯数据 + `AddressSpace`，任何平台可命名——registry 门 / server 处理器因此跨平台编得过）；全部构造 fn（`live_elf` / `live_elf_preferring` / `live_main_elf` / `parse_live` / `file_image` …）`cfg(linux)`。别的 crate 只能经 `Arc<Session>` 共享它已打开的句柄，不能自己再开。**开进程的机制只在 host**。发起方恰有两处：① **registry**（`Registry::open_read_only` / `Registry::open_write`：开+注册同点，grant 在那里构建——写会话入口 `session_open(write: true)` 走 `open_write`，grant `read_only + WriteMemory`，id `s<pid>w`）——一切面与服务路径的唯一入口；② **CLI 的 `live` 子命令**（既有事实：本地诊断直开直用，不经注册表）。新增发起方 = 契约事件，必须改本句。面（server）一律经 registry，不直接调 host（#254）。⚠️ `Session` 的写路径**不串行化**（Windows 上是改页保护→写→恢复的不可重入 RMW），跨任务共享时由调用方串行化写调用。
- `kotama-knowledge`：按 `FuncKey` 键的标注持久化。**唯一**持有持久化数据库的库 crate（redb 单文件，只经 `KvExecutor` 接缝做存储 I/O、`lacrymira-redb` 为今日唯一驱动）；**不**持目标进程句柄、不碰 `/proc` / 目标内存；依赖方向 `knowledge → kotama`（只读根包的 `FuncKey`），根包仍无 I/O。（文件 I/O 本身不是它的专利——`pack` / `backend-ghidra` / `proxy` / `host` 的库代码也读写文件。）
- `kotama-registry`：会话注册表——**唯一**回答「这个 id 能不能做这件事」的地方。持 host 打开的 `Arc<Session>`、发 `SessionRef`（不含句柄）、记审计（每次判定含拒绝）。**文件会话（2026-12-25）**：`open_file` 拒 `/proc`**两次**——按字面分量（不存在的 `/proc/x` 也答 `Proc`）和 `canonicalize` 之后（`/tmp/../proc/x`、symlink 进 /proc 都在解析后现形；首版只查字面，adv 四种绕过实测）——读进程内存 / 环境是活体会话的事，有 grant 有审计（用户裁决）；拒相对路径；**`MAX_FILE_BYTES` = 256 MiB**（`metadata.len()` 判、不读——`std::fs::read` 对无 EOF 的 proc 流无界，adv 实测 2.4 s 涨 2.47 GB）；`FileRef.path` 存解析后路径。**读门** `file_read_door(id)`：`ReadMemory` 经 `authorize_file` 后交出 **`FileOpen { reference: FileRef, reader: FileReader }`**——**门交出的是句柄，不是路径**（2026-12-27）：门里 `recheck` 解析 + `under_proc` + 路径 `stat` 判普通文件 / FIFO / 长度（**路径 stat 见 FIFO 不 open**——`open` 无写端的 FIFO 会阻塞）→ `O_NOFOLLOW | O_NONBLOCK` 打开（Linux；不跟最后一跳 symlink、**不阻塞**）→ **handle 上再核一遍**普通文件 / 长度（**stat→open 窗口里换成 FIFO 会 open、不阻塞、由 handle stat 拒**）；五个文件工具与 `file_module_id` 全部从 `reader.read()` 取字节、不再按路径 `std::fs::read`（2026-12-28 起**再进一步**：registry 在 `files` 表按句柄的 `(len, mtime)` **加伴生 PDB 的戳**缓存**已解析的模块**，命中即不读不解析（四个只要模块的工具；`module_overview` 仍整读一次取字节）；文件变了重读重解析并写回，写回只认路径，`close` 一并丢；同戳改内容答旧解析——与 `module_id` 缓存同一取舍；spec `tools/mutations/file-parse-cache.json`，M152–M156；戳在**读前**取、读后复查，读中被动就答但不记——这一步无单元钉；**内存**：每个打开着的文件会话常驻一份 `LoadedModule`（`data` 即文件字节 ⇒ 1× 文件大小，上限 `MAX_FILE_BYTES` = 256 MiB），无跨会话共享；**全局上限** `PARSE_CACHE_BYTES` = 256 MiB（按 `data` 之和计；LRU：单份超限不记、总量超限时最久没用的会话先失忆、下次重读；`close` 释放份额；spec `tools/mutations/parse-cache-cap.json`，M162–M167））（host `module_id_of` / `functions_of` / `evidence_of`、`kotama_cfg::load_module_from` 吃字节；server 的 `file_module` 不再自己读+解析：四个只要模块的工具走 registry `file_module`、`module_overview` 走 `file_module_with_bytes`（一次门、一次读，解析走缓存）)。**`open_file` 的初次指纹也从句柄读**（`FileStamp::of_handle` + `reader.read()`——首版丢掉 handle 后按路径重读，seam 的 open 追踪抓到一次无 flag 的 open）。**`read` 自己也判界**（2026-12-28）：`FileReader::read` 读到超过 `MAX_FILE_BYTES` 就答 `FileReadError::TooLarge { size, max }`——门判完之后才长过界的文件不被当成「前缀就是文件」答（`take(MAX + 1)` 多读的那个字节既是判据，也是无 EOF 文件的止步；Display = `the read went over the bound: <size> bytes, at most <max>`）。M129（删判界）/ M130（`take` 只取到界本身、判据字节永不读到）/ M131（`take` 整个去掉、答整个长过的文件）/ M132（`>` 写成 `>=`——恰好等于界的文件被拒）都 CAUGHT；**恰好等于界的文件读得出整个**（registry `a_file_exactly_at_the_bound_is_read_whole`——at-bound 既有钉只走门不走 `read()`，读侧这一半原本是钉洞，adv 抓的）；registry 钉 `a_file_that_grew_after_the_door_judged_it_is_refused_not_truncated`（门放行一字节文件 → 稀疏长到界外一页 → 读答 TooLarge、`size == max + 1`、文案含 `over the bound`——文件比界外一字节**大**，`size` 才钉得住「止步处」：去掉 `take` 会答整个文件的大小、`take` 取到界本身则不拒）。**open 带 `O_NONBLOCK`**（stat→open 窗口里换成无写端 FIFO 不阻塞——mut 探针曾让 `func_list` 第 48 次卡死）。**伴生 PDB 也走读门**（2026-12-28）：读门开完映像后对 `kotama_cfg::companion_pdb_candidates`（纯函数：`<stem>.pdb` / `<image>.pdb`，不 `is_file()`）逐个同形判定——`symlink_metadata` 不跟、普通文件才 `O_NOFOLLOW | O_NONBLOCK` 打开、handle 上核普通文件 + 长度——交出 `FileOpen.pdb: Option<FileReader>`；缺失 / 非普通文件 / 超限 → `None` **不拒**（伴生只提升证据，映像已凭自己过门）。`load_pdb` 改吃 `R: pdb::Source<'a> + 'a`（`File` 与 `Cursor<&[u8]>` 都满足；**没有** `load_pdb_path`——按路径读的调用方自己 `File::open` 再 `load_pdb`，同一条管线）；`kotama_cfg::load_module_from(data, pdb: Option<(&str, &[u8])>, path)`——server 从门交的字节装载，伴生带**它自己的路径**进诊断（成功行 `# pdb: <path> (+N procedures)`、失败行 `# pdb: <path> ignored: <err>`；「存在但读不了」也是这一行，不静默——**例外只有一个**：伴生在门判完之后才长过界，server 的 `reader.read().ok()` 把读口的 `TooLarge` 折成 `None`、静默缺席，与门口「超限 → `None` 不拒」同一个答案、只是推迟到读口；伴生只提升证据，映像已凭自己过门）；`PdbError::IdentityMismatch` 的 `Display` 是 guid-hex + age（不是 `PdbIdentity` 的 `Debug`——首版倾出两个结构体，image 钉 `an_identity_mismatch_is_shown_as_guid_and_age` 直接构造错误测 `Display`，无需夹具；**`authenticates_real_msvc_companion_pdb` 必须带 `#[cfg(target_os = "windows")]`**——MSVC 夹具只在原生 Windows 台架有，Linux 上 `just test` 导出 `KOTAMA_REQUIRE_FIXTURES=1` 会红；往它前面插测试时别把那行属性带走（本片丢过一次）。server 的 `pdb_row` 接受 **msvc 或 gnu 对**（gnu 的 zig 车道 Linux 可造）——否则 Linux 永远 skip、server 交伴生的半个 PR 零钉）。**CLI 仍按路径读伴生**（`load_module` 的 `companion_pdb` 用 `is_file()`、跟 symlink——CLI 不经门）；门那条路只有 server 走。registry 依赖 cfg（cfg 不依赖 registry，不环）。M128 **复合**（`symlink_metadata` 的文件类型守卫 + 伴生 `O_NOFOLLOW` 同关才 CAUGHT——单删 `O_NOFOLLOW` MISSED：symlink 在 open 前已被 `symlink_metadata` 拒，flag 守的是 stat→open 窗口、单元层钉不到——同 M115 的形）。此前门判完交出路径、各工具按路径再读——门→读窗口可换成 symlink 进 /proc（#309 的 adv 20 s 锤穿 16,309 次；字节只进 parse 不答不记，但窗口是真的）。`file_module_id` 的戳也取自同一 handle（戳与读必是同一文件）。`FileRef` 保持纯数据可序列化。M115（**两道 stat 守卫同关才 CAUGHT**——`O_NONBLOCK` 之后**单删任一道都 MISSED**：open 不再阻塞，FIFO 落到 handle stat 上以同一句 `not a regular file` 被拒，正是那条测试断言的话；加 `O_NONBLOCK` 之前单删路径那道会红、单删 handle 那道 MISSED——别把任一种写成「任一等价」，也别照旧版去单删验证）/ M125（跳门）/ **M127**（`read` 改回按路径读）；M116（去掉读前拒）是**等价**变异（兜底答同一答案、只晚一次读），已从 spec 撤下；registry `the_file_is_read_from_the_handle_not_the_path` 钉（门放行后换 symlink 进 /proc → 读答原字节、下一问门拒）。**工具读门后字节的窗口单元层不可钉**：翻转路径时门大概率读到另一份 → id 核对拒（这本身是防混答的兜底），`module_overview` 的 id 核对让「回退按路径读」在 entry 上不可观察、只有 `needed`（直接吃字节）能露馅——单元层翻转 5 ms 稳定只放行 1 次、钉不住；证据是 seam 的 +1.5 s 单次换入实证（修后 `PATH_READ_AFTER_DOOR=0`、`sections`/ `needed` / `entry` 与基线逐项同）。**`module_id` 按文件长度缓存（2026-12-26）**：指纹是**可执行节**的（`module_id_from_sections` 只哈希可执行节的 名/rva/size/内容——ELF 头、符号表、`.rodata` / `.data` / `.debug_*` 都不进；文件尾追加一字节指纹不变——今天实证）、要从整个文件读（178 MiB 的 ELF 5.4 s），`open_file` 算一次存进 `FileRegistered.module_id: Option<FileModuleId { len, mtime, id: Option<String> }>`；registry `file_module_id(id)` 经读门 → 一次 `stat` 取 `(len, mtime)` → **同戳答缓存（不读；`None` 也缓存——不可解析的文件不再每次重解析）**、戳变重算并写回（写回只认路径：读在飞时 id 被关又在别处同 id 重开，晚到的写回丢弃）；门拒则 `Read`。幂等重开（同路径 `DuplicateId`）把刚算的写回再答既有引用——重开付的整读不白费。实测 `session_status` 5.4 s → 1.4 ms/次。**同戳改可执行节答旧 id**（缓存按 `(len, mtime)` 键——这是取舍，doc 写明；**后果**：status 的标签与工具读到的表可能持久不一致；而且**解析缓存**也按同一对戳键（`FileLoaded`），同戳改写后工具会答**旧模块**——`LoadedModule.data` 就是文件字节，所以那是旧内容，不是旧标签。五个工具的「按名拒旧 id」只拦「拿到的 id 与自身表不一致」；同戳改写时两者一起旧，无从察觉。出口：改长度/mtime、`close` 或重启。**这条代价要知悉**，不要把 id 缓存时代的「从不答旧内容」当成解析缓存的性质）。**整读在锁外**（`open_file` 读在 `self.lock()` 之前；`file_module_id` 查缓存放内层作用域、读完重 lock 只为写回——锁内整读曾让 HTTP 面另一连接卡 4.9 s，seam 实测；registry 单测 `the_whole_file_read_is_not_under_the_registry_lock` 两段钉、两半各自 CAUGHT）。**同戳重开不读**（`open_file` 锁前比 (len, mtime)，戳同直接答 `DuplicateId`——首版重开每次整读 5–10 s，seam 计时抓到，现 0.00 s）；**没有单元钉**（`unchanged && false` 在点名与全套下都 MISSED——它只是快，答一样的错，只能计时证），证据是 seam 的计时。id 被**进程会话**占用时也在读前拒（不再先读 178 MiB 再拒；**「不白读」同样没有单元钉**——M116a 单删读前守卫 MISSED、答案仍对只是慢，证据是计时）；原「读完再查」的守卫保留，守的是**读在飞时 id 被开成活体会话**那个窗口（M116b 单删兜底也 MISSED——窗口路径无钉）；两道互覆，M116 已作等价变异撤下（见上）。M125（跳门 → symlink 进 /proc 不拒）/ M126（不比长度 → 变长后答旧 id）。`Registered` 绑活体句柄、`SessionRef` 从 pid + boot token 铸造——文件没有，所以另立 `files` 表：`FileRef { id, path, grant }`（可序列化、无句柄），`open_file(id, path)` 校验可读普通文件（目录 / 缺失按名拒）、id 在**两表**间互斥，`authorize_file` 同一把锁同一本审计，`close` 一扇门清两表，`len()` 计入。文件会话恒只读（`write` 另一片）。`session_open kind: file` 的 id 由路径 FNV-1a 铸造（`f<16 hex>`，同路径同会话——幂等重开答既有引用）。**授权判据只来自注册时的 `Grant`**，从不来自调用方递回的 `SessionRef`（线上的引用是声明不是授权，#224/#226）；句柄只随「允许」的判定一起交出（`authorize_handle`）。**不串行化目标写**——那是调用方的责任。**停目标线程是自己的能力**（2026-12-23 裁决 A）：`live_stacks` / `live_trace` 会 attach 并停住目标线程（`live_trace` 还要把一个字节换成 `0xCC` 再换回——净效果只读，但线程会停）——所以门是 `Capability::Trace`，而 `Trace` **不在**只读集里：`open_read_only` 出来的会话读得到目标、停不了它；要栈要 trace 就显式 `Grant::read_only().with(Capability::Trace)`。被拒照常留审计行。registry 有 `stack()` 和 `trace(session_id, module_id, rva, duration)` 两个门（都判 `Trace`）。`trace`：INT3 断点计数——**只附加主线程**，多线程目标按名拒（`Refused(threads)`，不答零命中）；host 的 `HitReport.address` 是绝对地址，门**不转发它**、只回请求的 rva（基址不上线）；detach 失败时命中随错误带回、**不答成功**（目标可能仍停着）。**按名拒走 `ScanError::Refused { reason }`**（文案无地址：多线程 / detach 失败〔`DetachError`，命中按 sum〕 / 数据页 / 未知模块 / 越界 / 停不下来〔`Stuck`〕），面直通；只有 OS 的读 / 附加 / 跑失败走 `Host`（面折成一句）。`trace_error` 是 `TraceError → ScanError` 的唯一映射（registry 单测 `every_trace_refusal_is_address_free` 钉 `Refused.reason` 不含 `0x`）。**断点只落在可执行段**（host `NotCode`：POKE 带 `FOLL_FORCE`，数据页会被写 `0xCC`——「净效果只读」对数据字节不成立）；线程守卫在前、与 rva 无关。`HitReport` / `TraceError` 在 host crate 根、跨平台可命名（`trace` 模块本身仍 `cfg(linux)`）。**`hook_plan`**（只读规划，门 `ReadMemory`）：析 entry/hook 两个 `kotama://` → `TargetProcess::plan_hook`（`live_image` 取 base——两模块相同时只读一次映像；入口窗 ≤16 字节且**用 `FunctionEntry.size` 封顶**（不把下一函数当前缀）+ `module_functions` 已知入口）→ `kotama_scan::install::plan_for`；trampoline **假定在 entry + `HOOK_PLAN_TRAMPOLINE_OFFSET`（0x10000，hypothetical，不分配不写）**；**两个 rva 同序检查**（映像内 → 可执行段）；rva 越界 / 未知模块 → `Refused`，目标不在可执行段 / 前缀不足 / RIP-relative / stranded / 32 位超 rel32 → `feasible:false` 的**答案**（`reason` 只含相对偏移）；`via_relay` 说 hook 超 rel32 时 trampoline 带 relay——**relay 末尾是钩子体绝对地址，`via_relay` 时 trampoline 字节不下发**（host 给空 `trampoline`；面答 `trampoline_withheld` 而非 `trampoline_hex`，#258）。`HookPlan` / `HookPlanError` 在 host crate 根；面回报 `{feasible, hypothetical, bitness, overwrite, original_hex, jump_hex, trampoline_hex, via_relay, trampoline_offset}`。**`evidence_get`**（门 `ReadMemory`）：`evidence_id` = `kotama://<module_id>/<rva>#<rule>`（rule = 函数表 `evidence[]` 的短名；`Evidence::from_short` 是 `short()` 的对偶）→ `kotama_scan::origin::origin_with`：**表类规则**（sym/dynsym/dwarf/pdb/eh_frame）答表项（site = 条目 rva + 长度 + 名字；活体映像无符号表 → `NotFound`）、`entry` 答映像入口；**引用类规则** `call` / `pointer` / `immediate` 读 **discovery 自己的 site map**（`direct_call_sites` + `thunk_jump_sites` / `data_pointer_slots` / `immediate_sites`——每规则一内核，discover 取 keys、origin 取 pairs，不再有第二份判定）：`call` 含直接 `call` 指令与 thunk 的 `jmp`，`pointer` 的槽宽随槽（4 / 8），`immediate` 是指令。**候选被并入**（`refine_bodies` 把体内候选的证据并进宿主条目）：精确 rva 无 site 时向 discovery 问函数体 end，答**体内**解析到的 site，`points_at` 说解析到哪个地址（条目自身或内层候选）。`prologue` / `pdata` / `unwind` / `function_starts` / `tls_callback` 是 `NotAnswered`（形状不是地点 / 需要视图不带的数据目录）。registry `evidence_get(session_id, module_id, rva, rule)`：非规则名 / NotAnswered / NotFound → `ScanError::Refused`（不答空表）；未知模块 / 越界 → `Refused`。面答 `{evidence_id, rule, count, sites[{kind, site(rva), points_at(rva), length, name?}]}`——**无 base**。host 重导出 `EvidenceOrigin` / `OriginKind` / `OriginError` / `Evidence`（registry 不依赖 scan / 根包，只经 host）。`module_facts(session_id, module_id)`：活体 ELF 事实，门 `ReadMemory`（同 `read_memory`——指纹本来就要读段的字节）。`module_functions(session_id, module_id)`：活体函数表，同门——发现要读执行节的字节，读函数表不比它强。`live_image(session_id, module_id)`：活体映像快照（自带字节、无句柄），同门——快照就是读出来的内存；消费方拿它建 CFG / 伪 C。**写组**（#295）：`write_plan(session_id, module_id, rva, bytes)` 门 `ReadMemory`——一份写计划（旧字节 / 新字节 / 风险 `unchanged` / `executable-load` / `crosses-load`），**不写**；计划存在 registry（`plan-<n>`、TTL 600 s、上限 16、`close` 清掉）。`write_apply(session_id, plan_id)` 门 `WriteMemory`（且 `session_id` 必须等于做计划的会话，否则按 `UnknownPlan`——只挡「凭 plan_id 借别的会话」这类误用，不是认证：线上 `session_id` 是自报串；**写会话入口已开**（round 106 裁决）：`session_open(write: true)` 开 `s<pid>w`、grant 带 `WriteMemory`，与只读会话同信任模型——能调到面的人＝本机 + 局域网（`lan_only` 默认绑定；面本身无鉴权））、旧字节仍与计划一致（`Stale`）、未过期（`Expired`）——**成功 apply 后**删计划（`Stale`/`VerifyFailed`/`Host` 不删），写入后回读核对（`VerifyFailed`）。**写不是原子的**：`write_all_at` 对 `/proc/pid/mem` 可能按页分次，`Host` 失败可能已半写、不回滚。`write_module` 在 host 解 module_id→基址 = `Session::write_module`，基址不上线。**会话的隐式基线**（2026-12-23 裁决 E）：`scan_start` 在开扫那一刻抓一份可写区快照当这个会话的基线（一个会话一份，再跑一次就换成那一刻）；`snapshot_diff` 只收 `session_id`，基线对现在比（`diff_capped`），回 `{changes[{address,old,new}], count, capped}`；没有 `scan_start` 就没有基线（`ScanError::NoBaseline`，按名拒不是空 diff）；`close` 连基线一起删。门是 `ReadMemory`。零网络：JSON-RPC / HTTP 面建在它之上。
- `kotama-mcp`：MCP 工具面——**纯数据**：22 个工具的声明（名 / 组 / 所需 capability / 所服务的目标种类 `target` / 描述 / 参数 schema / 是否执行变更 `changes_target`）+ **预算闸**（**< 24** 工具、**零正则**（`pattern` 与 `patternProperties` 都拒）、**零引用**（`$ref`/`$dynamicRef`/`$recursiveRef` 都拒——引用会让所有上限只约束本地壳子）、总量 96 KiB、单 schema 4 KiB）。预算量的是**线上形状** `ToolSpec {name, description, inputSchema}`（`crates/mcp/snapshots/tools-list.json` 是 golden）。**形状闸**（2026-12-24）：`check_arguments(tool, args)` 按目录自己的 schema 校验参数形状——`type` / `enum` / `minimum` / `maximum` / `items` / `minItems` / `maxItems` / `required` / 未知键 / 根是对象，**恰好是预算闸保证的那个子集**（守卫测试钉：目录用了闸不实现的关键字即红）。server 在分派前调它：此前错型的可选参数被处理器 `and_then(as_str)` 读成缺省、答一个没人问的问题；接上当场抓到两条既有测试在传不合形状的参数。只管形状——语义（`low >= high`、`addr_range` 两端是否构成区间）仍归处理器；数值上下限归闸。写类工具声明但**默认不注册**；`registered_for(&Grant)` 是传输层真正问的那道门（grant 来自 registry）。`session_open(write: true)` 出来的会话带 `WriteMemory` → `write_apply` 对它**已注册**；只读会话看不到写组的写类工具（`write_apply` / `hook_ctl` / `freeze_ctl`）；`write_plan` / `hook_plan` 是写组的只读半，它们看得见。（形状闸 2026-12-24 起支持 `boolean` 类型：`write: "yes"` 按名拒。）`write_plan` 是写组的只读半（`changes_target=false`、门 `ReadMemory` → 只读会话看得到）；`write_apply` 要 `WriteMemory`（只读会话看不到、调用被按名拒）。**注入不进 MCP 面**：没有任何工具要 `Inject`。agent 只持 `session_id` / `module_id` / `kotama://…`，以及活体模块表能给出的 `path` 与种类——**没有工具收 base 地址**，`live_modules` 也不发，`func_detail` 的活体页也不带 `module.base`（契约字段可选，#258）。零协议：stdio / HTTP 传输建在它之上，经 `kotama-server` 把调用交给 `kotama-registry`。**只有 `registered_for(grant)` 决定会话看到什么**：`registered_by_default` / `Tool::changes_target` 只是目录自己的静态账（`write_apply` / `freeze_ctl` / `hook_ctl` 记「执行变更」= true；`live_stacks` / `live_trace` 记 false，停线程是观察），**没有传输面读它**。所以一个只读会话在 `tools/list` 里**看不到** `live_stacks` / `live_trace`——要看到就得会话持有 `Trace`；不存在「列出但调用时拒」对**活体会话**成立。例外记在案：`session_close`（三待裁之一，列而不服，#240 摘下线——对只读与文件会话都是唯一例外）与**写会话的 `hook_ctl`**（要 `WriteMemory`、在 19 件里列出，分派表无臂、调即「declared but not served」——同 `session_close` 的待裁族）。**会话种类是第二道门（2026-12-25）**：catalog 每个工具带 `target: Target`（`Any` / `Process` / `File`；13 个要进程的工具——`live_*` / `scan_*` / `snapshot_diff` / `ptr_scan` / `write_*` / `freeze_ctl` / `hook_*`——绑定 `Process`，其余 `Any`；今天没有工具只绑定 `File`）。`serves_target(kind)` 与 capability 一起决定列出与调用：`tools/list` 对文件会话按 `Target::File` 过滤、对进程会话按 `Target::Process`、**无会话不按种类过滤**（那是「开一个会话后能调什么」的目录，仍列全部只读工具——含要进程的；既有测试 `an_unknown_session_is_refused_and_no_session_is_the_read_only_list` 钉着）；`tools/call` 在形状闸之后、分派之前按同一门拒（「needs a process; this session is a file」）——**门看 `session_id`**：按别的 id 寻址的工具（`scan_next` 只收 `scan_id`、schema 无 `session_id`）门够不着，它答的是铸出那个 `scan_id` 的进程会话的扫描（`scan_id` 是自报串、无会话绑定，自 scan-0 顺序铸造、**可枚举**——预存设计，同信任主体：能调到面的人本就能开进程会话）。**文件会话的列表 = 9 件：5 个 StaticFacts + session_open / session_status / schema_get 答得出来，`session_close` 是那唯一的列而不服**（8 答 / 1 拒——seam 真跑钉）；13 个进程工具不列、带 `session_id` 调也拒（`scan_next` 例外见上；M123 调用侧 / M124 `serves_target` 侧 / 单元钉 `a_process_tool_serves_a_process_and_not_a_file` / server `a_file_session_is_not_served_a_process_tool`）。`target` 不上线（golden 不变）。catalog 对 `live_stacks` / `live_trace` 都声明 `Trace`；registry 的 `stack()` / `trace()` 门都判 `Trace`。
- `kotama-contract`：`kotama.cfg/1`、`kotama.functions/1`、`kotama.pseudo/1` 与 `kotama.hex/1` 的 JSON DTO **唯一 Rust 定义**（原在 `crates/cli/src/cfg.rs`，CLI 发射与 TS 生成同源）+ TS 绑定出口（`crates/contract/bindings/*.ts` 是生成物：生成器 = `cargo run -p kotama-contract --example regen`、漂移测试 = `the_bindings_are_current`，两者共用 `export_bindings`；禁手写 TS、禁先写 TS 再回填）。语义唯一家：`kotama.cfg/1` = `docs/kotama.cfg.md`，`kotama.functions/1` = `docs/kotama.functions.md`，`kotama.pseudo/1` = `docs/kotama.pseudo.md`，`kotama.hex/1` = `docs/kotama.hex.md`。线上地址是小写 `0x%x` **字符串**（`JSON.parse` 没有 bigint）、枚举是 `string`（open enum）、`skip_serializing_if` 的字段是 TS 可选属性（`?:`）、字节计数（`size`/`covered`）是 `number`。**`ModuleJson.base` 是可选的**（2026-12-24，#293）：文件投影给链接期基址，活体投影（`func_detail`）缺省——那是 ASLR 装载地址，#258 不上线；消费方不得依赖它在场。四个契约的 `module` 同一份形状。**JSON Schema 同源派生**（2026-12-23）：每个顶层 DTO `#[derive(schemars::JsonSchema)]`，`schema_of(name)` 按 wire 名回 `ContractSchema { name, version, fields, schema }`——`fields` 从派生 schema 的 `properties` 读取（`CONTRACT_FIELD_NAMES` 只是 `&'static str` 池），**不另写一份名单**；前向兼容 = 契约文档要求「忽略不认识的成员」，所以 schema **不得**输出 `additionalProperties: false`。
- `kotama-cfg`：`kotama.cfg/1` 的**投影**与 CLI 的 `cfg` 子命令（`run` / `USAGE` argv 面 + `load_module` → `project(&LoadedModule, &PageRequest)` 两步）。另有 `functions` 子命令（`run_functions`）与 `functions(&LoadedModule)`：函数表投影，同一 `load_module` 一步、不建 CFG（`kotama.functions/1`，见 `docs/kotama.functions.md`）。另有 `pseudo` 子命令（`run_pseudo`）与 `pseudo(&LoadedModule, Option<u64>)`：一个函数的伪 C 文档（`kotama.pseudo/1`，见 `docs/kotama.pseudo.md`）。另有 `hex` 子命令（`run_hex`）与 `hex_window(&LoadedModule, rva, len)`：映像字节窗口（`kotama.hex/1`，`len` 1..=65536、单节内最长可读前缀、诚实截断，见 `docs/kotama.hex.md`）。`kotama` 二进制与 `kotama-desktop` 走**同两步**：`load_module` **返回**伴生 PDB 的诊断（不写 stderr——CLI 在投影之前打，保持与原版同序；壳丢弃），`project` 是发现 → `build_cfg` → JSON 文档。**活体路径**（2026-12-24）：`live_project(LiveImage{module_id, container, arch, image_base, entry_rva, sections, space}, &PageRequest)` 同一条管线跑在活体映像上（`discover_with` → `build_cfg` → `project_json`），一次给全 `(CfgJson, pseudo-C 文本)`——发现是贵的一步，不跑两遍；符号表恒空（活体无 symtab）。`project_json` 已纯函数化（吃 `ModuleJson` + 符号切片，不吃 `LoadedModule`），文件与活体共用。重导出 `FuncKey`（根包新加 `ModuleId::from_hex` / `FuncKey::parse`：URI 形式解析，格式不对返回 `None`）。**`live_xrefs(LiveImage, rva)`**（2026-12-24）：`calls` 交叉引用——一次 `discover_with`（活体：符号表空）→ **`xrefs_with(LiveImage, &functions, rva)`**（2026-12-25 拆出：对**给定的**函数表走同一条走法——文件门用 `discover(&module)` 的表喂它，与 `func_list` 同一张表；活体走法跑在文件上曾对 12 行里的 9 行答「no function」）+ 对每个发现函数一次 `build_cfg`（**同 `live_project` 的宽度** `live_body_limit`，否则两个端口对同一函数的 call 边集不同：实测 callee 集不同 13.9%（libLLVM）/ 18.5–27.9%（测试二进制、msvc 夹具）；`None` 宽度只看 `size`，`Some(next)` 读到下一个入口）建全图，收 callers / callees（**自调用两侧都进**）；`callees` 与同函数 `func_detail` 页（按页翻到 `complete`）的 call 边逐目标一致（server 测试钉）。成本与函数数线性：server 测试二进制 34.6k 函数 ≈ 发现 ~3.8 s + 全表 `build_cfg`（`live_body_limit` 宽度）~7 s ≈ **11 s**；libLLVM-15 53.6k 函数一次 ≈ **84 s**（24 s + 59 s）——无缓存、无函数数上限（`MAX_LIVE_ELF_BYTES` 只守字节）；跑在 `http.rs` 的 `blocking()` 里——`tokio::task::spawn_blocking`（2026-12-25 还了这笔债：handler 内联同步跑时独占 runtime 唯一的 worker（CLI 当时用 current-thread runtime），一个 8 s 的 `func_list` 让另一连接的 `kotama.health` 等 7.6 s——连接本身一直是并发的（axum 对每条连接 `tokio::spawn`）；改到阻塞池后 0.002 s，测试 `a_slow_handler_does_not_hold_up_another_connection` / `health_on_a_second_connection_does_not_wait_for_a_slow_method` 钉住）。`live_body_limit` 用**二分**（`binary_search_by_key`，functions 已按 rva 序）——它原是两次线性 `find`，全表一遍就是 O(n²)（limits 一步 6 s，总 17 s → 11 s）。非 x86/x86_64 架构 `build_cfg` 恒 `None` → 先对查询函数建一次，`None` 即按名拒 `NoGraph`（不答假空表）。输出是面自己的形状（`json!` 手拼，未立契约——除线上无消费方）；`strings` / `fields` / `vtables` 三种 kind 活体无读法，按名拒。只依赖静态管线与 `kotama-contract`。
- `kotama-image`：`LoadedModule` 是静态事实的唯一装载点（容器 / 架构 / 段 / 符号 / 导入 / 重定位 / 资源 / PDB 身份）。**活体 ELF 不经这里**（2026-12-24 实证）：`LiveElf::file_image` 清零节表后 `parse` 得到零 sections / 零 imports——`object` 的节路径对活体全不可用；活体事实走 host 的 `module_facts`（程序头 + PT_DYNAMIC）。曾试过「内存投影装载 + 合成 LOAD 节 + 按 RVA 取 backing」让投影 id 与 `LiveElf` 相等，但那是重复 `LiveElf` 已有的事实、且 `module_id` 两套口径（静态哈希节、活体哈希 LOAD）本就**不该相等**——撤回。**PE 数据目录按事实读、不为加载读**（2026-12-23，对照 crack-tool-dracounion 取长）：TLS 目录（索引 9：回调在入口点**之前**跑；kotama 的发现今天已能经 `.pdata`/指针表找到它们，目录的价值是标注与壳剥掉两表时的覆盖）、基址重定位表（索引 5：按页汇总，type-0 填充不计）、调试目录（索引 6：每一条不只 CodeView）——头结构与重定位块迭代用 `object` crate 的（`pe_dirs.rs`），**不手搓字段偏移**；读字节只经 `read_backed`（一次读必须落在一个 backing 范围内）。TLS 回调已进函数发现（`Evidence::TlsCallback`，短名 `tls_callback`）：`discover()` 在路由之后调 `fold_tls_callbacks` 折入 `module.tls.callbacks`（静态侧，不走 `ScanView`）——按可执行段过滤、排序去重；落在条目起点或**精确边界**条目体内的地址给该条目加证据，推断长度的宿主把 size 截到回调起点、回调成新条目（size 到下一个条目、节尾封顶）；`discover_with`（活体路径）不折（`ScanView` 不带数据目录）。
- `kotama-desktop`：桌面壳（Tauri 2）。**每个命令是 `kotama-cfg` 的薄转发**（`cfg` → `load_module` + `kotama_cfg::project` 返回 `kotama.cfg/1` DTO 原样；`functions` → `load_module` + `kotama_cfg::functions` 返回 `kotama.functions/1` 原样；`pseudo` → `load_module` + `kotama_cfg::pseudo` 返回 `kotama.pseudo/1` 原样；`hex` → `load_module` + `kotama_cfg::hex_window` 返回 `kotama.hex/1` 原样——与 TS 绑定同源），壳与 CLI 不能漂移；依赖方向 `desktop → cfg → {contract, decomp, image, scan}`——**不链 `kotama-host`**（唯一开进程句柄的 crate）；参数解析在 `params`（不碰 Tauri，可无 webview 测试）。**不碰活体进程**——会话 / capability / audit 归 `kotama-registry`，经 `kotama-server` 才到这里。命令函数**刻意私有**：`pub` 会让宏发出裸 `pub use`，在 edition 2021 下与 `#[macro_export]` 在 crate 根撞名（E0255）。**视图 = `crates/desktop/ui/`（Vue 3 + hikari）**：四个视图（CFG / Functions / Pseudo-C / Hex）用 hikari 的 `HTabs` 切换（切走即卸载，页面的 action-bar 注册随 scope 死）；chrome 用 `HTitleBar` + `provideActionBar`/`useActionBar`——**provide 与 use 必须在不同组件**（Vue 的 `inject` 只查父链，同域 provide 后 inject 拿到的是 no-op 桩，注册静默丢失）；主动作是「打开」→ `usePagePrimaryAction`（`Primary` 槽，2026-12-12 裁决），**不手搓**；类型只从生成绑定 `crates/contract/bindings/*.ts` 导入，不手写 DTO。构建到 gitignored 的 `ui-dist/`；`tauri.ui.conf.json` 覆盖 `frontendDist`、关 `withGlobalTauri`、`decorations: false`（无 OS 双标题栏）。**嵌入视图的二进制**：`TAURI_CONFIG=$(cat crates/desktop/tauri.ui.conf.json) cargo build -p kotama-desktop --features tauri/custom-protocol`——不带 `custom-protocol` 是 dev 模式，`tauri-codegen` 把资源表置空（配置在、资源不在）。capability 是最小集且被 Rust 测试钉住（`the_capability_grants_exactly_what_the_view_drives`）。**提交的 `dist/` 占位页只为让 cargo 门禁在无 pnpm 的干净 checkout 上能跑**——两条车道：`just gate`（cargo）与 `just desktop-ui`（pnpm：typecheck + vitest + build），互不依赖。
- `kotama-server`：面（REST / WS / MCP），不直接碰目标进程；每个请求经 `kotama-registry::authorize_handle`（按注册的 `Grant` 判 + 审计 + 在同一临界区交出句柄；拒绝不交），拿到句柄后才落到 host 的 writer 门禁——两道门、两种判据，server 不另造第三套。**例外**：`schema_get` 不经 registry——契约是公开数据，无会话、无 capability，答案来自 `kotama-contract::schema_of`（DTO 同源）。**入口 = CLI `kotama serve`**（2026-12-25）：`serve`（默认 `--stdio`）= MCP stdio 传输——stdin 一行 JSON-RPC、stdout 一行回复直到 EOF，**不绑地址、不问策略**；`serve --http <addr>` 经 `bind_policy_from_config()`（`lan_only` 除非 kirino-config 命名更多，#259）绑 TCP + HTTP，Ctrl-C 优雅停。两种传输跑**同一个行循环** `face::serve_lines`（`serve`/`serve_stdio` 都是它的壳），而 `face::handle` 现在也按协议名分派 `tools/list` / `tools/call`——与 `http.rs` 的 `method_map` 调同一对 `mcp_face::tools_list` / `mcp_call::tools_call`，**传输不决定答案**；未知名仍 -32601、MCP 通知照常不答。此前 `tools/*` 只在 HTTP 面注册、stdio 面答 method-not-found。**MCP 握手（2026-12-25）**：`initialize`（答 `protocolVersion` `2025-03-26`——evernight 客户端与 kotama_bridge 都说这个、请求别的版本也答它；`capabilities: {tools: {}}`；`serverInfo: {name: kotama, version}`）与 `ping`（`{}`）两面都接，`notifications/initialized` 是通知——**行面静默、HTTP 面经 plana 答 `id: null` + -32601**（既有口径，两面本就不同）——标准 MCP 客户端的开场序列经 stdio 跑通（`serve_stdio_takes_the_mcp_handshake_and_lists_tools_without_a_session`）。**`tools/list` 无 `session`（协议自己的 `{}`）答只读 grant 的列表**——静态账、不绑任何目标、含 `session_open`；有 `session` 按该会话 grant 收窄，未知会话仍 -32602。此前「无会话答 -32602 是已知缺口」的口径作废。**`session_open kind: file`**（2026-12-25）：开文件会话（registry `open_file`，只读；`tools/list` 对它列 9 件（5 个 StaticFacts + session_open / session_status / schema_get + 唯一列而不服的 `session_close`）——见 `kotama-mcp` 段的会话种类门；`write` 按名拒、`snapshot` 按名拒），`session_status` / `tools/list` 对会话按「文件 → 活体 → 未知」解析，`target` 带 `kind`（`pid` / `file`）——两类会话读起来同形。**`StaticFacts` 组对文件会话作答（2026-12-25）**——全部经 registry `file_read_door`（`ReadMemory` 审计），且**五个读同一张表**：server 对文件一律经 registry 拿**已解析的模块**（registry 在门后按戳缓存那次解析；装载已从 server 挪进 registry 的 `load_module`）（伴生 PDB 也经读门、作为 `(path, bytes)` 传入——路径进诊断；`module_overview` 只读事实，其余四个 `discover(&module)`；host 的 `file_functions` 不载 PDB——对一个带 PDB 的 PE 它少一行、PDB-only 名字为 null，所以 server 不走它；registry `file_module_functions` / `file_evidence_get` 仍以它作门，留给要「无 PDB 的表」的调用方；`evidence_get` 同源走 registry `file_evidence_of(id, &module, rva, rule)` → host `file_evidence_of(&LoadedModule, …)`——首版走 host `file_evidence(path)`，对 `func_list` 标了 `pdb` 证据的行答「no site」）：`module_overview` / `func_list` / `func_detail` / `xref_query` / `evidence_get` 按「文件 → 活体」分派；文件会话的 `module_id` = **文件里可执行节的指纹**（`LoadedModule::module_id().to_hex()`，与 `kotama cfg` 同一口径——uri 才解析；ELF 头、符号表、非可执行节、文件尾都不进指纹）；文件侧用 `kotama_cfg::project` / `pseudo`（**带符号表**，比活体的 `live_project` 更准）、`xref_query` 用 `kotama_cfg::xrefs_with` 喂 `discover(&module)` 的表 + `FileAddressSpace`（**与 `func_list` 同一张表**——server 测试钉：首页前 6 行都是走法认得的函数〔全页 256 行每行一次全图要 40 分钟，样本只取 6〕、合法 mid + 未知 rva 按 `NoFunction` 拒、callees 与 `func_detail` 分页 call 边逐目标一致；宽度 `live_body_limit` 有单元钉）、host `file_functions` / `file_evidence`（`discover` / `origin`——活体 `discover_with` / `origin_with` 的静态孪生）。**文件会话的 `module_id` 面上可达**（2026-12-25）——经 registry `file_module_id`（读门 + 按长度缓存；open 后换 FIFO / symlink 进 /proc / 越上限都在门口拒，status 不挂不读；门拒则 id 缺省、引用仍答）：`session_open` / `session_status` 的 `target.module_id`（文件不再能解析时缺省）——此前 agent 只能从错 mid 的报错反推。文件有符号表：`func_list` 的 `name_contains` 对文件**真过滤**（按 `entry.name` 筛；活体才按名拒）。`kotama-registry` / `kotama-server` 进 CLI 依赖（CLI 已依赖 host，依赖方向不变）。
- 跨语言契约只从 Rust 声明；TS/前端类型是生成物，禁止先写 TS 再回填。

## 安全与伦理边界（红线）

- 只对**授权目标**动手：自有软件、自有设备（evernight roster 内）、或用户显式指定的研究样本。
- **不做**免杀、anti-detection、持久化、凭据窃取、反作弊绕过。这条既是伦理边界，也是工程边界：
  一旦开始追检测，工具就永远修不完。
- 写内存 / 冻结 / 远程注入默认关闭，需显式 capability；只读分析是默认态。
- 真实凭据只落 `/mnt/codespace/_secure/`，不进本仓、不进 PR、不进日志/截图。

## 本机运行时依赖（路径是事实，改动就地更新；2026-11-29 核对）

- **Ghidra 12.2 + Temurin 25**：原 `/mnt/work/ghidra/ghidra_12.2_PUBLIC` 与 `/mnt/work/jdk` 已在
  2026-11-25 被磁盘回收带走，**当前不在位**——恢复时解到 `/mnt/work/runner-shared/toolchains/` 下并
  回填路径（不要解回 `/mnt/work` 顶层，原因见 zig）。Ghidra zip sha256 `2c2cd776…`；JDK 必须 25
  （`application.java.min=25`；bookworm apt 无 21/25），调用时设 `JAVA_HOME`。调用样例 =
  `support/ghidra/KotamaDecompile.java`（headless postScript，批量反编译到 C）。⚠️ python `zipfile`
  解包会扒掉执行位：`support/` 下脚本与 `Ghidra/Features/*/os/linux_x86_64/*` 的本地二进制都要
  `chmod +x`（已修）。
- **zig 0.17.1** = `/mnt/work/runner-shared/toolchains/zig-x86_64-linux-0.17.1/zig`（env `KOTAMA_ZIG`）。
  两个坑：32 位 x86 的 triple 是 `x86-*`（`i386` 已除名）；`zig cc` 的 `-target` 用**空格**形式。
  ⚠️ **不要解回 `/mnt/work` 顶层**：顶层的非保护目录归 `workdisk-quota`（每小时）的 managed 类，
  总量超预算就从最旧的删，年龄按 mtime 不按使用——旧位置 `/mnt/work/zig-x86_64-linux-0.17.1` 在
  2026-11-23（两次）与 11-25 被删过三回。`runner-shared` 是 protected；tarball 与 sha256 在
  `toolchains/dist/`，恢复 = 解包。
- **wine 8.0**（Debian 包，wine32 + wine64 全装）= loader 直用 `/usr/lib/wine/wine64`
  （env `KOTAMA_WINE`；它自带 WOW64，**32 位 PE 也走它**）。坑：`/usr/bin/wine` 包装脚本对
  headless 环境不可靠；`~/.wine` 前缀必须 `WINEARCH=win64` 显式重建才有 `syswow64`
  （默认首建会缺 32 位 dll，症状 = kernel32 c0000135）。
- **夹具车道**：`python3 tools/build_fixtures.py --run --host-samples`——四目标
  （x86_64/x86 × linux/windows-gnu）× O2/O0 × 6 靶子源码；ELF 本机直跑、PE 经 wine 跑，
  退出码全断言；产物在 `fixtures/generated/`（gitignored，随建随有）。
- **Mach-O 函数起始表车道**（`cross/macho-fstarts`）另需两件工具，缺哪件就按名跳过并清掉它的产物：
  **独立 `ld64.lld`** = `/mnt/work/runner-shared/toolchains/lld-14/ld64.lld`（env `KOTAMA_LD64`；
  Debian bookworm 的 `lld-14` + `liblld-14` 用 `apt-get download` + `dpkg -x` 解到那里，免 root，
  debs 留在同目录 `dist/`；它依赖系统已有的 `libLLVM-14.so.1`）与 **`llvm-strip`**（env `KOTAMA_LLVM_STRIP`，
  本机在 `/usr/bin`）。**`zig cc` 走同一个链接器但函数起始表恒为 `datasize=0`**（dylib 与可执行都一样），
  zig 0.17 也不再提供 `ld64.lld` 子命令——这就是需要独立二进制的原因；`-s` 在 lld 14 上不去局部符号，
  要 strip 用 `llvm-strip -x`。
- **参照反汇编器 `llvm-objdump`（llvm-19）** = `/mnt/work/runner-shared/toolchains/llvm-19/llvm-objdump`（包装
  脚本，自带 `LD_LIBRARY_PATH`）。lifter 的独立参照：系统 `llvm-objdump`（14）**未注册 LoongArch**（wasm /
  powerpc / mips 它其实认——2026-11-29 R2 实测纠正），zig 0.17 无 objdump 子命令，crates.io 无合规的 LoongArch
  反汇编 crate（`la64` = GPL-3.0，禁入）。`apt-get download` + `dpkg -x` 自 bookworm-backports 免 root 解出，
  debs 与 sha256 在同目录 `dist/`。
- ⚠️ **任务级 CARGO_HOME 的 registry 软链可能被 cargo 悄悄替换成真目录**（2026-11-23 实踩：
  pdb 首次拉取后 57M 卡在本地，容器车道离线解析不到）。处置：fetch 后 `ls -la` 核对软链仍在；
  被换就把 `cache/src/index` 三个子树 `cp -rn` 合并回 `/mnt/work/runner-shared/cargo-home/registry/`
  再重建软链。**容器车道命令带 `--offline --locked`**（工作区标准），不带时新依赖会去解析
  DNS 直接红。

- **Windows 原生台架（2026-11-23，Win10 Pro x64）**：
  - ⚠️ **2026-12-04 核对：`_scratch/kotama-tools/` 曾被整目录清空**（根因未查，同 Linux 侧 zig 的
    磁盘回收模式）。当前状态：**zig 0.17.1 已恢复** =
    `D:\源代码\工程项目\celestia\_scratch\kotama-tools\zig-x86_64-windows-0.17.1\zig.exe`
    （自 ziglang.org 重下，zip sha256 `b03f477a…`，95.7 MB；`Invoke-WebRequest` 会截断，
    要 `curl.exe -C -`）；**Ghidra 12.2 与 Temurin 25 仍不在位**——`--oracle` 差分在本机跑不了，
    恢复时解回同目录并回填这里。三者分别经 `KOTAMA_GHIDRA_HOME` / `KOTAMA_JDK_HOME` /
    `KOTAMA_ZIG` 注入，不改全局 `JAVA_HOME`。
  - **LoongArch 的 llvm 参照在本机造不出来**：LLVM 20.1.4（`C:\Program Files\LLVM\bin\`）的
    Windows 官方构建未注册 loongarch 目标（`-d` 对 loongarch 二进制报 `can't find target`）。
    `build_fixtures.py` 因此写 `elf.ref.unavailable` 标记，`lift-loongarch` 的测试按标记 skip
    （#208）；要参照，在 Linux 台架用 llvm-19 backport 生成后拷过来。
  - 夹具重建的完整配方（2026-12-04 实测，542 文件）：`build_fixtures.py --targets x86_64-linux-gnu
    x86_64-windows-gnu x86-windows-gnu --opt all` + `--targets x86_64-windows-msvc x86-windows-msvc
    --opt all`——`--opt` 是单值 `choices`，写 `--opt O2 --opt O0` 只取最后一个。
  - ⚠️ **`PATH` 上还有一份别的 zig**（本机 chocolatey 的 0.14.0，`C:\ProgramData\chocolatey\bin\zig.exe`）：
    凡是「`KOTAMA_ZIG`，否则 PATH」的查找，在没导出该变量的 shell 里拿到的都是它。2026-11-29 实测，
    这就是 `mirror_forwards_exports_on_x86`「时好时坏」的全部原因——它从不随机，只是跟着解析到的
    zig 走：0.14.0 的 lld 给 x86 `.def` 转发串**整串**加 cdecl 下划线（mirror 的每条转发都指向
    `_original_real.dll#N`），0.17.1 不加。`kotama proxy generate --build` 现在**回读产物的导出表、
    与计划逐序号比对**，不符即拒绝、移除链接器刚写出的一切（DLL、导入库、PDB）、点名是哪份 zig（路径 / 版本 / 来自
    `KOTAMA_ZIG` 还是 PATH）。裸 `cargo test` 因此仍在这一条上红，但红得有名字；跳过不是出路
    （`tools/skip_audit.py` 的契约），要绿就注入 `KOTAMA_ZIG`。
  - Ghidra 12.2 的 `launch.bat` 会错码非 ASCII JDK 路径；backend 对这种路径直调官方
    `AnalyzeHeadless` 主类。Ghidra home 本身在非 ASCII 路径时还会出现 log4j XML include 警告，
    本机实测退出码与函数清单正常，但不能把该警告写成已修复。
  - IDA Professional 9.1 = `C:\Program Files\IDA Professional 9.1\idat.exe`，只作独立进程差分参照，
    不进依赖树；IDAPython 9.1 的函数迭代器是 `idautils.Functions()`。
  - MSVC 由 `tools/build_fixtures.py` 经 vswhere + `VsDevCmd.bat` 自动发现（VS 2026 + WinSDK）；
    `python tools/build_fixtures.py --targets x86_64-windows-msvc x86-windows-msvc --run` 出
    x64/x86、O2/Od、`/Zi` + 伴生 PDB 并原生运行。Windows smoke 只执行 `.exe`。
  - 一键验收 = `just bench-windows`；追加 `--oracle` 纳入真实 Ghidra PE 差分，追加
    `--ida`（需 `KOTAMA_IDA`）纳入 IDA 差分。常驻 CI runner 尚未注册（2026-11-23 用户裁决），
    本机通过不等于常驻 CI 项完成。
  - 注入支持 x64→x64 与 x64→x86（WOW64）：跨位宽时按目标进程里的 32 位 kernel32 导出表
    解析 `LoadLibraryW`；x86 载荷 = `dist/i686-pc-windows-gnu/kotama_agent.dll`（目录名是
    Rust triple，由 `tools/build_windows_agent.py --target x86-windows-gnu` 产出；**`just dist-refresh`
    一次刷新两个 C agent 与 Rust 载荷**——bench 不重建，产物比源码旧即拒绝并点名本配方（#197）；
    2026-11-28 实踩 e2e 对着三天前的产物通过），attach 矩阵与 host live e2e 各含一条 x86 目标车道
    （夹具 `x86-windows-gnu/-O2/spin.exe`）。
  - 符号无关对比（2026-11-25 实测）：把 PE 的 `IMAGE_DIRECTORY_ENTRY_DEBUG` 数据目录清零，
    IDA 就找不到伴生 PDB。同一份 `x86_64-windows-msvc/-O2/loops.exe` 上，无 PDB 的 kotama 覆盖
    PDB 真值 0.845、无 PDB 的 IDA 9.1 只有 0.751（x86 上 0.820 对 0.796）。所以「无 PDB 夹具
    recall 0.845」是符号信息上限，不是欠采样；不要再为它加无引用的 `ret` 之后起点规则。
  - ⚠️ 各 worktree 的 `fixtures/generated` 是指向 `_worktree/kotama/windows-phase/fixtures/generated` 的 junction
    （2026-11-25 实踩；2026-11-27 再踩一次）：`git worktree remove` 会**穿过 junction** 把共享夹具删空。
    移除 worktree 前**必须**先只删链接，用 PowerShell 原生删除：

    ```powershell
    Remove-Item -LiteralPath '<wt>/fixtures/generated' -Force
    ```

    ⚠️ **不要用 `cmd /c rmdir`**：本工作区路径含中文（`D:\源代码\...`），`cmd` 收到后会报
    `Invalid switch - "源代码"` 而**静默失败**，junction 仍在，紧接着的 `git worktree remove` 就把共享
    夹具删空——2026-11-27 因此两次清空（256 → 0 文件）。删完先数一下：
    `(Get-ChildItem <shared> -Recurse -File).Count` 前后应一致。
    被删空后用 `tools/build_fixtures.py --run` 与 `--targets x86_64-windows-msvc x86-windows-msvc --run` 重建。


## 版本声明

两段式（`^1` / `^0.1`）；禁三段式、`~` 区间、`^*`、`^0.*`、裸 `*`、`latest`。`devDependencies` 是唯一槽位豁免。
