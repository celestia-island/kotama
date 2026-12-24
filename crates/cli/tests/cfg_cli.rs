//! `kotama cfg` 的集成测试：确定性、分页、边的成对性。
//!
//! 这些是**二进制端到端**测试：每条都经 `CARGO_BIN_EXE_kotama` 起真进程、读它
//! 的 stdout JSON。库层的结构断言在 `kotama-decomp` 自己的单元测试里。
//!
//! 只跑在 x86 夹具存在的机器上；缺失时按 kotama 的 fixture 约定跳过。

use std::path::Path;

fn fixture(rel: &str) -> Option<std::path::PathBuf> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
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

/// 跑两次 `kotama cfg`，输出必须逐字节相同（确定性契约）。
#[test]
fn cfg_output_is_byte_identical_across_runs() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let once = kotama()
        .args(["cfg"])
        .arg(&path)
        .output()
        .expect("kotama cfg runs");
    assert!(
        once.status.success(),
        "{}",
        String::from_utf8_lossy(&once.stderr)
    );
    let twice = kotama()
        .args(["cfg"])
        .arg(&path)
        .output()
        .expect("kotama cfg runs");
    assert!(twice.status.success());
    assert_eq!(
        once.stdout, twice.stdout,
        "cfg output must be deterministic"
    );
    // 顶层形状与契约串。
    let document: serde_json::Value = serde_json::from_slice(&once.stdout).expect("valid JSON");
    assert_eq!(document["schema"], "kotama.cfg/1");
    assert!(document["nodes"].is_array());
    assert!(document["edges"].is_array());
    assert!(document["incomplete"].is_array());
    assert!(document["page"]["blocks_total"].is_number());
    assert_eq!(document["page"]["complete"], true);
    // mutate: M75 (the file projection drops its base) - the contract made
    // `base` optional for the live projection (#258); the file half still
    // names its link-time base, and this assertion is what catches the drop.
    assert!(
        document["module"]["base"]
            .as_str()
            .is_some_and(|base| base.starts_with("0x")),
        "a file projection names its base: {}",
        document["module"]
    );
}

/// 条件分支在 JSON 里必须成对出现（cond-true + cond-false）。
#[test]
fn a_conditional_branch_shows_both_edges_in_the_json() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let Some(rva) = function_rva(&path, "main") else {
        eprintln!("skip: no main in the fixture");
        return;
    };
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva])
        .output()
        .expect("kotama cfg runs");
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let edges = document["edges"].as_array().unwrap();
    // 按 (from, insn) 分组：每个条件分支点必须同时有 cond-true 与 cond-false。
    let mut sites: std::collections::BTreeMap<(String, String), Vec<String>> = Default::default();
    for edge in edges {
        let kind = edge["kind"].as_str().unwrap().to_string();
        if kind != "cond-true" && kind != "cond-false" {
            continue;
        }
        let key = (
            edge["from"].as_str().unwrap().to_string(),
            edge["insn"].as_str().unwrap().to_string(),
        );
        sites.entry(key).or_default().push(kind);
    }
    assert!(!sites.is_empty(), "fixture has a conditional branch");
    for ((from, insn), kinds) in &sites {
        let mut sorted = kinds.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            vec!["cond-false".to_string(), "cond-true".to_string()],
            "cond edges must come in pairs at {from} / {insn}"
        );
    }
}

/// 分页只切输出切片，语义不变：同一 cursor 两跑一致，且 next 指向下一块。
#[test]
fn paging_is_stable_and_semantically_neutral() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let Some(rva) = function_rva(&path, "main") else {
        eprintln!("skip: no main in the fixture");
        return;
    };
    let full = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "64"])
        .output()
        .expect("kotama cfg runs");
    assert!(full.status.success());
    let document: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    let total = document["page"]["blocks_total"].as_u64().unwrap();
    if total < 2 {
        eprintln!("skip: function is too small to page");
        return;
    }
    let first = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "1"])
        .output()
        .expect("kotama cfg runs");
    assert!(first.status.success());
    let page: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(page["page"]["blocks_returned"], 1);
    assert_eq!(page["page"]["complete"], false);
    assert_eq!(page["page"]["blocks_total"].as_u64().unwrap(), total);
    // **哪些数组分页**是契约条文（docs 的 `page` 段）：nodes/edges 按页切，
    // symbols/layout/incomplete 每页都是整函数的。这三条钉住后半句——
    // 此前唯一的分页测试只断言 blocks_returned/complete/next，那半句零覆盖。
    assert_eq!(
        page["symbols"].as_array().map(Vec::len),
        document["symbols"].as_array().map(Vec::len),
        "symbols is whole-function on every page"
    );
    assert_eq!(
        page["layout"]["order"].as_array().map(Vec::len),
        document["layout"]["order"].as_array().map(Vec::len),
        "layout is whole-function on every page"
    );
    assert_eq!(
        page["incomplete"].as_array().map(Vec::len),
        document["incomplete"].as_array().map(Vec::len),
        "incomplete is whole-function on every page"
    );
    assert_eq!(
        page["nodes"].as_array().map(Vec::len),
        Some(1),
        "nodes is paged"
    );
    // 相等断言要有牙，前提是这几段**非空且长度大于一页**：
    //   * `main` 的 `symbols` 只有 1 项，切成 1 项仍是 1 项 —— 那条在本夹具上不可证伪，
    //     真正有牙的 symbols 钉在 `symbols_are_whole_function_on_every_page`；
    //   * `incomplete` 在 main 上确实是空的（该函数没有洞），只比较、不断言非空；
    //   * `layout.order` 有 17 层，切坏就变，这条有牙。
    assert!(
        page["layout"]["order"].as_array().unwrap().len() > 1,
        "PROBE layout.order has no more than one layer; paging it would be invisible"
    );
    // `edges` 的切法是「**源块**落在本页」，目标可以跨页。这条钉住它：
    // 改成按 `to` 切时 `from` 会跑出本页集合。
    let page_ids: std::collections::BTreeSet<&str> = page["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect();
    let mut crossing = 0usize;
    for edge in page["edges"].as_array().unwrap() {
        let from = edge["from"].as_str().unwrap();
        assert!(
            page_ids.contains(from),
            "an edge on this page must have its source block on this page (got {from})"
        );
        // 只数**页内目标**的跨页：`external: true` 的边永远没有 node，把它算进来
        // 就不能证明「按源块切」（按目标切同样会留下它们）。
        let to = edge["to"].as_str().unwrap();
        let external = edge["external"].as_bool().unwrap_or(false);
        if !external && !page_ids.contains(to) {
            crossing += 1;
        }
    }
    assert!(
        crossing > 0,
        "PROBE every page edge lands inside this page; paging-by-source is then untested"
    );
    assert!(!page_ids.is_empty(), "PROBE the page has no nodes");
    let next = page["page"]["next"].as_str().expect("a next cursor");
    // 用 next 取下一页：cursor 必须落在本页首块之后。
    let second = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "1", "--cursor", next])
        .output()
        .expect("kotama cfg runs");
    assert!(second.status.success());
    let page2: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(page2["page"]["cursor"], next);
    assert_ne!(page2["nodes"][0]["id"], page["nodes"][0]["id"]);
}

/// 找夹具里某个具名函数的 RVA（kotama analyze 的 JSON 报告是权威形状）。
fn function_rva(path: &std::path::Path, name: &str) -> Option<String> {
    let output = kotama().arg("analyze").arg(path).output().ok()?;
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    document["functions"]
        .as_array()?
        .iter()
        .find(|entry| entry["name"].as_str() == Some(name))
        .map(|entry| entry["rva"].as_str().unwrap().to_string())
}

fn kotama() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_kotama"))
}

/// **S2-2 的回归钉**：游标语义的三种情形必须分开，不能都退化成「回放第一页」。
///
/// 旧缺陷：`position(..).unwrap_or(0)` 把越界游标吞成第一页并给 `complete: true`。
#[test]
fn an_out_of_range_cursor_returns_an_empty_page_not_the_first_one() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let Some(rva) = function_rva(&path, "main") else {
        eprintln!("skip: no main in the fixture");
        return;
    };
    // 远在任何块之后的游标。
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--cursor", "0xffffff00"])
        .output()
        .expect("kotama cfg runs");
    assert!(output.status.success());
    let page: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        page["page"]["blocks_returned"], 0,
        "out-of-range cursor is empty"
    );
    assert_eq!(page["page"]["complete"], true, "nothing left to read");
    assert_eq!(page["nodes"].as_array().unwrap().len(), 0);
    // 空页必须**回显请求的游标**，而不是悄悄回放第一页的游标。
    // （上一版写 `assert_ne!(cursor, nodes[0].id)`：`nodes` 为空时 `[0]` 是 Null，
    //   `assert_ne!(String, Null)` 恒真——那条断言没有牙。）
    assert_eq!(
        page["page"]["cursor"], "0xffffff00",
        "an empty page echoes the requested cursor, it does not replay the first page"
    );
}

/// **S2-2 的回归钉**：游标落在块**内部**时必须回退到包含它的那一块。
///
/// 旧缺陷：`position(start >= cursor)` 前跳到下一块首，静默丢掉包含该地址的块。
#[test]
fn a_cursor_inside_a_block_returns_that_block() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let Some(rva) = function_rva(&path, "main") else {
        eprintln!("skip: no main in the fixture");
        return;
    };
    // 先取完整图，挑一个真正跨多字节的块。
    let full = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "512"])
        .output()
        .expect("kotama cfg runs");
    let document: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    let target = document["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| {
            let start = parse_hex(node["start"].as_str().unwrap());
            let end = parse_hex(node["end"].as_str().unwrap());
            end > start + 1
        })
        .expect("a multi-byte block");
    let start = parse_hex(target["start"].as_str().unwrap());
    let inside = format!("0x{:x}", start + 1);
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--cursor", &inside])
        .output()
        .expect("kotama cfg runs");
    assert!(output.status.success());
    let page: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        page["nodes"][0]["id"].as_str().unwrap(),
        target["start"].as_str().unwrap(),
        "a mid-block cursor must fall back to the containing block, not skip it"
    );
}

/// **S2-2 的回归钉**：`--page-size 0` / `--limit 0` 是笔误，不能静默钳成 1。
#[test]
fn a_zero_page_size_is_rejected() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    for flag in ["--page-size", "--limit"] {
        let output = kotama()
            .args(["cfg"])
            .arg(&path)
            .args([flag, "0"])
            .output()
            .expect("kotama cfg runs");
        assert!(!output.status.success(), "{flag} 0 must be rejected");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("positive number"),
            "{flag} 0 must say why, got: {stderr}"
        );
    }
}

/// 边数组按 (from, kind, to) 单调——契约在三处声明，必须有一条断言。
#[test]
fn the_json_edges_are_sorted_by_the_declared_key() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let Some(rva) = function_rva(&path, "main") else {
        eprintln!("skip: no main in the fixture");
        return;
    };
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "512"])
        .output()
        .expect("kotama cfg runs");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let edges = document["edges"].as_array().unwrap();
    assert!(edges.len() > 10);
    let keys: Vec<(u64, &str, u64)> = edges
        .iter()
        .map(|edge| {
            (
                parse_hex(edge["from"].as_str().unwrap()),
                edge["kind"].as_str().unwrap(),
                parse_hex(edge["to"].as_str().unwrap()),
            )
        })
        .collect();
    for pair in keys.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "edges out of declared order: {:?} then {:?}",
            pair[0],
            pair[1]
        );
    }
}

fn parse_hex(value: &str) -> u64 {
    u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
}

/// **S1-2 回归钉**：`--page-size` 不被 `--limit` 默认值钳制。
///
/// 这条必须跑在**块数大于默认页**的函数上：旧版用的是只含 1 块函数的夹具，
/// 于是 `> 4 blocks` 的前置条件永远不满足、测试永远 skip，变异全绿。这里用
/// host-samples/true 的 0x2a70（415 块）。
///
/// 变异证据（复现命令 = `cargo test -p kotama-cli --test cfg_cli`）：
/// mutate:cli-limit-clamps-pagesize — 把 `let take = options.page_size;` 改成
/// `let take = options.limit.min(options.page_size);` 后本测试失败（回 256 而非 415）。
#[test]
fn page_size_is_not_silently_clamped_by_limit() {
    // 用**自建**夹具（vtable@0xc840，361 块），不用 host-samples：后者是
    // build_fixtures.py 从宿主的 /usr/bin/true 拷来的，未钉版本/未钉 sha，
    // 换 distro 或 coreutils 版本就会从绿变红，Windows 台架上则直接 skip。
    let Some(path) = fixture("x86_64-linux-gnu/-O2/vtable") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let target = "0xc840";
    let big = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", target, "--page-size", "1000"])
        .output()
        .expect("kotama cfg runs");
    assert!(
        big.status.success(),
        "{}",
        String::from_utf8_lossy(&big.stderr)
    );
    let page: serde_json::Value = serde_json::from_slice(&big.stdout).unwrap();
    let total = page["page"]["blocks_total"].as_u64().unwrap();
    assert!(
        total > 256,
        "this fixture must exceed the default page or the test proves nothing (got {total})"
    );
    assert_eq!(
        page["page"]["blocks_returned"].as_u64().unwrap(),
        total,
        "--page-size 1000 must return the whole function, not a 256 clamp"
    );
    assert_eq!(page["page"]["complete"], true);
    // 两个都给且不一致：明说，不替用户选。
    let conflict = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", target, "--page-size", "10", "--limit", "20"])
        .output()
        .expect("kotama cfg runs");
    assert!(
        !conflict.status.success(),
        "disagreeing knobs must be rejected"
    );
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("disagree"), "got: {stderr}");
}

/// **S1-3 回归钉**：`symbols` 按**解析后的 u64** 排序，不是十六进制字符串。
///
/// 变异证据（复现命令 = `cargo test -p kotama-cli --test cfg_cli`）：
/// mutate:symbols-string-sort — 把比较改回 `(&a.addr, &a.name).cmp(...)` 后本测试失败
/// （0xb0d0 会排到 0x289d0 之后）。
#[test]
fn symbols_are_sorted_by_numeric_address() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/vtable") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", "0xb0d0", "--page-size", "4096"])
        .output()
        .expect("kotama cfg runs");
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let symbols = document["symbols"].as_array().unwrap();
    assert!(symbols.len() >= 2, "this fixture has several call targets");
    let addresses: Vec<u64> = symbols
        .iter()
        .map(|symbol| parse_hex(symbol["addr"].as_str().unwrap()))
        .collect();
    for pair in addresses.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "symbols must be addr-ascending as integers, got {addresses:?}"
        );
    }
    // 函数自身的入口一般是最小地址：至少它必须在首位或与最小者相等。
    let first = parse_hex(symbols[0]["addr"].as_str().unwrap());
    assert_eq!(first, *addresses.iter().min().unwrap());
    // 每个 symbol 的 kind 都是契约词汇里的字面量（S3：symbols.kind 也要钉）。
    for symbol in symbols {
        assert_eq!(
            symbol["kind"].as_str().unwrap(),
            "function",
            "symbols.kind currently only emits 'function'"
        );
    }
}

/// **S1-5 / S3 回归钉**：`layout` 是**真分层**，不是退化的地址序。
///
/// 变异证据（复现命令 = `cargo test -p kotama-cli --test cfg_cli`）：
/// mutate:layout-longest-path — 把 `rank` 换回 DFS 发现序后本测试失败
/// （switch.main 会从 8 层变成 17 层，10 个 arm 散到不同层）。
#[test]
fn layout_ranks_are_real_layers_not_address_order() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/switch") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let output = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", "0x1510", "--page-size", "4096"])
        .output()
        .expect("kotama cfg runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rank = document["layout"]["rank"].as_object().unwrap();
    let nodes: Vec<&str> = document["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect();
    // rank 的键必须恰好是 node id 集合（不许多、不许少）。
    let keys: std::collections::BTreeSet<&str> = rank.keys().map(String::as_str).collect();
    let ids: std::collections::BTreeSet<&str> = nodes.iter().copied().collect();
    assert_eq!(keys, ids, "layout.rank keys must be exactly the node ids");
    // 真分层：不同层数必须显著少于块数（地址序会等于块数）。
    let layers: std::collections::BTreeSet<u64> =
        rank.values().map(|value| value.as_u64().unwrap()).collect();
    assert!(
        layers.len() < nodes.len(),
        "layers ({}) must be fewer than blocks ({}); equal means address order",
        layers.len(),
        nodes.len()
    );
    // 复核判据一：`switch.main` 恰好 8 层（不是「少于块数」那么松）。
    assert_eq!(
        layers.len(),
        8,
        "switch.main has exactly 8 layers, got {:?}",
        layers
    );
    // 复核判据二：入口块在第 0 层。
    assert_eq!(
        rank.get("0x1510").and_then(|v| v.as_u64()),
        Some(0),
        "the entry block sits on layer 0"
    );
    // 复核判据三：非环边一律 rank(to) > rank(from)。
    // 环边 = to 能沿前向边回到 from 的那些；这里用「反向可达」判。
    let mut forward: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
    for edge in document["edges"].as_array().unwrap() {
        if edge["external"].as_bool().unwrap_or(false) {
            continue;
        }
        let from = parse_hex(edge["from"].as_str().unwrap());
        let to = parse_hex(edge["to"].as_str().unwrap());
        forward.entry(from).or_default().push(to);
    }
    let reaches = |start: u64, goal: u64| -> bool {
        let mut seen = std::collections::BTreeSet::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            if node == goal {
                return true;
            }
            if !seen.insert(node) {
                continue;
            }
            if let Some(next) = forward.get(&node) {
                stack.extend(next.iter().copied());
            }
        }
        false
    };
    let mut checked = 0;
    for (from, targets) in &forward {
        let Some(from_rank) = rank.get(&format!("0x{from:x}")).and_then(|v| v.as_u64()) else {
            continue;
        };
        for to in targets {
            // 回边（to 能回到 from）不参与分层，跳过。
            if reaches(*to, *from) {
                continue;
            }
            let Some(to_rank) = rank.get(&format!("0x{to:x}")).and_then(|v| v.as_u64()) else {
                continue;
            };
            assert!(
                to_rank > from_rank,
                "a forward edge must go to a deeper layer: {from:x}({from_rank}) -> {to:x}({to_rank})"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 5,
        "enough forward edges to be meaningful, got {checked}"
    );
    // switch 的十个跳转表手臂必须落在**同一层**（它们都跳回同一个汇合点）。
    let arms: Vec<&str> = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["via"].as_str() == Some("jump-table"))
        .map(|edge| edge["to"].as_str().unwrap())
        .collect();
    assert_eq!(arms.len(), 10, "ten switch arms");
    let arm_layers: std::collections::BTreeSet<u64> = arms
        .iter()
        .map(|arm| {
            rank.get(*arm)
                .and_then(|v| v.as_u64())
                .expect("arm has a rank")
        })
        .collect();
    assert_eq!(
        arm_layers.len(),
        1,
        "sibling switch arms share one layer, got {arm_layers:?}"
    );
    // 复核判据：十臂都在**第 4 层**（不是「随便同一层」）。
    // 分层算法一改，这条会红。
    assert_eq!(
        arm_layers.iter().copied().collect::<Vec<u64>>(),
        vec![4],
        "the ten switch arms sit on layer 4"
    );
    // order 必须是层内按地址升序。
    let order: Vec<u64> = document["layout"]["order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| parse_hex(value.as_str().unwrap()))
        .collect();
    let mut expected = order.clone();
    expected.sort_by_key(|address| {
        (
            rank.get(&format!("0x{address:x}"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            *address,
        )
    });
    assert_eq!(order, expected, "layout.order must be layer-then-address");
}
/// **每条边的 `to` 都必须是一个 node id**（除非显式标了 `external`）。
///
/// 旧缺陷：跳转表手臂直接发源表里的精确地址，8/8927 条边的 `to` 落在某个块
/// 内部且 `external` 为假 —— 渲染器拿到的是悬空边。
///
/// 归一化只在**一个**执行点落地（发边循环之后那一段），`IndirectJump` 分支发原始地址。
/// 曾经两处都做，导致单点变异被另一处兜住——这正是「空钉」的成因；只有两处同删时
/// 才抓得住，那条 MUT 行点名的单点变异则永远抓不住。
///
/// MUT:decomp-no-blockstart-normalization — 把 `Some(block) => { edge.to = block.start; true }`
/// 改成 `Some(_block) => true`（去掉折叠）后运行
/// `cargo test -p kotama-cli --test cfg_cli every_edge_lands`，本用例失败：
/// `x86_64-linux-gnu/-O2/vtable: edge 0xc87c -> 0xd9ba (indirect) has no node and is not external`。
#[test]
fn every_edge_lands_on_a_node_unless_it_is_external() {
    // vtable 是唯一真正含「手臂目标落在块内部」的夹具（复核实测：10 个夹具里
    // 228 条 mid-block 手臂全在它身上）；只跑 switch/loops 时归一化变异是绿的。
    for lane in [
        "x86_64-linux-gnu/-O2/switch",
        "x86_64-linux-gnu/-O2/loops",
        "x86_64-linux-gnu/-O2/vtable",
    ] {
        let Some(path) = fixture(lane) else {
            eprintln!("skip: fixtures not built");
            return;
        };
        let report = kotama().arg("analyze").arg(&path).output().unwrap();
        let document: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
        for entry in document["functions"].as_array().unwrap() {
            let rva = entry["rva"].as_str().unwrap();
            let out = kotama()
                .args(["cfg"])
                .arg(&path)
                .args(["--function", rva, "--page-size", "4096"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "cfg failed on {lane} @ {rva}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let page: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            let ids: std::collections::BTreeSet<&str> = page["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|node| node["id"].as_str().unwrap())
                .collect();
            for edge in page["edges"].as_array().unwrap() {
                let to = edge["to"].as_str().unwrap();
                let external = edge["external"].as_bool().unwrap_or(false);
                assert!(
                    ids.contains(to) || external,
                    "{lane}: edge {from} -> {to} ({kind}) has no node and is not external",
                    from = edge["from"].as_str().unwrap(),
                    kind = edge["kind"].as_str().unwrap()
                );
            }
        }
    }
}

/// **S1 溢出回归钉**：`--cursor` 与 `--page-size` 同时巨大时不许 panic。
///
/// release 二进制曾在这里 `attempt to add with overflow`（EXIT=101）——
/// 分页参数是外部输入，越界只能退化成「到末尾」。
#[test]
fn a_huge_cursor_and_page_size_do_not_overflow() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/loops") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    let out = kotama()
        .args(["cfg"])
        .arg(&path)
        .args([
            "--cursor",
            "0xfffffffffffffff0",
            "--page-size",
            "18446744073709551615",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "huge cursor + page size must not panic: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let page: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        page["page"]["blocks_returned"], 0,
        "an out-of-range cursor returns an empty page"
    );
    assert_eq!(page["page"]["complete"], true);
}

/// **`-h` 行为回归钉**：stdout 非空、stderr 空、退出 0。
///
/// 此前这条修复没有任何测试点名——把两行 `println!` 改成 `eprintln!` 后
/// `cfg_cli` 全绿，修复不可证伪。
#[test]
fn help_goes_to_stdout_and_exits_zero() {
    let out = kotama().args(["cfg", "-h"]).output().unwrap();
    assert!(out.status.success(), "help must exit 0");
    assert!(!out.stdout.is_empty(), "help must go to stdout, not stderr");
    assert!(
        out.stderr.is_empty(),
        "help wrote to stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("cfg <path>"),
        "help should name the subcommand: {text}"
    );
}

/// **`symbols` 每页整函数**——上一版把它钉在 `main`（`symbols` 只有 1 项），
/// 切成 1 项仍是 1 项，那条断言恒真。这里用 `vtable` 里含 29 个符号的函数：
/// 按页切会只剩 1 项，不切则与整函数等长。
///
/// MUT:paging-truncates-symbols — 在 `symbols_for(..)` 之后加 `.take(take)`，本测试失败。
#[test]
fn symbols_are_whole_function_on_every_page() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/vtable") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    // 0x11e40 是 vtable 里符号最多的函数（实测 29 个，块数 298）。
    let rva = "0x11e40";
    let whole = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", rva, "--page-size", "4096"])
        .output()
        .expect("kotama cfg runs");
    assert!(whole.status.success());
    let full: serde_json::Value = serde_json::from_slice(&whole.stdout).unwrap();
    let total = full["symbols"].as_array().unwrap().len();
    assert!(
        total > 1,
        "PROBE this fixture has {total} symbol(s); the equality would prove nothing"
    );
    let first = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", rva, "--page-size", "1"])
        .output()
        .expect("kotama cfg runs");
    assert!(first.status.success());
    let page: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(page["page"]["blocks_returned"], 1);
    assert_eq!(
        page["symbols"].as_array().unwrap().len(),
        total,
        "symbols is whole-function: a one-block page still carries all of them"
    );
}
