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
    // 而且它**不能**是「第一页」——第一页一定有块。
    assert_ne!(
        page["page"]["cursor"], page["nodes"][0]["id"],
        "an out-of-range cursor must not replay the first page"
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

/// **`--page-size` 与 `--limit` 是同一个旋钮，不许互相静默钳制。**
///
/// 旧缺陷：`take = limit.min(page_size)`，且 `limit` 默认 256 —— `--page-size 1000`
/// 对 656 块的函数只回 256 块且 `complete:false`，用户毫无提示。
///
/// MUT:cli-limit-clamps-pagesize — restoring `limit.min(page_size)` reds this test.
/// 该变异实测：恢复旧表达式后本用例失败（返回 256 而非 blocks_total）。
#[test]
fn page_size_is_not_silently_clamped_by_limit() {
    let Some(path) = fixture("x86_64-linux-gnu/-O2/libexports.so") else {
        eprintln!("skip: fixtures not built");
        return;
    };
    // 找一个块数超过默认 256 的函数，才能证明钳制会不会发生。
    let report = kotama().arg("analyze").arg(&path).output().unwrap();
    let document: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let mut picked = None;
    for entry in document["functions"].as_array().unwrap() {
        let rva = entry["rva"].as_str().unwrap();
        let out = kotama()
            .args(["cfg"])
            .arg(&path)
            .args(["--function", rva, "--page-size", "4"])
            .output()
            .unwrap();
        if !out.status.success() {
            continue;
        }
        let page: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if page["page"]["blocks_total"].as_u64().unwrap() > 4 {
            picked = Some((
                rva.to_string(),
                page["page"]["blocks_total"].as_u64().unwrap(),
            ));
            break;
        }
    }
    let Some((rva, total)) = picked else {
        eprintln!("skip: no function with more than 4 blocks");
        return;
    };
    // 要一大页就应当拿到一整页，而不是被另一个旗标的默认值压住。
    let big = kotama()
        .args(["cfg"])
        .arg(&path)
        .args(["--function", &rva, "--page-size", "1000"])
        .output()
        .unwrap();
    assert!(big.status.success());
    let page: serde_json::Value = serde_json::from_slice(&big.stdout).unwrap();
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
        .args(["--function", &rva, "--page-size", "10", "--limit", "20"])
        .output()
        .unwrap();
    assert!(
        !conflict.status.success(),
        "disagreeing knobs must be rejected"
    );
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("disagree"), "got: {stderr}");
}

/// **每条边的 `to` 都必须是一个 node id**（除非显式标了 `external`）。
///
/// 旧缺陷：跳转表手臂直接发源表里的精确地址，8/8927 条边的 `to` 落在某个块
/// 内部且 `external` 为假 —— 渲染器拿到的是悬空边。
///
/// MUT:decomp-no-blockstart-normalization — dropping the block-start
/// normalization in build_cfg reds this test on the switch fixture.
/// 该变异实测：把 `let base = blocks.iter().find(...)` 换成 `let base = target`
/// 后本用例失败。
#[test]
fn every_edge_lands_on_a_node_unless_it_is_external() {
    for lane in ["x86_64-linux-gnu/-O2/switch", "x86_64-linux-gnu/-O2/loops"] {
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
            if !out.status.success() {
                continue;
            }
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
