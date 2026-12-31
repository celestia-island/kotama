//! kotama 命令行入口。
//!
//! 已实现：`analyze <path> [--decompile] [--limit N]`（静态管线 P0）。
//! `serve` 起 MCP 面（stdio / HTTP / 本地 socket）；设计案 `_reports/reveng-toolkit-20261123/PLAN.md`。

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use kotama::AddressSpace;
use kotama::ABI_VERSION;
use kotama_backend_ghidra::GhidraOracle;
use kotama_cfg as cfg;
use kotama_cfg::load_module;
use kotama_decomp::decompile_function_bounded_with_exceptions;
use kotama_host::TargetProcess;
use kotama_scan::call_graph;
use kotama_scan::discover;
use kotama_scan::field_xrefs;
use kotama_scan::string_xrefs;
use kotama_scan::vtables_with_rtti;
use serde::Serialize;

mod hook;
mod proxy;
mod resource;
mod runtime;
mod serve;

const USAGE: &str = "\
kotama — static dissection and live instrumentation for binaries

Usage: kotama <command> [options]

Commands:
  analyze <path>           Static pass: sections, imports, functions (with evidence), pseudo-C
                             --decompile        also emit pseudo-C for the first --limit functions
                             --limit <N>        how many functions to decompile (default 8)
                             --xref             also emit the function-level call graph
                             --strings          also emit string cross-references
                             --fields           also emit [base+disp] field accesses grouped by offset
                             --vtables          also emit vtables (generic pointer tables plus RTTI-anchored ones)
                             --extract-resource <index>  write the raw PE resource payload at this resources[] index
                             --resource-output <path>   destination for --extract-resource (must not exist)
                             --rtti             also emit MSVC RTTI/vtable facts (PE/MSVC)
  oracle <path> [--dump <ghidra-list>]
                           Run Ghidra headless and diff its function list against ours;
                           --dump keeps the raw Ghidra manifest for local analysis
  live attach <pid>        List modules of a running process (ELF + wine/native PE)
  live analyze <pid> [--module N]  Parse a live image (PE first, else main ELF) and discover functions
  live scan <pid> (--exact u32:N|f32:F|bytes:HEX | --unknown u32|i32|u64|f32)
                             [--then unchanged|changed|increased|decreased --times N]
                             Scan live memory (writable regions) and narrow;
                             --unknown records every aligned slot first (Cheat
                             Engine's unknown-initial-value entry), then narrows;
                             candidates stop at 200000 and `truncated` says so
  live time-probe <pid> [--api NAME]...
                             List which time APIs a live process imports and where their GOT slots point
  live ptrscan <pid> <target> [--max-depth N] [--max-offset N] [--max-slots N] [--limit N]
                             [--max-visits N] [--width 4|8]
                             Pointer scan: walk back from the target address to static
                             module anchors, one offset per level (Cheat Engine's
                             pointer scan). Target is 0x… or decimal; --width
                             defaults to the target's own pointer width.
  live write <pid> <addr> u32:N|... --write   Write memory (requires --write)
  live trace <pid> <addr-hex> [--seconds N]  INT3 breakpoint hit counting (Linux)
  live launch --preload <so> -- <cmd...>    Own-launch with the payload agent (Linux)
  live speed --preload <so> --factor <f> -- <cmd...>
                           Launch with the payload and scale the target's read-group clocks
                           (clock_gettime / gettimeofday / time) by <f> (x86_64 Linux); the
                           hooks live as long as the target; the install report goes to stderr
  live speed <pid> --preload <so> --factor <f>
                           Attach to a running target by pid (same user, glibc-dynamic x86_64):
                           inject the payload and scale its clocks by <f>; stdin rescales a
                           running target line by line; the hooks stay as long as the target
  live freeze <pid> <addr> u32:N --seconds N --write   Pin a value
  live inject --payload <dll> [--transport pipe|tcp] [--pid <pid> | -- <cmd...>] [--load-only]
                             Launch or attach, inject, handshake (Windows); --load-only skips the agent protocol
  export <path>            Emit annotation scripts for other RE tools
                             --format idc|idapython|rizin   (required)
  proxy inspect <dll>      Show the complete PE export table
  proxy generate <dll> --output <dir> [--backing <name>] [--build]
                           Generate a complete forwarding mirror and manifest; optionally build it with Zig
                             --override <name> / --override-ordinal <n>   local symbols from --hooks <file.c>
                             --exclude <name> / --exclude-ordinal <n>     deny wins over include
                             --log-all / --log <name> / --log-ordinal <n> / --log-regex <re>
                             --log-exclude*                               entry logging; deny wins
                           Refuses an input with an alias group; a quoted keyword export name is
                           written quoted so lld reads it as a name.
  cfg <path>               CFG as kotama.cfg/1 JSON; see `--help` or docs/kotama.cfg.md
  functions <path>         Function table as kotama.functions/1 JSON
  pseudo <path> [--function <rva>]  One function's pseudo-C as kotama.pseudo/1 JSON
  hex <path> --rva <rva> [--len N]  A hex window of the image as kotama.hex/1 JSON
  resource identify <path> Identify SWF / VBS / DOS COM
  resource info <path>     [--kind swf|vbs|dos-com] parsed metadata as JSON
  resource extract <path> --output <path> [--kind ...] [--max-output <bytes>]
                           Extract verbatim bytes or decoded text (feature-gated)
  serve [--stdio] [--http <addr>] [--socket <path>]  Start the service surface (MCP over
                           stdio, HTTP or a local socket); default --stdio, one JSON-RPC request
                           per line until stdin ends;

Options:
  -h, --help              Print this help
  -V, --version           Print version and payload ABI version";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!(
                "kotama {} (payload ABI {ABI_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Some("analyze") => analyze(&args.collect::<Vec<_>>()),
        Some("oracle") => oracle(&args.collect::<Vec<_>>()),
        Some("cfg") => cfg::run(&args.collect::<Vec<_>>()),
        Some("functions") => cfg::run_functions(&args.collect::<Vec<_>>()),
        Some("pseudo") => cfg::run_pseudo(&args.collect::<Vec<_>>()),
        Some("hex") => cfg::run_hex(&args.collect::<Vec<_>>()),
        Some("export") => export(&args.collect::<Vec<_>>()),
        Some("live") => live(&args.collect::<Vec<_>>()),
        Some("pack") => pack(&args.collect::<Vec<_>>()),
        Some("hook") => hook::run(&args.collect::<Vec<_>>()),
        Some("proxy") => proxy::run(&args.collect::<Vec<_>>()),
        Some("runtime") => runtime::run(&args.collect::<Vec<_>>()),
        Some("resource") => resource::run(&args.collect::<Vec<_>>()),
        Some("serve") => serve::run(&args.collect::<Vec<_>>()),
        Some(command) => {
            eprintln!("kotama: unknown command `{command}`\n\n{USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn oracle(args: &[String]) -> ExitCode {
    let mut path: Option<&str> = None;
    let mut dump: Option<&str> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dump" => {
                let Some(value) = args.get(index + 1) else {
                    eprintln!("kotama: --dump wants a path\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                dump = Some(value);
                index += 2;
            }
            value if path.is_none() => {
                path = Some(value);
                index += 1;
            }
            value => {
                eprintln!("kotama: unexpected oracle argument `{value}`\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        eprintln!("kotama: oracle wants a path\n\n{USAGE}");
        return ExitCode::from(2);
    };
    let module = match load_module(path) {
        Ok((module, diagnostics)) => {
            for line in &diagnostics {
                eprintln!("{line}");
            }
            module
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let functions = discover(&module);

    let oracle = match GhidraOracle::from_env() {
        Ok(oracle) => oracle,
        Err(err) => {
            eprintln!("kotama: oracle lane unavailable: {err}");
            return ExitCode::from(3);
        }
    };
    eprintln!("# oracle: {}", oracle.describe());
    let work_root = std::env::temp_dir().join(format!("kotama-oracle-{}", std::process::id()));
    let result = (|| -> Result<serde_json::Value, String> {
        let theirs = oracle
            .function_list(Path::new(path), &work_root)
            .map_err(|e| e.to_string())?;
        if let Some(dump_path) = dump {
            std::fs::copy(work_root.join("functions.txt"), dump_path)
                .map_err(|e| format!("copy Ghidra manifest to {dump_path}: {e}"))?;
        }
        let report = kotama_backend_ghidra::differential(&functions, &theirs, 25);
        #[derive(Serialize)]
        struct OnlyOurs {
            rva: String,
            evidence: Vec<&'static str>,
        }
        #[derive(Serialize)]
        struct OnlyTheirs {
            rva: String,
            name: String,
        }
        #[derive(Serialize)]
        struct OracleReport {
            binary: String,
            container: &'static str,
            ours: usize,
            ghidra: usize,
            matched: usize,
            jaccard: f64,
            only_ours: Vec<OnlyOurs>,
            only_ghidra: Vec<OnlyTheirs>,
        }
        serde_json::to_value(OracleReport {
            binary: std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.to_string()),
            container: module.container.short(),
            ours: report.ours,
            ghidra: report.theirs,
            matched: report.matched,
            jaccard: report.jaccard,
            only_ours: report
                .only_ours
                .iter()
                .map(|(rva, evidence)| OnlyOurs {
                    rva: format!("0x{rva:x}"),
                    evidence: evidence.clone(),
                })
                .collect(),
            only_ghidra: report
                .only_theirs
                .iter()
                .map(|(rva, name)| OnlyTheirs {
                    rva: format!("0x{rva:x}"),
                    name: name.clone(),
                })
                .collect(),
        })
        .map_err(|e| e.to_string())
    })();
    let _ = std::fs::remove_dir_all(&work_root);
    match result {
        Ok(report) => {
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: oracle failed: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `analyze` 的 JSON 报告形状（确定性：全按 RVA / 名字排序）。
#[derive(Serialize)]
struct Report {
    module_id: String,
    container: &'static str,
    arch: &'static str,
    entry: Option<String>,
    sections: Vec<SectionJson>,
    imports: Vec<String>,
    function_count: usize,
    functions: Vec<FunctionJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edges: Option<Vec<EdgeJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    string_xrefs: Option<Vec<StringXrefJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    field_xrefs: Option<Vec<FieldXrefJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vtables: Option<Vec<VtableJson>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exceptions: Vec<ExceptionJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtti: Option<RttiJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    resources: Vec<ResourceJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_info: Option<VersionJson>,
}

/// MSVC RTTI facts exposed by the CLI; deterministic order comes from the scanner.
#[derive(Serialize)]
struct RttiJson {
    vtables: Vec<RttiVtableJson>,
    type_descriptors: Vec<RttiTypeJson>,
}

#[derive(Serialize)]
struct RttiVtableJson {
    locator_ptr_rva: String,
    address_point: String,
    class_name: String,
    offset: u32,
    constructor_disp: u32,
    hierarchy_rva: String,
    bases: Vec<RttiBaseJson>,
    slots: Vec<String>,
}

#[derive(Serialize)]
struct RttiBaseJson {
    rva: String,
    class_name: String,
    num_contained_bases: u32,
    member_disp: i32,
    vbtable_disp: i32,
    vbase_disp: i32,
}

#[derive(Serialize)]
struct RttiTypeJson {
    rva: String,
    mangled: String,
    class_name: String,
}

fn format_version(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)
}

/// PE RT_VERSION 的版本事实。
#[derive(Serialize)]
struct VersionJson {
    file_version: Option<String>,
    product_version: Option<String>,
    strings: BTreeMap<String, String>,
}

/// 一条 PE 资源目录叶子；地址是模块 RVA。
#[derive(Serialize)]
struct ResourceJson {
    type_id: u32,
    type_name: Option<String>,
    id: u32,
    name: Option<String>,
    language: u32,
    code_page: u32,
    rva: String,
    size: u64,
}

/// 一条 PE64 exception/unwind 事实；地址全部是模块 RVA。
#[derive(Serialize)]
struct ExceptionJson {
    begin: String,
    end: String,
    unwind_info: Option<String>,
    flags: Option<u8>,
    prolog_size: Option<u8>,
    handler: Option<String>,
    chained_begin: Option<String>,
}

/// 一个识别出的 vtable（`--vtables` 时才有）。
#[derive(Serialize)]
struct VtableJson {
    rva: String,
    targets: Vec<String>,
    kind: &'static str,
}

/// 一条字符串引用（`--strings` 时才有）。
#[derive(Serialize)]
struct StringXrefJson {
    func: String,
    rva: String,
    text: String,
}

/// 一条结构体字段访问（`--fields` 时才有）。
#[derive(Serialize)]
struct FieldAccessJson {
    func: String,
    insn: String,
    width: u32,
    write: bool,
}

/// 按成员偏移聚合的字段访问。
#[derive(Serialize)]
struct FieldXrefJson {
    disp: i64,
    accesses: Vec<FieldAccessJson>,
}

/// 一条函数级调用边（`--xref` 时才有）。
#[derive(Serialize)]
struct EdgeJson {
    from: String,
    to: String,
}

#[derive(Serialize)]
struct SectionJson {
    rva: String,
    size: u64,
    name: String,
    executable: bool,
}

#[derive(Serialize)]
struct FunctionJson {
    rva: String,
    size: u64,
    size_inferred: bool,
    name: Option<String>,
    evidence: Vec<&'static str>,
}

/// 找伴生 PDB：zig/mingw 产出 `<stem>.pdb`（替换扩展名），MSVC 也常见 `<file>.pdb`。
/// `live`：活体会话（Linux /proc+wine 与原生 Windows 共用 host facade）。
fn live(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let Some(sub) = iter.next() else {
        eprintln!("kotama: live wants a subcommand\n\n{USAGE}");
        return ExitCode::from(2);
    };
    // launch / inject / speed 自己解析目标（launch / inject 拉起命令；speed 是 pid 或 -- 命令）；
    // 其余子命令第一个参数是 pid。
    let pid = if sub == "launch" || sub == "inject" || sub == "speed" {
        0
    } else {
        let Some(pid_raw) = iter.next() else {
            eprintln!("kotama: {sub} wants a pid");
            return ExitCode::from(2);
        };
        match pid_raw.parse::<i32>() {
            Ok(pid) => pid,
            Err(_) => {
                eprintln!("kotama: pid must be a number, got {pid_raw:?}");
                return ExitCode::from(2);
            }
        }
    };
    // launch / speed 自己开句柄；其余子命令按 pid 开。
    let open_process = || match TargetProcess::open(pid) {
        Ok(process) => process,
        Err(_) => {
            eprintln!("kotama: cannot open pid {pid} (gone or not permitted)");
            std::process::exit(2);
        }
    };

    match sub.as_str() {
        "scan" => {
            let args: Vec<String> = iter.cloned().collect();
            live_scan(open_process(), &args)
        }
        "ptrscan" => {
            let args: Vec<String> = iter.cloned().collect();
            live_pointer_scan(open_process(), &args)
        }
        #[cfg(target_os = "linux")]
        "time-probe" => {
            let args: Vec<String> = iter.cloned().collect();
            live_time_probe(open_process(), &args)
        }
        "write" => {
            let args: Vec<String> = iter.cloned().collect();
            live_write(open_process(), &args)
        }
        "freeze" => {
            let args: Vec<String> = iter.cloned().collect();
            live_freeze(open_process(), &args)
        }
        #[cfg(target_os = "linux")]
        "trace" => {
            let args: Vec<String> = iter.cloned().collect();
            live_trace(open_process(), &args)
        }
        #[cfg(not(target_os = "linux"))]
        "trace" => {
            eprintln!("kotama: live trace is currently Linux-only");
            ExitCode::FAILURE
        }
        #[cfg(target_os = "linux")]
        "launch" => {
            let args: Vec<String> = iter.cloned().collect();
            live_launch(&args)
        }
        #[cfg(not(target_os = "linux"))]
        "launch" => {
            eprintln!(
                "kotama: live launch is currently Linux-only; use the Windows injection lane"
            );
            ExitCode::FAILURE
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "speed" => {
            let args: Vec<String> = iter.cloned().collect();
            live_speed(&args)
        }
        #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
        "speed" => {
            eprintln!("kotama: live speed is currently x86_64 Linux-only");
            ExitCode::FAILURE
        }
        #[cfg(not(target_os = "linux"))]
        "speed" => {
            eprintln!("kotama: live speed is currently x86_64 Linux-only");
            ExitCode::FAILURE
        }
        #[cfg(target_os = "windows")]
        "inject" => {
            let args: Vec<String> = iter.cloned().collect();
            live_inject(&args)
        }
        #[cfg(not(target_os = "windows"))]
        "inject" => {
            eprintln!("kotama: live inject is currently Windows-only");
            ExitCode::FAILURE
        }
        "attach" => match open_process().modules() {
            Ok(modules) => {
                #[derive(Serialize)]
                struct ModuleJson {
                    base: String,
                    size: u64,
                    kind: &'static str,
                    path: String,
                }
                let modules: Vec<ModuleJson> = modules
                    .iter()
                    .map(|m| ModuleJson {
                        base: format!("0x{:x}", m.base),
                        size: m.size,
                        kind: match m.kind {
                            kotama_proto::ModuleKind::Elf => "elf",
                            kotama_proto::ModuleKind::WinePe => "wine-pe",
                            kotama_proto::ModuleKind::NativePe => "native-pe",
                        },
                        path: m.path.clone(),
                    })
                    .collect();
                match serde_json::to_string_pretty(&modules) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("kotama: {err}");
                        return ExitCode::FAILURE;
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("kotama: {err}");
                ExitCode::from(2)
            }
        },
        "analyze" => {
            let process = open_process();
            // --module <name> chooses the image; without it a PE image (wine or
            // native) is tried first, then the process's main ELF image.
            let module = match require_flag_value(args, "--module") {
                Ok(value) => value,
                Err(()) => {
                    eprintln!("kotama: --module wants a module name");
                    return ExitCode::from(2);
                }
            };
            if module.is_some() || process.pe_image(None).is_err() {
                return live_analyze_elf(&process, pid, module.as_deref());
            }
            let Ok(image) = process.pe_image(None) else {
                eprintln!("kotama: no PE module in pid {pid}");
                return ExitCode::from(2);
            };
            let functions = kotama_scan::discover_with(
                // 按映像自身的机器位解码；活体内的绝对指针已重定位到实际加载基址。
                kotama_scan::ScanView {
                    container: image.container,
                    arch: image.arch,
                    image_base: image.base,
                    entry_rva: image.entry_rva,
                    sections: &image.sections,
                    symbols: &[],
                    dynamic_symbols: &[],
                    debug_functions: &[],
                    // A live process has no frame section parsed; the PE path uses .pdata.
                    eh_frame_functions: &[],
                },
                &image,
            );
            #[derive(Serialize)]
            struct LiveJson {
                pid: i32,
                image_base: String,
                container: &'static str,
                arch: &'static str,
                entry: Option<String>,
                module_id: String,
                sections: Vec<SectionJson>,
                function_count: usize,
                pdata_functions: usize,
                functions: Vec<FunctionJson>,
            }
            let report = LiveJson {
                pid,
                image_base: format!("0x{:x}", image.base),
                container: image.container.short(),
                arch: image.arch.short(),
                entry: image.entry_rva.map(|rva| format!("0x{rva:x}")),
                module_id: image.module_id().to_hex(),
                sections: image
                    .sections
                    .iter()
                    .map(|s| SectionJson {
                        rva: format!("0x{:x}", s.rva),
                        size: s.size,
                        name: s.name.clone(),
                        executable: s.executable,
                    })
                    .collect(),
                function_count: functions.len(),
                pdata_functions: functions
                    .iter()
                    .filter(|f| f.evidence.contains(&kotama_scan::Evidence::Pdata))
                    .count(),
                functions: functions
                    .iter()
                    .map(|f| FunctionJson {
                        rva: format!("0x{:x}", f.rva),
                        size: f.size,
                        size_inferred: f.size_inferred,
                        name: f.name.clone(),
                        evidence: f.evidence.iter().map(|e| e.short()).collect(),
                    })
                    .collect(),
            };
            match serde_json::to_string_pretty(&report) {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("kotama: {err}");
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("kotama: unknown live subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}

/// `live launch --preload <so> -- <cmd...>`：own-launch 注入 + 握手巡检。
#[cfg(target_os = "linux")]
fn live_launch(args: &[String]) -> ExitCode {
    let Some(preload_index) = args.iter().position(|arg| arg == "--preload") else {
        eprintln!("kotama: launch wants --preload <payload.so>");
        return ExitCode::from(2);
    };
    let Some(payload) = args.get(preload_index + 1) else {
        eprintln!("kotama: --preload wants a path");
        return ExitCode::from(2);
    };
    let Some(split) = args.iter().position(|arg| arg == "--") else {
        eprintln!("kotama: launch wants -- before the command");
        return ExitCode::from(2);
    };
    let command: Vec<String> = args[split + 1..].to_vec();
    if command.is_empty() {
        eprintln!("kotama: launch wants a command after --");
        return ExitCode::from(2);
    }
    let mut launched = match kotama_host::launch::launch(payload, &command) {
        Ok(launched) => launched,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let report = match kotama_host::launch::probe(&mut launched, &command) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("kotama: {err}");
            let _ = launched.child.kill();
            return ExitCode::FAILURE;
        }
    };
    #[derive(Serialize)]
    struct LaunchJson {
        pid: i32,
        capabilities: Vec<&'static str>,
        module_count: usize,
        image_base: Option<String>,
        image_magic: Option<String>,
    }
    let json = LaunchJson {
        pid: report.pid,
        capabilities: report
            .capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect(),
        module_count: report.module_count,
        image_base: report.image_base.map(|base| format!("0x{base:x}")),
        image_magic: report.image_magic.map(|bytes| {
            bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("")
        }),
    };
    match serde_json::to_string_pretty(&json) {
        Ok(text) => {
            println!("{text}");
            let _ = launched.child.kill();
            let _ = launched.child.wait();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `live speed`：own-launch 或 attach 两种形态，共用参数解析（见 `parse_speed_args`）。
///
/// - `live speed --preload <so> --factor <f> -- <cmd...>`：拉起目标，装上载荷的读组
///   时钟钩子并设置缩放因子，然后随目标运行（退出码 = 目标的退出码；安装失败先杀目标）。
/// - `live speed <pid> --preload <so> --factor <f>`（Linux x86_64）：对已在运行的显式 pid
///   注入载荷、装钩子、报告 JSON 到 stderr、读 stdin 每行一个因子；stdin EOF 后退出
///   （rc 0），目标留在最后一个 factor 继续跑（钩子随目标生命周期，不卸载）。
///
/// 用法错误退出码 2；拉起 / 注入 / 握手 / 安装失败退出码 1。attach 形态失败时目标留在
/// 什么状态见 `speed_attach`。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn live_speed(args: &[String]) -> ExitCode {
    let options = match parse_speed_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            report_failure(&message);
            return ExitCode::from(2);
        }
    };
    match options.target {
        SpeedTarget::Launch(command) => speed_launch(&options.payload, options.factor, &command),
        SpeedTarget::Attach(pid) => speed_attach(&options.payload, options.factor, pid),
    }
}

/// `live speed --preload <so> --factor <f> -- <cmd...>`：own-launch 拉起目标，装上
/// 载荷的读组时钟钩子并设置缩放因子，然后随目标运行。
///
/// 目标的 stdout / stderr 原样继承（它是前台程序）；安装报告以 JSON 打到 stderr，
/// 不与目标输出混在 stdout。钩子随目标生命周期存在：本命令**不卸载**——目标退出
/// 时钩子随进程消亡；Ctrl-C 由终端同组送达两者。退出码 = 目标的退出码；安装失败
/// 则先杀掉目标再以 1 退出（不留一个没被缩放的目标在跑）。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn speed_launch(payload: &str, factor: f64, command: &[String]) -> ExitCode {
    let mut launched = match kotama_host::launch::launch_inherit(payload, command) {
        Ok(launched) => launched,
        Err(err) => {
            report_failure(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    let handshake = match kotama_host::wire::handshake(&mut launched.stream) {
        Ok(handshake) => handshake,
        Err(err) => {
            report_failure(&err.to_string());
            let _ = launched.child.kill();
            return ExitCode::FAILURE;
        }
    };
    let pid = i32::try_from(launched.child.id()).expect("pid fits i32");
    // The session lives as long as the command: the channel that rescales the
    // running target holds the same handle the slots were written through.
    let session = open_speed_session(pid);
    let session = match session {
        Ok(session) => session,
        Err(err) => {
            report_failure(&err.to_string());
            let _ = launched.child.kill();
            let _ = launched.child.wait();
            return ExitCode::FAILURE;
        }
    };
    let installed =
        kotama_host::speed::install_clock_speed(&mut launched.stream, &handshake, &session, factor);
    let installed = match installed {
        Ok(installed) => installed,
        Err(err) => {
            report_failure(&err.to_string());
            let _ = launched.child.kill();
            let _ = launched.child.wait();
            return ExitCode::FAILURE;
        }
    };
    // `eprintln!` would panic (rc 101) if stderr is gone; a failed report is a
    // runtime failure like any other, and the target must not outlive it unscaled.
    if write_speed_report(pid, &installed).is_err() {
        let _ = launched.child.kill();
        let _ = launched.child.wait();
        return ExitCode::FAILURE;
    }
    // D1: the channel takes the stream and the installed hooks, binds the target
    // by its `Identify` answer, and rescales on stdin. A payload that cannot
    // identify itself is a mismatched build, not a degraded mode.
    let (placeholder, _keepalive) = std::os::unix::net::UnixStream::pair().expect("socket pair");
    let stream = std::mem::replace(&mut launched.stream, placeholder);
    let channel = kotama_host::speed::SpeedChannel::adopt(stream, handshake, session, installed);
    let channel = match channel {
        Ok(channel) => std::sync::Arc::new(channel),
        Err(err) => {
            report_failure(&format!("bind the speed channel: {err}"));
            let _ = launched.child.kill();
            let _ = launched.child.wait();
            return ExitCode::FAILURE;
        }
    };
    // stdin drives the factor: one number per line, every line rescales the
    // running target; EOF leaves it running at the last factor. The hooks
    // outlive the handle on purpose (`InstalledClockHooks` does not uninstall).
    let rescaler = {
        let channel = std::sync::Arc::clone(&channel);
        std::thread::spawn(move || rescale_from_stdin(&channel))
    };
    // The rescaler thread is detached: it ends with the process once the
    // target has exited and stdin has nothing more to say.
    drop(rescaler);
    match launched.child.wait() {
        Ok(status) => exit_code_like_the_target(status),
        Err(err) => {
            report_failure(&err.to_string());
            ExitCode::FAILURE
        }
    }
}

/// `live speed <pid> --preload <so> --factor <f>`（B 路线 B4）：对已在运行的显式 pid
/// 注入载荷（`inject_linux::inject`，仅同用户、glibc-dynamic x86_64）、装钩子并把报告
/// 打到 stderr。目标不是本命令的孩子：**任何失败都不杀目标**（rc 1）。成功后 stdin 每行
/// 一个因子；EOF 退出 rc 0，目标留在最后一个 factor（钩子随目标生命周期，不卸载——
/// `--remove` 属 D2）。
///
/// 失败时目标的状态（按发生点）：注入被拒（不支持的目标 / `dlopen` 返空）——载荷未装入或
/// 已被 loader 拒，目标原样；`inject` 在 `dlopen` 成功后仍可能因回连超时 / 握手失败报错——
/// 此时载荷已装入目标、线程闲置（不做事；`dlopen` 超时还可能是 B3 的半装载态）；注入后
/// `Identify` 自报 pid 不符 / 开写会话 / 装钩子失败——载荷已在目标里（不卸载、不做事），
/// 钩子未装或已回滚（回滚自身失败时槽里留着新值，错误里带原错与回滚错）；报告写失败 / 通道绑定
/// 失败——钩子已装且 factor 已发，目标以该 factor 继续跑（own-launch 对应路径会杀目标，
/// attach 不杀）。装钩子前先经 `Identify` 核载荷自报 pid 等于目标 pid：流与目标错配时
/// 不写槽。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn speed_attach(payload: &str, factor: f64, pid: i32) -> ExitCode {
    // mutate: M18 (a refused attach kills the target it was pointed at).
    let injected = match kotama_host::inject_linux::inject(std::path::Path::new(payload), pid) {
        Ok(injected) => injected,
        Err(err) => {
            report_failure(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    let kotama_host::inject_linux::Injected {
        mut stream,
        handshake,
        ..
    } = injected;
    // 写槽之前先核：这条流里的载荷必须自报为目标 pid（D0 的 Identify），
    // 错配的流一个槽都不写。`adopt` 在装完钩子后还会再核一次（连同 boot token）。
    // 这道核没有变异钉（e2e 载荷恒报对 pid），缺口记在 AGENTS。
    let reported = match kotama_host::wire::identify(&mut stream, &handshake) {
        Ok(reported) => reported,
        Err(err) => {
            report_failure(&format!("identify the payload: {err}"));
            return ExitCode::FAILURE;
        }
    };
    if reported != u32::try_from(pid).expect("pid is positive, fits u32") {
        report_failure(&format!(
            "the payload reports pid {reported}, not the target pid {pid}; refusing to write its slots"
        ));
        return ExitCode::FAILURE;
    }
    let session = match open_speed_session(pid) {
        Ok(session) => session,
        Err(err) => {
            report_failure(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    let installed =
        kotama_host::speed::install_clock_speed(&mut stream, &handshake, &session, factor);
    let installed = match installed {
        Ok(installed) => installed,
        Err(err) => {
            report_failure(&err.to_string());
            return ExitCode::FAILURE;
        }
    };
    if write_speed_report(pid, &installed).is_err() {
        return ExitCode::FAILURE;
    }
    let channel = kotama_host::speed::SpeedChannel::adopt(stream, handshake, session, installed);
    let channel = match channel {
        Ok(channel) => channel,
        Err(err) => {
            report_failure(&format!("bind the speed channel: {err}"));
            return ExitCode::FAILURE;
        }
    };
    rescale_from_stdin(&channel);
    ExitCode::SUCCESS
}

/// 安装报告（JSON）打到 stderr；写不出去时把原因再写一行 stderr 并返回 Err（调用方定退出码）。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_speed_report(
    pid: i32,
    installed: &kotama_host::speed::InstalledClockHooks,
) -> Result<(), String> {
    #[derive(Serialize)]
    struct HookJson {
        api: String,
        slot: String,
        previous: String,
        body: String,
    }
    #[derive(Serialize)]
    struct SpeedJson {
        pid: i32,
        factor: f64,
        hooks: Vec<HookJson>,
    }
    let report = SpeedJson {
        pid,
        factor: installed.factor(),
        hooks: installed
            .hooks()
            .iter()
            .map(|hook| HookJson {
                api: hook.api.clone(),
                slot: format!("0x{:x}", hook.slot),
                previous: format!("0x{:x}", hook.previous),
                body: format!("0x{:x}", hook.body),
            })
            .collect(),
    };
    let reported = serde_json::to_string(&report)
        .map_err(|err| err.to_string())
        .and_then(|text| writeln!(std::io::stderr(), "{text}").map_err(|err| err.to_string()));
    match reported {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "kotama: {err}");
            Err(err)
        }
    }
}

/// 打开目标的一个写会话并包进 `Arc`：安装与常驻通道共用同一把句柄。
///
/// # Errors
/// 目标打不开，或写句柄建不出（权限不满足 / 进程已消失）。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn open_speed_session(
    pid: i32,
) -> Result<std::sync::Arc<kotama_host::control::Session>, kotama_host::HostError> {
    let process = TargetProcess::open(pid)?;
    Ok(std::sync::Arc::new(
        kotama_host::control::Session::with_write(process)?,
    ))
}

/// D1 的热改入口：stdin 每行一个因子，每行让常驻通道重发 `ScaleClock`。
/// 非数 / 非正的行打到 stderr、通道不动；通道 dead（目标退出、流断开）即停。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn rescale_from_stdin<S>(channel: &kotama_host::speed::SpeedChannel<S>)
where
    S: std::io::Read + std::io::Write,
{
    use std::io::BufRead;
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return };
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        match text.parse::<f64>() {
            Ok(factor) => {
                if let Err(err) = channel.set_factor(factor) {
                    let _ = writeln!(std::io::stderr(), "kotama: factor {text}: {err}");
                    if !channel.is_alive() {
                        return;
                    }
                } else {
                    let _ = writeln!(std::io::stderr(), "kotama: factor {factor}");
                }
            }
            Err(_) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "kotama: not a factor: {text:?} (one positive number per line)"
                );
            }
        }
    }
}

/// 失败文案写 stderr；stderr 已关（EPIPE）也不 panic——命令的失败退出码由调用处给。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn report_failure(message: &str) {
    let _ = writeln!(std::io::stderr(), "kotama: {message}");
}

/// 目标的退出状态按 shell 惯例映射：正常退出码原样透传（u8）；被信号终止时
/// `128 + 信号号`（SIGTERM → 143）；两者都取不到（理论不可达）按失败。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn exit_code_like_the_target(status: std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt as _;
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    code.and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

/// `live speed` 的目标：自己拉起一个命令，或 attach 到一个已在运行的显式 pid。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum SpeedTarget {
    Launch(Vec<String>),
    Attach(i32),
}

/// `live speed` 解析后的选项。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct SpeedOptions {
    payload: String,
    factor: f64,
    target: SpeedTarget,
}

/// 解析 `live speed` 的参数：两个互斥形态——
/// - own-launch：`--preload <so> --factor <f> -- <command...>`；
/// - attach（Linux x86_64）：`<pid> --preload <so> --factor <f>`（显式 pid，仅同用户可注入）。
///
/// 重复的 `--preload` / `--factor`、未知参数、非正 pid、因子不是正有限数、`--` 之后没有
/// 命令、以及同时给了 pid 与 `--` 都是用法错误（不静默 last-wins）。
///
/// # Errors
/// 缺参数、参数重复、pid 不是正整数、因子不是正有限数、`--` 之后没有命令、pid 与 `--`
/// 同时出现，或出现未知参数。
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn parse_speed_args(args: &[String]) -> Result<SpeedOptions, String> {
    let split = args.iter().position(|arg| arg == "--");
    let (flags, target) = match split {
        Some(at) => {
            if args[..at].first().is_some_and(|arg| !arg.starts_with("--")) {
                return Err("speed takes either <pid> or -- <command>, not both".into());
            }
            (&args[..at], SpeedTarget::Launch(args[at + 1..].to_vec()))
        }
        None => {
            let Some(first) = args.first() else {
                return Err("speed wants <pid> or -- before the command".into());
            };
            if first.starts_with("--") {
                return Err("speed wants <pid> or -- before the command".into());
            }
            let pid: i32 = first.parse().map_err(|_| {
                format!("pid must be a positive number that fits in 32 bits, got {first:?}")
            })?;
            if pid <= 0 {
                return Err(format!("pid must be positive, got {pid}"));
            }
            (&args[1..], SpeedTarget::Attach(pid))
        }
    };
    let mut payload = None;
    let mut factor = None;
    let mut index = 0;
    while index < flags.len() {
        match flags[index].as_str() {
            "--preload" => {
                if payload.is_some() {
                    return Err("--preload is given twice".into());
                }
                payload = Some(
                    flags
                        .get(index + 1)
                        .ok_or("--preload wants a path")?
                        .clone(),
                );
                index += 2;
            }
            "--factor" => {
                if factor.is_some() {
                    return Err("--factor is given twice".into());
                }
                factor = Some(
                    flags
                        .get(index + 1)
                        .ok_or("--factor wants a number")?
                        .clone(),
                );
                index += 2;
            }
            other => return Err(format!("unknown speed argument `{other}`")),
        }
    }
    if let SpeedTarget::Launch(command) = &target {
        if command.is_empty() {
            return Err("speed wants a command after --".into());
        }
    }
    let payload = payload.ok_or("speed wants --preload <payload.so>")?;
    let factor = factor.ok_or("speed wants --factor <f>")?;
    let factor: f64 = factor
        .parse()
        .map_err(|_| format!("--factor wants a number, got {factor:?}"))?;
    if !factor.is_finite() || factor <= 0.0 {
        return Err(format!(
            "--factor must be positive and finite, got {factor}"
        ));
    }
    Ok(SpeedOptions {
        payload,
        factor,
        target,
    })
}

/// `live inject`：拉起目标 → 显式授权注入 → 载荷回连 → 握手/巡检（Windows）。
#[cfg(target_os = "windows")]
fn live_inject(args: &[String]) -> ExitCode {
    use std::io::Read;
    use std::io::Write;
    use std::net::TcpListener;
    use std::net::TcpStream;
    use std::process::Command;
    use std::process::Stdio;
    use std::time::Duration;
    use std::time::Instant;

    use kotama_host::pipe::NamedPipeServer;
    use kotama_host::pipe::PipeConnection;
    use kotama_host::wire;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    enum Lane {
        Pipe(NamedPipeServer),
        Tcp(TcpListener),
    }

    enum Transport {
        Pipe(PipeConnection),
        Tcp(TcpStream),
    }

    impl Read for Transport {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match self {
                Self::Pipe(stream) => stream.read(buffer),
                Self::Tcp(stream) => stream.read(buffer),
            }
        }
    }

    impl Write for Transport {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            match self {
                Self::Pipe(stream) => stream.write(buffer),
                Self::Tcp(stream) => stream.write(buffer),
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            match self {
                Self::Pipe(stream) => stream.flush(),
                Self::Tcp(stream) => stream.flush(),
            }
        }
    }

    let mut payload: Option<String> = None;
    let mut load_only = false;
    let mut transport = String::from("pipe");
    let mut attach_pid: Option<i32> = None;
    let mut command: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--payload" => payload = iter.next().cloned(),
            "--load-only" => load_only = true,
            "--transport" => {
                transport = iter.next().cloned().unwrap_or_default();
            }
            "--pid" => {
                let Some(raw) = iter.next() else {
                    eprintln!("kotama: --pid wants a number");
                    return ExitCode::from(2);
                };
                match raw.parse::<i32>() {
                    Ok(pid) => attach_pid = Some(pid),
                    Err(_) => {
                        eprintln!("kotama: pid must be a number, got {raw:?}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--" => {
                command.extend(iter.cloned());
                break;
            }
            other => {
                eprintln!("kotama: live inject unexpected argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    let Some(payload) = payload else {
        eprintln!("kotama: live inject wants --payload <dll>");
        return ExitCode::from(2);
    };
    if !Path::new(&payload).is_file() {
        eprintln!("kotama: payload is not a file: {payload}");
        return ExitCode::from(2);
    }
    let payload = match std::path::absolute(&payload) {
        Ok(payload) => payload,
        Err(err) => {
            eprintln!("kotama: cannot make payload absolute: {err}");
            return ExitCode::from(2);
        }
    };
    let (lane, child, pid, image_name) = if let Some(pid) = attach_pid {
        if !command.is_empty() {
            eprintln!("kotama: --pid and a launch command are mutually exclusive");
            return ExitCode::from(2);
        }
        if transport != "pipe" {
            eprintln!("kotama: --pid uses the deterministic named pipe; --transport tcp needs a launched target");
            return ExitCode::from(2);
        }
        if let Err(err) = TargetProcess::open(pid) {
            eprintln!("kotama: cannot open pid {pid}: {err}");
            return ExitCode::FAILURE;
        }
        let server = match NamedPipeServer::for_pid(pid) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("kotama: default pipe for pid {pid}: {err}");
                return ExitCode::FAILURE;
            }
        };
        (Lane::Pipe(server), None, pid, String::new())
    } else {
        if command.is_empty() {
            eprintln!("kotama: live inject wants --pid <pid> or a target after --");
            return ExitCode::from(2);
        }
        let (lane, env_key, env_value) = match transport.as_str() {
            "pipe" => match NamedPipeServer::new() {
                Ok(server) => {
                    let name = server.name().to_string();
                    (Lane::Pipe(server), "KOTAMA_PAYLOAD_PIPE", name)
                }
                Err(err) => {
                    eprintln!("kotama: named pipe: {err}");
                    return ExitCode::FAILURE;
                }
            },
            "tcp" => match TcpListener::bind(("127.0.0.1", 0)) {
                Ok(listener) => match listener.local_addr() {
                    Ok(address) => (
                        Lane::Tcp(listener),
                        "KOTAMA_PAYLOAD_TCP",
                        address.port().to_string(),
                    ),
                    Err(err) => {
                        eprintln!("kotama: tcp address: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(err) => {
                    eprintln!("kotama: tcp listener: {err}");
                    return ExitCode::FAILURE;
                }
            },
            other => {
                eprintln!("kotama: --transport wants pipe or tcp, got {other:?}");
                return ExitCode::from(2);
            }
        };
        let child = match Command::new(&command[0])
            .args(&command[1..])
            .env(env_key, &env_value)
            .env_remove(if env_key == "KOTAMA_PAYLOAD_PIPE" {
                "KOTAMA_PAYLOAD_TCP"
            } else {
                "KOTAMA_PAYLOAD_PIPE"
            })
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => ChildGuard(child),
            Err(err) => {
                eprintln!("kotama: cannot launch target: {err}");
                return ExitCode::FAILURE;
            }
        };
        let pid = child.0.id() as i32;
        let lane = match lane {
            Lane::Pipe(mut server) => {
                server.expect_client(pid);
                Lane::Pipe(server)
            }
            other => other,
        };
        let image_name = Path::new(&command[0])
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        (lane, Some(child), pid, image_name)
    };
    let _child = child;
    let deadline = Instant::now() + Duration::from_secs(20);
    let (target, main_base) = loop {
        if let Ok(process) = TargetProcess::open(pid) {
            if let Ok(modules) = process.modules() {
                let module = if image_name.is_empty() {
                    process.main_module().ok()
                } else {
                    modules
                        .iter()
                        .find(|module| {
                            Path::new(&module.path)
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.eq_ignore_ascii_case(&image_name))
                        })
                        .cloned()
                };
                if let Some(module) = module {
                    break (process, module.base);
                }
            }
        }
        if Instant::now() >= deadline {
            eprintln!(
                "kotama: pid {pid} never exposed {}",
                if image_name.is_empty() {
                    "a main module"
                } else {
                    image_name.as_str()
                }
            );
            return ExitCode::FAILURE;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let session = match kotama_host::control::Session::with_injection(target) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("kotama: injection capability: {err}");
            return ExitCode::FAILURE;
        }
    };
    let report = match session.inject(&payload, Duration::from_secs(15)) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("kotama: inject: {err}");
            return ExitCode::FAILURE;
        }
    };

    if load_only {
        #[derive(Serialize)]
        struct LoadOnlyJson {
            mode: &'static str,
            pid: i32,
            payload: String,
            module_base: String,
            remote_load_library: String,
            thread_id: u32,
            target_main_base: String,
        }
        let json = LoadOnlyJson {
            mode: "load-only",
            pid,
            payload: payload.display().to_string(),
            module_base: format!("0x{:x}", report.module_base),
            remote_load_library: format!("0x{:x}", report.remote_load_library),
            thread_id: report.thread_id,
            target_main_base: format!("0x{main_base:x}"),
        };
        return match serde_json::to_string_pretty(&json) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("kotama: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let mut stream = match lane {
        Lane::Pipe(server) => match server.accept(Duration::from_secs(20)) {
            Ok(stream) => Transport::Pipe(stream),
            Err(err) => {
                eprintln!("kotama: pipe accept: {err}");
                return ExitCode::FAILURE;
            }
        },
        Lane::Tcp(listener) => {
            if let Err(err) = listener.set_nonblocking(true) {
                eprintln!("kotama: tcp nonblocking: {err}");
                return ExitCode::FAILURE;
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        break Transport::Tcp(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            eprintln!("kotama: payload did not connect over tcp");
                            return ExitCode::FAILURE;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => {
                        eprintln!("kotama: tcp accept: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    };

    let ack = match wire::handshake(&mut stream) {
        Ok(ack) => ack,
        Err(err) => {
            eprintln!("kotama: handshake: {err}");
            return ExitCode::FAILURE;
        }
    };
    let modules = match wire::list_modules(&mut stream) {
        Ok(modules) => modules,
        Err(err) => {
            eprintln!("kotama: payload modules: {err}");
            return ExitCode::FAILURE;
        }
    };
    let payload_main = modules.first().map(|module| module.base).unwrap_or(0);
    let magic = match wire::read_memory(&mut stream, main_base, 2) {
        Ok(magic) => magic,
        Err(err) => {
            eprintln!("kotama: payload read: {err}");
            return ExitCode::FAILURE;
        }
    };
    if payload_main != main_base {
        eprintln!("kotama: payload main base does not match the target image");
        return ExitCode::FAILURE;
    }

    #[derive(Serialize)]
    struct InjectJson {
        pid: i32,
        transport: String,
        payload: String,
        module_base: String,
        remote_load_library: String,
        thread_id: u32,
        proto_version: u16,
        capabilities: Vec<&'static str>,
        payload_modules: usize,
        payload_main_base: String,
        target_main_base: String,
        image_magic: String,
    }
    let json = InjectJson {
        pid,
        transport,
        payload: payload.display().to_string(),
        module_base: format!("0x{:x}", report.module_base),
        remote_load_library: format!("0x{:x}", report.remote_load_library),
        thread_id: report.thread_id,
        proto_version: ack.proto_version,
        capabilities: ack
            .capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect(),
        payload_modules: modules.len(),
        payload_main_base: format!("0x{payload_main:x}"),
        target_main_base: format!("0x{main_base:x}"),
        image_magic: magic.iter().map(|byte| format!("{byte:02x}")).collect(),
    };
    match serde_json::to_string_pretty(&json) {
        Ok(text) => println!("{text}"),
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// `live trace`：INT3 断点命中计数（ptrace；ELF / wine 宿主 PE 通吃）。
#[cfg(target_os = "linux")]
fn live_trace(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    let Some(address_raw) = args.first() else {
        eprintln!("kotama: trace wants a hex address");
        return ExitCode::from(2);
    };
    let Ok(address) = u64::from_str_radix(address_raw.trim_start_matches("0x"), 16) else {
        eprintln!("kotama: bad address {address_raw:?}");
        return ExitCode::from(2);
    };
    let seconds: u64 = args
        .iter()
        .position(|arg| arg == "--seconds")
        .and_then(|index| args.get(index + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let pid = process.pid();
    drop(process);
    let mut session = match kotama_host::trace::TraceSession::attach(pid) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = session.set_breakpoint(address) {
        eprintln!("kotama: {err}");
        return ExitCode::from(2);
    }
    let reports = match session.run(std::time::Duration::from_secs(seconds)) {
        Ok(reports) => reports,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = session.detach() {
        eprintln!("kotama: {err}");
        return ExitCode::FAILURE;
    }
    #[derive(Serialize)]
    struct TraceJson {
        breakpoints: Vec<BreakpointJson>,
    }
    #[derive(Serialize)]
    struct BreakpointJson {
        address: String,
        hits: u64,
    }
    let report = TraceJson {
        breakpoints: reports
            .iter()
            .map(|report| BreakpointJson {
                address: format!("0x{:x}", report.address),
                hits: report.hits,
            })
            .collect(),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 解析值规格：`u32:123` / `i32:-5` / `u64:8` / `f32:1.5` / `bytes:deadbeef`。
fn parse_value_spec(spec: &str) -> Result<kotama_host::scanner::Value, String> {
    let (kind, raw) = spec
        .split_once(':')
        .ok_or_else(|| format!("value spec wants kind:VALUE, got {spec:?}"))?;
    match kind {
        "u32" => raw
            .parse::<u32>()
            .map(kotama_host::scanner::Value::U32)
            .map_err(|e| e.to_string()),
        "i32" => raw
            .parse::<i32>()
            .map(kotama_host::scanner::Value::I32)
            .map_err(|e| e.to_string()),
        "u64" => raw
            .parse::<u64>()
            .map(kotama_host::scanner::Value::U64)
            .map_err(|e| e.to_string()),
        "f32" => raw
            .parse::<f32>()
            .map(kotama_host::scanner::Value::F32)
            .map_err(|e| e.to_string()),
        "bytes" => {
            let bytes = (0..raw.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(raw.get(i..i + 2).unwrap_or(""), 16)
                        .map_err(|e| format!("bad hex: {e}"))
                })
                .collect::<Result<Vec<u8>, String>>()?;
            Ok(kotama_host::scanner::Value::Bytes(bytes))
        }
        other => Err(format!("unknown value kind {other:?}")),
    }
}

/// 续扫轮数上限：每轮之间要等 400ms（给目标时间改值），不设上限就是让一个
/// 参数把命令挂上几小时。
const MAX_SCAN_ROUNDS: usize = 100;

/// `--unknown` 的宽度模板：只要宽度与对齐，取值本身被忽略。
fn parse_value_kind(kind: &str) -> Option<kotama_host::scanner::Value> {
    match kind {
        "u32" => Some(kotama_host::scanner::Value::U32(0)),
        "i32" => Some(kotama_host::scanner::Value::I32(0)),
        "u64" => Some(kotama_host::scanner::Value::U64(0)),
        "f32" => Some(kotama_host::scanner::Value::F32(0.0)),
        _ => None,
    }
}

/// `--flag value` 扫描：标记存在但没带值时是用法错误，不能静默当成「没给」。
fn require_flag_value(args: &[String], flag: &str) -> Result<Option<String>, ()> {
    let Some(index) = args.iter().position(|arg| arg == flag) else {
        return Ok(None);
    };
    match args.get(index + 1) {
        Some(value) => Ok(Some(value.clone())),
        None => Err(()),
    }
}

/// `live analyze` 的活体 ELF 分支：`module` 给出模块名，缺省取进程主映像。
#[cfg(target_os = "linux")]
fn live_analyze_elf(
    process: &kotama_host::TargetProcess,
    pid: i32,
    module: Option<&str>,
) -> ExitCode {
    let image = match module {
        Some(name) => kotama_host::live_elf::live_elf(process, name),
        None => kotama_host::live_elf::live_main_elf(process),
    };
    let image = match image {
        Ok(image) => image,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let functions = kotama_scan::discover_with(
        kotama_scan::ScanView {
            container: image.container,
            arch: image.arch,
            image_base: image.base,
            entry_rva: image.entry_rva,
            sections: image.sections(),
            symbols: &[],
            dynamic_symbols: &[],
            debug_functions: &[],
            eh_frame_functions: &[],
        },
        &image,
    );
    #[derive(Serialize)]
    struct LiveElfJson {
        pid: i32,
        path: String,
        image_base: String,
        container: &'static str,
        arch: &'static str,
        entry: Option<String>,
        module_id: String,
        sections: Vec<SectionJson>,
        function_count: usize,
        functions: Vec<FunctionJson>,
    }
    let report = LiveElfJson {
        pid,
        path: image.path.clone(),
        image_base: format!("0x{:x}", image.base),
        container: image.container.short(),
        arch: image.arch.short(),
        entry: image.entry_rva.map(|rva| format!("0x{rva:x}")),
        module_id: image.module_id().to_hex(),
        sections: image
            .sections()
            .iter()
            .map(|section| SectionJson {
                rva: format!("0x{:x}", section.rva),
                size: section.size,
                name: section.name.clone(),
                executable: section.executable,
            })
            .collect(),
        function_count: functions.len(),
        functions: functions
            .iter()
            .map(|function| FunctionJson {
                rva: format!("0x{:x}", function.rva),
                size: function.size,
                size_inferred: function.size_inferred,
                name: function.name.clone(),
                evidence: function.evidence.iter().map(|e| e.short()).collect(),
            })
            .collect(),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// 非 Linux 宿主没有活体 ELF 视图：明确报缺能力，而不是假装没有模块。
#[cfg(not(target_os = "linux"))]
fn live_analyze_elf(
    _process: &kotama_host::TargetProcess,
    pid: i32,
    _module: Option<&str>,
) -> ExitCode {
    eprintln!("kotama: no PE module in pid {pid} (live ELF analysis is Linux-only)");
    ExitCode::from(2)
}
/// `live time-probe <pid> [--api NAME]...`：只读侦察目标导入了哪些时间 API、
/// 它们的 GOT 槽指向哪里（libc / vDSO / 主映像 / 未解析）、是否 IFUNC。变速的前置。
#[cfg(target_os = "linux")]
fn live_time_probe(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    let mut apis: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--api" => match args.get(index + 1) {
                Some(name) => {
                    apis.push(name.clone());
                    index += 2;
                }
                None => {
                    eprintln!("kotama: --api wants a name");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("kotama: unknown time-probe argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    let owned: Vec<String> = if apis.is_empty() {
        kotama_host::time_probe::DEFAULT_TIME_APIS
            .iter()
            .map(|name| (*name).to_string())
            .collect()
    } else {
        apis
    };
    let names: Vec<&str> = owned.iter().map(String::as_str).collect();
    match kotama_host::time_probe::time_probe(&process, &names) {
        Ok(probe) => print_time_probe(probe),
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
fn print_time_probe(probe: kotama_host::time_probe::TimeProbe) -> ExitCode {
    use serde::Serialize;
    #[derive(Serialize)]
    struct ApiJson {
        name: String,
        got_slot: String,
        value: String,
        where_: &'static str,
        region: String,
        ifunc: bool,
    }
    #[derive(Serialize)]
    struct Report {
        pid: i32,
        main_image: String,
        image_base: String,
        vdso: Option<[String; 2]>,
        apis: Vec<ApiJson>,
    }
    let report = Report {
        pid: probe.pid,
        main_image: probe.main_image.clone(),
        image_base: format!("0x{:x}", probe.image_base),
        vdso: probe
            .vdso
            .map(|(start, end)| [format!("0x{start:x}"), format!("0x{end:x}")]),
        apis: probe
            .apis
            .iter()
            .map(|api| ApiJson {
                name: api.name.clone(),
                got_slot: format!("0x{:x}", api.got_slot),
                value: format!("0x{:x}", api.value),
                where_: api.where_,
                region: api.region.clone(),
                ifunc: api.is_ifunc,
            })
            .collect(),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// `live ptrscan`：把目标地址反推到静态模块锚，输出链 JSON。
fn live_pointer_scan(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    use kotama_host::pointer;
    let mut target: Option<u64> = None;
    let mut options = pointer::PointerScanOptions::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--max-depth" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value) => options.max_depth = value,
                None => {
                    eprintln!("kotama: --max-depth wants a number");
                    return ExitCode::from(2);
                }
            },
            "--max-offset" => match iter.next().and_then(|v| cfg::parse_address(v)) {
                Some(value) => options.max_offset = value,
                None => {
                    eprintln!("kotama: --max-offset wants a byte distance (0x1000 or 4096)");
                    return ExitCode::from(2);
                }
            },
            "--width" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value @ (4 | 8)) => options.slot_width = value,
                Some(_) | None => {
                    eprintln!("kotama: --width wants 4 or 8");
                    return ExitCode::from(2);
                }
            },
            "--max-slots" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value) => options.max_slots = value,
                None => {
                    eprintln!("kotama: --max-slots wants a number");
                    return ExitCode::from(2);
                }
            },
            "--max-visits" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value) => options.max_visits = value,
                None => {
                    eprintln!("kotama: --max-visits wants a number");
                    return ExitCode::from(2);
                }
            },
            "--limit" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value) => options.max_chains = value,
                None => {
                    eprintln!("kotama: --limit wants a number");
                    return ExitCode::from(2);
                }
            },
            other => match cfg::parse_address(other) {
                Some(address) if target.is_none() => target = Some(address),
                _ => {
                    eprintln!("kotama: unexpected argument `{other}`");
                    return ExitCode::from(2);
                }
            },
        }
    }
    let Some(target) = target else {
        eprintln!("kotama: ptrscan wants a target address");
        return ExitCode::from(2);
    };
    let scan = match pointer::pointer_scan(&process, target, &options) {
        Ok(scan) => scan,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    #[derive(Serialize)]
    struct ChainJson {
        module: String,
        module_base: String,
        module_offset: String,
        offsets: Vec<String>,
    }
    #[derive(Serialize)]
    struct PtrScanJson {
        target: String,
        chains: Vec<ChainJson>,
        count: usize,
        slots_scanned: usize,
        slots_indexed: usize,
        truncated: bool,
        slots_truncated: bool,
        visits_truncated: bool,
        unreadable_pages: usize,
        visits: usize,
    }
    let chains: Vec<ChainJson> = scan
        .chains
        .iter()
        .map(|chain| ChainJson {
            module: chain.anchor.module_path.clone(),
            module_base: format!("0x{:x}", chain.anchor.module_base),
            module_offset: format!("0x{:x}", chain.anchor.module_offset),
            offsets: chain.offsets.iter().map(|o| format!("0x{o:x}")).collect(),
        })
        .collect();
    let count = chains.len();
    match serde_json::to_string_pretty(&PtrScanJson {
        target: format!("0x{target:x}"),
        chains,
        count,
        slots_scanned: scan.slots_scanned,
        slots_indexed: scan.slots_indexed,
        truncated: scan.truncated,
        slots_truncated: scan.slots_truncated,
        visits_truncated: scan.visits_truncated,
        unreadable_pages: scan.unreadable_pages,
        visits: scan.visits,
    }) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}
/// `live scan`：首扫 + 可选续扫链，输出命中 JSON。
fn live_scan(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    use kotama_host::scanner;
    let mut exact: Option<kotama_host::scanner::Value> = None;
    let mut unknown: Option<kotama_host::scanner::Value> = None;
    let mut then: Option<String> = None;
    let mut times = 1usize;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--exact" => match iter.next().and_then(|v| parse_value_spec(v).ok()) {
                Some(value) => exact = Some(value),
                None => {
                    eprintln!("kotama: --exact wants u32:N|f32:F|bytes:HEX");
                    return ExitCode::from(2);
                }
            },
            "--unknown" => match iter.next().and_then(|v| parse_value_kind(v.as_str())) {
                Some(kind) => unknown = Some(kind),
                None => {
                    eprintln!("kotama: --unknown wants u32|i32|u64|f32");
                    return ExitCode::from(2);
                }
            },
            "--then" => match iter.next() {
                Some(value) => then = Some(value.clone()),
                None => {
                    eprintln!("kotama: --then wants unchanged|changed|increased|decreased");
                    return ExitCode::from(2);
                }
            },
            "--times" => match iter.next().and_then(|v| v.parse::<usize>().ok()) {
                Some(value) if value <= MAX_SCAN_ROUNDS => times = value,
                Some(_) => {
                    eprintln!("kotama: --times wants at most {MAX_SCAN_ROUNDS} rounds");
                    return ExitCode::from(2);
                }
                None => {
                    eprintln!("kotama: --times wants a number");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("kotama: unexpected argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    let first = match (exact, unknown) {
        (Some(_), Some(_)) => {
            eprintln!("kotama: --exact and --unknown are mutually exclusive");
            return ExitCode::from(2);
        }
        (Some(value), None) => scanner::first_scan(&process, &value),
        (None, Some(kind)) => scanner::first_scan_unknown(&process, &kind),
        (None, None) => {
            eprintln!("kotama: scan wants --exact or --unknown");
            return ExitCode::from(2);
        }
    };
    let mut session = match first {
        Ok(session) => session,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    if let Some(predicate_name) = then {
        let predicate = match predicate_name.as_str() {
            "unchanged" => scanner::Predicate::Unchanged,
            "changed" => scanner::Predicate::Changed,
            "increased" => scanner::Predicate::Increased,
            "decreased" => scanner::Predicate::Decreased,
            other => {
                eprintln!("kotama: unknown predicate {other:?}");
                return ExitCode::from(2);
            }
        };
        for _ in 0..times {
            std::thread::sleep(std::time::Duration::from_millis(400));
            session = scanner::next_scan(&process, &session, &predicate);
        }
    }
    let hits: Vec<String> = session
        .hits
        .iter()
        .map(|h| format!("0x{:x}", h.address))
        .collect();
    #[derive(Serialize)]
    struct ScanJson {
        hits: Vec<String>,
        count: usize,
        /// 候选集是否撞过保险丝（`MAX_HITS`）；true 时 `hits` 只是前缀。
        truncated: bool,
        /// 读不进来的页数（合并区里的洞）：这几页上的候选集不完整，与保险丝分开报。
        unreadable_pages: usize,
    }
    match serde_json::to_string_pretty(&ScanJson {
        hits,
        count: session.hits.len(),
        truncated: session.truncated,
        unreadable_pages: session.unreadable_pages,
    }) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `live write`：需要 `--write` 显式授权（否则 exit 3）。
fn live_write(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    let address = match args
        .first()
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
    {
        Some(address) => address,
        None => {
            eprintln!("kotama: write wants a hex address");
            return ExitCode::from(2);
        }
    };
    let Some(spec) = args.get(1) else {
        eprintln!("kotama: write wants a value spec");
        return ExitCode::from(2);
    };
    let value = match parse_value_spec(spec) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    if !args.iter().any(|arg| arg == "--write") {
        eprintln!("kotama: write is capability-gated; pass --write to grant it for this command");
        return ExitCode::from(3);
    }
    let session = match kotama_host::control::Session::with_write(process) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let bytes = match &value {
        kotama_host::scanner::Value::U32(v) => v.to_le_bytes().to_vec(),
        kotama_host::scanner::Value::I32(v) => v.to_le_bytes().to_vec(),
        kotama_host::scanner::Value::U64(v) => v.to_le_bytes().to_vec(),
        kotama_host::scanner::Value::F32(v) => v.to_le_bytes().to_vec(),
        kotama_host::scanner::Value::Bytes(bytes) => bytes.clone(),
    };
    match session.write_bytes(address, &bytes) {
        Ok(()) => {
            println!("wrote {} bytes at {address:#x}", bytes.len());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `live freeze`：钉住一个值 `--seconds` 秒（需要 `--write`）。
fn live_freeze(process: kotama_host::TargetProcess, args: &[String]) -> ExitCode {
    let address = match args
        .first()
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
    {
        Some(address) => address,
        None => {
            eprintln!("kotama: freeze wants a hex address");
            return ExitCode::from(2);
        }
    };
    let Some(spec) = args.get(1) else {
        eprintln!("kotama: freeze wants a value spec");
        return ExitCode::from(2);
    };
    let value = match parse_value_spec(spec) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let seconds: u64 = args
        .iter()
        .position(|arg| arg == "--seconds")
        .and_then(|index| args.get(index + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    if !args.iter().any(|arg| arg == "--write") {
        eprintln!("kotama: freeze is capability-gated; pass --write to grant it for this command");
        return ExitCode::from(3);
    }
    let session = match kotama_host::control::Session::with_write(process) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    match session.freeze(address, value, 20) {
        Ok(handle) => {
            println!("frozen {address:#x} for {seconds}s (Ctrl-C to abort early)");
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            drop(handle);
            println!("unfrozen");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `pack`：交叉编译载荷 + manifest（`kotama-pack` 的 CLI 面）。
fn pack(args: &[String]) -> ExitCode {
    let mut targets: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--target" => match iter.next() {
                Some(value) => targets.push(value.clone()),
                None => {
                    eprintln!("kotama: --target wants a triple");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("kotama: unexpected argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    if targets.is_empty() {
        targets.push(kotama_pack::default_target().to_string());
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dist_root = repo_root.join("dist");
    let mut manifests: Vec<kotama_pack::Manifest> = Vec::new();
    for target in &targets {
        eprintln!("# pack: building {target} ...");
        match kotama_pack::pack_target(&repo_root, &dist_root, target) {
            Ok(manifest) => {
                eprintln!(
                    "# pack: {} -> {} ({} bytes, sha256 {}…)",
                    manifest.target,
                    dist_root
                        .join(&manifest.target)
                        .join(&manifest.file)
                        .display(),
                    manifest.size_bytes,
                    &manifest.sha256[..12]
                );
                manifests.push(manifest);
            }
            Err(err) => {
                eprintln!("kotama: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    match serde_json::to_string_pretty(&manifests) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `export`：把我们的函数表（名字/边界/证据）导出成别的逆向工具能吃的标注脚本。
///
/// 地址纪律（互操作调研的核心教训）：IDA 车道在**脚本运行时**查询装载基址
/// （`get_imagebase()`），RVA + base 相加——VA/RVA 单位错配是导入脚本丢名字的第一大坑。
/// Rizin 没有等价的运行时查询口子，按静态 preferred base（image_base + RVA）发射，
/// 头注释写明「装载基址不同请 rebase」。
fn export(args: &[String]) -> ExitCode {
    let mut path: Option<String> = None;
    let mut format: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--format" => match iter.next() {
                Some(value) => format = Some(value.clone()),
                None => {
                    eprintln!("kotama: --format wants idc|idapython|rizin");
                    return ExitCode::from(2);
                }
            },
            other if path.is_none() => path = Some(other.to_string()),
            other => {
                eprintln!("kotama: unexpected argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        eprintln!("kotama: export wants a path\n\n{USAGE}");
        return ExitCode::from(2);
    };
    let Some(format) = format else {
        eprintln!("kotama: export wants --format idc|idapython|rizin");
        return ExitCode::from(2);
    };

    let module = match load_module(&path) {
        Ok((module, diagnostics)) => {
            for line in &diagnostics {
                eprintln!("{line}");
            }
            module
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    let functions = discover(&module);
    let named: Vec<_> = functions
        .iter()
        .filter(|f| f.name.as_deref().is_some_and(|n| !n.is_empty()))
        .collect();

    match format.as_str() {
        "idc" => {
            println!("// kotama export (idc) — {} named functions", named.len());
            println!("// run inside IDA: File > Script file... (base queried at runtime)");
            println!("#include <idc.idc>");
            println!("static main() {{");
            println!("  auto base = get_imagebase();");
            for function in &named {
                let name = sanitize_symbol(function.name.as_deref().unwrap_or(""));
                let evidence: Vec<&str> = function.evidence.iter().map(|e| e.short()).collect();
                println!(
                    "  MakeFunction(base+0x{:x}, base+0x{:x}); MakeName(base+0x{:x}, \"{}\"); MakeComm(base+0x{:x}, \"kotama evidence: {}\");",
                    function.rva,
                    function.rva + function.size.max(1),
                    function.rva,
                    name,
                    function.rva,
                    evidence.join(",")
                );
            }
            println!("}}");
            ExitCode::SUCCESS
        }
        "idapython" => {
            println!(
                "# kotama export (idapython) — {} named functions",
                named.len()
            );
            println!("# run inside IDA: File > Script file... (base queried at runtime)");
            println!("import idaapi, ida_name, ida_funcs");
            println!("BASE = idaapi.get_imagebase()");
            for function in &named {
                let name = sanitize_symbol(function.name.as_deref().unwrap_or(""));
                let evidence: Vec<&str> = function.evidence.iter().map(|e| e.short()).collect();
                println!(
                    "ida_funcs.add_func(BASE + 0x{:x}, BASE + 0x{:x})",
                    function.rva,
                    function.rva + function.size.max(1)
                );
                println!("ida_name.set_name(BASE + 0x{:x}, \"{name}\")", function.rva);
                println!(
                    "idaapi.set_cmt(BASE + 0x{:x}, \"kotama evidence: {}\", 0)",
                    function.rva,
                    evidence.join(",")
                );
            }
            ExitCode::SUCCESS
        }
        "rizin" => {
            println!("# kotama export (rizin) — {} named functions", named.len());
            println!("# run: rizin -i <this-file> <binary>");
            println!(
                "# addresses = preferred image base {:#x} + RVA; rebase if your load differs",
                module.image_base
            );
            for function in &named {
                let name = sanitize_symbol(function.name.as_deref().unwrap_or(""));
                let absolute = module.image_base + function.rva;
                println!("f kotama.{name} {:#x} {absolute:#x}", function.size.max(1));
                println!("s {absolute:#x}; af; afn {name}");
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("kotama: unknown export format `{other}` (want idc|idapython|rizin)");
            ExitCode::from(2)
        }
    }
}

/// IDA/Rizin 标识符消毒：非法字符换 `_`，空名兜底。
fn sanitize_symbol(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "kotama_unnamed".to_string()
    } else {
        cleaned
    }
}

fn analyze(args: &[String]) -> ExitCode {
    let mut path: Option<String> = None;
    let mut decompile = false;
    let mut xref = false;
    let mut strings = false;
    let mut fields = false;
    let mut vtables_flag = false;
    let mut rtti_flag = false;
    let mut extract_resource: Option<usize> = None;
    let mut resource_output: Option<String> = None;
    let mut limit: usize = 8;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--decompile" => decompile = true,
            "--xref" => xref = true,
            "--strings" => strings = true,
            "--fields" => fields = true,
            "--vtables" => vtables_flag = true,
            "--rtti" => rtti_flag = true,
            "--extract-resource" => match iter.next().and_then(|value| value.parse().ok()) {
                Some(value) => extract_resource = Some(value),
                None => {
                    eprintln!("kotama: --extract-resource wants a resources[] index");
                    return ExitCode::from(2);
                }
            },
            "--resource-output" => match iter.next() {
                Some(value) => resource_output = Some(value.clone()),
                None => {
                    eprintln!("kotama: --resource-output wants a path");
                    return ExitCode::from(2);
                }
            },
            "--limit" => match iter.next().and_then(|v| v.parse().ok()) {
                Some(value) => limit = value,
                None => {
                    eprintln!("kotama: --limit wants a number");
                    return ExitCode::from(2);
                }
            },
            other if path.is_none() => path = Some(other.to_string()),
            other => {
                eprintln!("kotama: unexpected argument `{other}`");
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        eprintln!("kotama: analyze wants a path\n\n{USAGE}");
        return ExitCode::from(2);
    };

    let module = match load_module(&path) {
        Ok((module, diagnostics)) => {
            for line in &diagnostics {
                eprintln!("{line}");
            }
            module
        }
        Err(err) => {
            eprintln!("kotama: {err}");
            return ExitCode::from(2);
        }
    };
    if let Some(index) = extract_resource {
        let Some(output) = resource_output.as_deref() else {
            eprintln!("kotama: --extract-resource also wants --resource-output <path>");
            return ExitCode::from(2);
        };
        let Some(resource) = module.resources.get(index) else {
            eprintln!(
                "kotama: resources[{index}] does not exist ({} resources)",
                module.resources.len()
            );
            return ExitCode::from(2);
        };
        let Ok(size) = usize::try_from(resource.size) else {
            eprintln!("kotama: resource size does not fit this platform");
            return ExitCode::FAILURE;
        };
        let space = module.address_space();
        let Some(bytes) = space.read(resource.rva, size) else {
            eprintln!("kotama: resource {index} is not backed by the image");
            return ExitCode::FAILURE;
        };
        if Path::new(output).exists() {
            eprintln!("kotama: refusing to overwrite {output}");
            return ExitCode::FAILURE;
        }
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)
        {
            Ok(file) => file,
            Err(error) => {
                eprintln!("kotama: create {output}: {error}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(error) = file.write_all(bytes) {
            eprintln!("kotama: write {output}: {error}");
            return ExitCode::FAILURE;
        }
        eprintln!(
            "# extracted resource {index} ({} bytes) to {output}",
            bytes.len()
        );
    }

    let functions = discover(&module);
    let exceptions = kotama_scan::exception_functions(&module);

    let report = Report {
        module_id: module.module_id().to_hex(),
        container: module.container.short(),
        arch: module.arch.short(),
        entry: module.entry_rva.map(|rva| format!("0x{rva:x}")),
        sections: module
            .sections
            .iter()
            .map(|s| SectionJson {
                rva: format!("0x{:x}", s.rva),
                size: s.size,
                name: s.name.clone(),
                executable: s.executable,
            })
            .collect(),
        imports: module
            .imports
            .iter()
            .map(|i| {
                if i.library.is_empty() {
                    i.name.clone()
                } else {
                    format!("{}!{}", i.library, i.name)
                }
            })
            .collect(),
        function_count: functions.len(),
        functions: functions
            .iter()
            .map(|f| FunctionJson {
                rva: format!("0x{:x}", f.rva),
                size: f.size,
                size_inferred: f.size_inferred,
                name: f.name.clone(),
                evidence: f.evidence.iter().map(|e| e.short()).collect(),
            })
            .collect(),
        edges: xref.then(|| {
            call_graph(&module, &functions)
                .into_iter()
                .map(|edge| EdgeJson {
                    from: format!("0x{:x}", edge.from),
                    to: format!("0x{:x}", edge.to),
                })
                .collect()
        }),
        vtables: vtables_flag.then(|| {
            vtables_with_rtti(&module, &functions)
                .into_iter()
                .map(|table| VtableJson {
                    rva: format!("0x{:x}", table.rva),
                    targets: table
                        .targets
                        .iter()
                        .map(|target| format!("0x{target:x}"))
                        .collect(),
                    kind: match table.kind {
                        kotama_scan::VtableKind::PointerTable => "pointer-table",
                        kotama_scan::VtableKind::RttiAnchored => "rtti-anchored",
                    },
                })
                .collect()
        }),
        exceptions: exceptions
            .iter()
            .map(|exception| ExceptionJson {
                begin: format!("0x{:x}", exception.runtime.begin_rva),
                end: format!("0x{:x}", exception.runtime.end_rva),
                unwind_info: (exception.runtime.unwind_info_rva != 0)
                    .then(|| format!("0x{:x}", exception.runtime.unwind_info_rva)),
                flags: exception.unwind.map(|unwind| unwind.flags),
                prolog_size: exception.unwind.map(|unwind| unwind.prolog_size),
                handler: exception
                    .unwind
                    .and_then(|unwind| unwind.handler_rva)
                    .map(|rva| format!("0x{rva:x}")),
                chained_begin: exception
                    .unwind
                    .and_then(|unwind| unwind.chained)
                    .map(|runtime| format!("0x{:x}", runtime.begin_rva)),
            })
            .collect(),
        rtti: rtti_flag.then(|| {
            let facts = kotama_scan::msvc_rtti::scan(&module);
            RttiJson {
                vtables: facts
                    .vtables
                    .iter()
                    .map(|table| RttiVtableJson {
                        locator_ptr_rva: format!("0x{:x}", table.locator_ptr_rva),
                        address_point: format!("0x{:x}", table.address_point),
                        class_name: table.locator.type_descriptor.class_name.clone(),
                        offset: table.locator.offset,
                        constructor_disp: table.locator.constructor_disp,
                        hierarchy_rva: format!("0x{:x}", table.locator.hierarchy.rva),
                        bases: table
                            .locator
                            .hierarchy
                            .bases
                            .iter()
                            .map(|base| RttiBaseJson {
                                rva: format!("0x{:x}", base.rva),
                                class_name: base.type_descriptor.class_name.clone(),
                                num_contained_bases: base.num_contained_bases,
                                member_disp: base.member_disp,
                                vbtable_disp: base.vbtable_disp,
                                vbase_disp: base.vbase_disp,
                            })
                            .collect(),
                        slots: table.slots.iter().map(|rva| format!("0x{rva:x}")).collect(),
                    })
                    .collect(),
                type_descriptors: facts
                    .type_descriptors
                    .iter()
                    .map(|descriptor| RttiTypeJson {
                        rva: format!("0x{:x}", descriptor.rva),
                        mangled: descriptor.mangled.clone(),
                        class_name: descriptor.class_name.clone(),
                    })
                    .collect(),
            }
        }),
        field_xrefs: fields.then(|| {
            field_xrefs(&module, &functions)
                .into_iter()
                .map(|xref| FieldXrefJson {
                    disp: xref.disp,
                    accesses: xref
                        .accesses
                        .iter()
                        .map(|access| FieldAccessJson {
                            func: format!("0x{:x}", access.func_rva),
                            insn: format!("0x{:x}", access.insn_rva),
                            width: access.width,
                            write: access.write,
                        })
                        .collect(),
                })
                .collect()
        }),
        string_xrefs: strings.then(|| {
            string_xrefs(&module, &functions)
                .into_iter()
                .map(|xref| StringXrefJson {
                    func: format!("0x{:x}", xref.func_rva),
                    rva: format!("0x{:x}", xref.string_rva),
                    text: xref.text,
                })
                .collect()
        }),
        resources: module
            .resources
            .iter()
            .map(|resource| ResourceJson {
                type_id: resource.type_id,
                type_name: resource.type_name.clone(),
                id: resource.id,
                name: resource.name.clone(),
                language: resource.language,
                code_page: resource.code_page,
                rva: format!("0x{:x}", resource.rva),
                size: resource.size,
            })
            .collect(),
        version_info: module.version_info.as_ref().map(|info| VersionJson {
            file_version: info.file_version.map(|(ms, ls)| format_version(ms, ls)),
            product_version: info.product_version.map(|(ms, ls)| format_version(ms, ls)),
            strings: info.strings.clone(),
        }),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("kotama: report serialization failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    if decompile {
        let space = module.address_space();
        let id = module.module_id();
        // 函数体上界 = 下一个函数起点；没有后继时退到所在节尾。只对推断出长度的
        // 函数生效（精确边界在发射器里优先）。
        let limit_of = |index: usize| -> Option<u64> {
            let next = functions.get(index + 1).map(|f| f.rva);
            match next {
                Some(rva) => Some(rva),
                None => module
                    .section_at(functions[index].rva)
                    .map(|s| s.rva + s.size),
            }
        };
        for (index, function) in functions.iter().take(limit).enumerate() {
            let body_limit = limit_of(index);
            let text = decompile_function_bounded_with_exceptions(
                &space,
                id,
                module.arch,
                function,
                body_limit,
                &exceptions,
            );
            println!();
            println!("{}", text.text);
        }
    }
    ExitCode::SUCCESS
}
