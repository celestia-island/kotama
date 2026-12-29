//! `tools/call` for the face: the session group, and an honest refusal for
//! everything else.
//!
//! Nineteen tools are wired. `session_open` and `session_status` are the door -
//! every other tool but `schema_get` needs a session id first - and `live_modules`, `live_read`, `scan_start`, `scan_next`, `snapshot_diff`, `ptr_scan` and `live_stacks`
//! are the first things on the other side of it. `schema_get` is the one exception:
//! a contract is public data, so it takes no session and touches no registry.
//! The other three are declared in the catalog,
//! and a read-only grant is what `tools/list` shows of them - the three that
//! write are listed only once a grant carries the capability. Calling any of the
//! three is answered with an error that names it, not with a result invented to
//! look like success. A tool that answers without doing the work is a claim with
//! nothing behind it. `session_close` is among the three on purpose: #240 took it
//! off every wire until there is an authentication model, and this route is not
//! a way around that.
//!
//! What a session is opened with is fixed here: the target's pid and, when
//! the caller asks with `write: true`, a grant that adds WriteMemory (round
//! 106 ruling). A caller asks for a write session; it never hands in a
//! capability list - the grant is still the registry's record.

use plana::jsonrpc::JsonRpcError;
use serde_json::{json, Value};

use kotama_registry::Registry;

/// The MCP protocol method this face serves.
pub const TOOLS_CALL: &str = "tools/call";

/// Run one tool call for the session named in `params`.
///
/// The result is the protocol's `CallToolResult`: the tool's own JSON as one
/// text content block. A bare object is what the face returned first; a client
/// that validates against the schema rejects it, and one that defaults `content`
/// to empty shows the agent nothing.
///
/// # Errors
/// `-32602` for a malformed call, an unknown tool, a tool the face does not serve
/// yet, or a session that does not exist - the protocol's `InvalidParamsError`,
/// which is what it names for all four.
pub fn tools_call(registry: &Registry, params: &Value) -> Result<Value, JsonRpcError> {
    let result = tools_call_inner(registry, params)?;
    Ok(content_result(result))
}

/// The protocol shape: one text block holding the tool's JSON.
fn content_result(result: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": result.to_string() }],
        "isError": false,
    })
}

fn tools_call_inner(registry: &Registry, params: &Value) -> Result<Value, JsonRpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(JsonRpcError::invalid_params("tools/call needs a tool name"));
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    // Shape first, by the catalogue's own schema: a wrong-typed optional
    // argument would otherwise read as absent in the handler and answer a
    // question nobody asked. The check covers the declared-but-unserved tools
    // too, so a refusal there is the same refusal whatever the shape.
    // mutate: M54 (a wrong-typed optional argument is taken as absent)
    if let Some(tool) = kotama_mcp::tools().iter().find(|tool| tool.name == name) {
        if let Some(violation) = kotama_mcp::check_arguments(tool, &arguments) {
            return Err(JsonRpcError::invalid_params(&violation));
        }
    }
    let session_id = || {
        arguments
            .get("session_id")
            .and_then(Value::as_str)
            .ok_or_else(|| JsonRpcError::invalid_params(&format!("{name} needs a session_id")))
    };
    // The same gate the list applies: a tool bound to a process is refused by
    // name on a file session, so the list and the call agree - nothing a
    // session is shown refuses for want of a target. The kind comes from the
    // registry's table, never from the request.
    // mutate: M123 (a file session is served a process tool)
    if let Some(tool) = kotama_mcp::tools().iter().find(|tool| tool.name == name) {
        if let Some(session) = arguments.get("session_id").and_then(Value::as_str) {
            if registry.file_reference(session).is_some()
                && !tool.serves_target(kotama_mcp::Target::File)
            {
                return Err(JsonRpcError::invalid_params(&format!(
                    "{name} needs a process; this session is a file"
                )));
            }
        }
    }
    match name {
        "session_open" => session_open(registry, &arguments),
        "session_status" => session_status(registry, session_id()?),
        "live_modules" => live_modules(registry, session_id()?),
        "live_read" => live_read(registry, &arguments),
        "module_overview" => module_overview(registry, &arguments),
        "func_list" => func_list(registry, &arguments),
        "func_detail" => func_detail(registry, &arguments),
        "xref_query" => xref_query(registry, &arguments),
        "write_plan" => write_plan(registry, &arguments),
        "write_apply" => write_apply(registry, &arguments),
        "scan_start" => scan_start(registry, &arguments),
        "scan_next" => scan_next(registry, &arguments),
        "ptr_scan" => ptr_scan(registry, &arguments),
        "snapshot_diff" => snapshot_diff(registry, &arguments),
        // mutate: M15 (schema_get dropped from the dispatch: the tool answers nothing)
        "schema_get" => schema_get(&arguments),
        "live_stacks" => live_stacks(registry, &arguments),
        "live_trace" => live_trace(registry, &arguments),
        // mutate: M109 (hook_plan is on the wired list but not dispatched)
        "hook_plan" => hook_plan(registry, &arguments),
        "evidence_get" => evidence_get(registry, &arguments),
        // `close` changes the registry's state with no grant gate and no audit
        // entry - and unlike `open`, it acts on any session, not only a new one.
        // #240 took it off the wire for that reason
        // and said to wait for an authentication model; this face does not get to
        // put it back on a different route. Refused by name like the unwired.
        // Declared in the catalog but not served here yet. The protocol's answer
        // for a tool it cannot run is InvalidParams, not a private code.
        other if kotama_mcp::tools().iter().any(|tool| tool.name == other) => {
            Err(JsonRpcError::invalid_params(&format!(
                "{other} is declared but not served by this face yet"
            )))
        }
        other => Err(JsonRpcError::invalid_params(&format!(
            "unknown tool {other:?}"
        ))),
    }
}

/// A file target is resolved before anything else: refused when relative (the
/// face has no cwd a caller could reason about - the registry refuses the same
/// way), then canonicalized so a symlink, a './' prefix or a folded '..' is the
/// same file and so the same session. The minted id, the open and the
/// idempotence check all use the resolved form.
fn resolve_file_target(target: &str) -> Result<String, JsonRpcError> {
    if std::path::Path::new(target).is_relative() {
        return Err(JsonRpcError::invalid_params(
            "session_open: a relative path; give the file's absolute path",
        ));
    }
    let resolved = std::fs::canonicalize(target).map_err(|error| {
        JsonRpcError::invalid_params(&format!("session_open: open file: {error}"))
    })?;
    resolved
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| JsonRpcError::invalid_params("session_open: not a utf-8 path"))
}

fn session_open(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let kind = arguments.get("kind").and_then(Value::as_str);
    let target = arguments.get("target").and_then(Value::as_str);
    let (Some(kind), Some(target)) = (kind, target) else {
        return Err(JsonRpcError::invalid_params(
            "session_open needs kind and target",
        ));
    };
    if kind == "file" {
        let resolved = resolve_file_target(target)?;
        return open_file_session(registry, &file_session_id(&resolved), &resolved, arguments);
    }
    // A snapshot is not a file and not a process: it is refused by name until
    // the snapshot format exists.
    if kind != "pid" {
        return Err(JsonRpcError::invalid_params(&format!(
            "session_open serves kind pid and file today; {kind:?} is refused by name"
        )));
    }
    let Ok(pid) = target.parse::<i32>() else {
        return Err(JsonRpcError::invalid_params(&format!(
            "session_open: pid {target:?} is not a number"
        )));
    };
    // A write session is asked for by flag, never by handing in a grant: the
    // grant is still built in the registry (the mapped ruling: pid + a
    // self-reported session id, same trust model as the read-only door).
    // mutate: M105 (the write flag is ignored: every session is read-only)
    let write = arguments
        .get("write")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // The registry opens the process: it is the crate that depends on the host,
    // and the grant is built there. A face picks one of the two fixed shapes
    // (read-only, or the write flag) - it never hands in a capability list.
    // A write session gets its own id so a read-only one for the same pid can
    // stay open beside it.
    let id = if write {
        format!("s{}w", pid)
    } else {
        format!("s{}", pid)
    };
    let opened = if write {
        registry.open_write(&id, pid)
    } else {
        registry.open_read_only(&id, pid)
    };
    let reference = opened.map_err(|error| match error {
        // The host's own words carry the OS's: "no such file" against
        // "permission denied" tells a caller which pids exist. The CLI folds
        // the two into one phrase for the same reason, and so does this face.
        kotama_registry::OpenError::Host(_) => {
            JsonRpcError::invalid_params("session_open: cannot open pid (gone or not permitted)")
        }
        other => JsonRpcError::invalid_params(&format!("session_open: {other}")),
    })?;
    Ok(json!({
        "session_id": reference.id,
        "target": { "kind": "pid", "pid": reference.target.pid(), "boot_token": reference.target.boot_token() },
        "grant": grant_of(&reference.grant),
    }))
}

/// The grant as the wire names it: what the registry holds for this session,
/// read from the record - not what this face would have granted.
fn grant_of(grant: &kotama_proto::Grant) -> Value {
    json!(grant
        .capabilities()
        .iter()
        .map(|capability| capability.as_str())
        .collect::<Vec<_>>())
}

fn live_modules(registry: &Registry, session_id: &str) -> Result<Value, JsonRpcError> {
    // The registry decides and audits; the face never holds the handle past the
    // call, and never links the host to get it.
    let table = registry
        .module_table(session_id)
        .map_err(|error| match error {
            // The host's words carry the OS's, and #254 folded those on this face so
            // a caller cannot tell a missing session from an unreadable one by the
            // errno in the answer.
            kotama_registry::TableError::Host(_) => {
                JsonRpcError::invalid_params("live_modules: cannot read the target's module table")
            }
            other => JsonRpcError::invalid_params(&format!("live_modules: {other}")),
        })?;
    // The base stays home: an agent that has not seen one cannot compute an
    // address the grant model never agreed to. The content fingerprint is the
    // address an agent does get: it names the module, and `live_read` takes it
    // with an RVA. It costs memory reads, so it is gated by ReadMemory and not
    // by the ListModules that got us the table - a session without that grant
    // still sees the table, without ids. (The refusal is a decision, and
    // decisions are audited, so such a call leaves a Refused row behind.)
    let fingerprints: std::collections::HashMap<String, String> = registry
        .module_fingerprints(session_id)
        .map(|rows| rows.into_iter().collect())
        .unwrap_or_default();
    let modules: Vec<Value> = table
        .into_iter()
        .map(|module| {
            json!({
                // Kebab on this wire, like the CLI prints and like Capability
                // reads: ModuleKind keeps its own spelling in proto because the
                // agent protocol carries it, and this face is not the place to
                // change that.
                "kind": match module.kind {
                    kotama_proto::ModuleKind::Elf => "elf",
                    kotama_proto::ModuleKind::WinePe => "wine-pe",
                    kotama_proto::ModuleKind::NativePe => "native-pe",
                },
                "size": module.size,
                "path": module.path,
                // Absent when the session has no ReadMemory: the table is a
                // map of names, and the id is what it costs a read to learn.
                "module_id": fingerprints.get(&module.path),
            })
        })
        .collect();
    Ok(json!({ "modules": modules }))
}

/// A file session's parsed module: through the registry's read door - the
/// "ReadMemory" verdict on the file table, audited - and from the registry's
/// parse cache while the file (and the companion beside it) still hold the
/// stamps they were parsed at. Reading and parsing an image per call made
/// every tool call pay for it.
///
/// The four tools that need the module only come here; `module_overview`, which
/// also needs the bytes for its dynamic facts, asks the registry for both at
/// once. Either way the file is read through the door at most once, and every read is
/// a recorded decision.
fn file_module(
    registry: &Registry,
    session_id: &str,
) -> Result<
    (
        kotama_registry::FileRef,
        std::sync::Arc<kotama_image::LoadedModule>,
    ),
    kotama_registry::FileReadError,
> {
    registry.file_module(session_id)
}

/// The module id of a file session's file, when it parses: the fingerprint
/// [`file_module_id`] gives a loaded module. Read **through the read door** - the
/// same gate every file tool passes (audited, the path re-judged), so a file
/// swapped for a FIFO or a symlink into /proc after the open is refused here as
/// well, not read. `None` when the door refuses or the file does not parse.
fn file_module_id_of(registry: &Registry, session_id: &str) -> Option<String> {
    registry.file_module_id(session_id).ok().flatten()
}

/// A refused or failed file read, in the face's words: a denial carries the
/// registry's own message; a failed read is folded so the OS's words do not
/// say which paths exist.
fn file_refusal(error: kotama_registry::FileReadError) -> JsonRpcError {
    match error {
        kotama_registry::FileReadError::Denied(_) => {
            JsonRpcError::invalid_params(&error.to_string())
        }
        _ => JsonRpcError::invalid_params("the file could not be read"),
    }
}
/// The module id a file session answers under: the parsed file's fingerprint.
fn file_module_id(module: &kotama_image::LoadedModule) -> String {
    module.module_id().to_hex()
}

/// `module_overview` for a file session: the module facts read from the file on
/// disk, in the shape the live door answers - container, arch, bitness, entry,
/// sections, needed, imports. The symbol-level imports are the dynsym entries
/// the GOT relocations name, read through the program headers as for a live
/// image; `needed` comes from the same PT_DYNAMIC.
fn file_module_overview(
    bytes: &[u8],
    module: &kotama_image::LoadedModule,
    module_id: &str,
) -> Result<Value, JsonRpcError> {
    // mutate: M121 (a file session's overview answers without the dynamic facts)
    let needed = kotama_image::dynamic_info(bytes, 0)
        .map(|info| info.needed)
        .unwrap_or_default();
    let hex = |value: u64| format!("0x{value:x}");
    Ok(json!({
        "module_id": module_id,
        "container": module.container.short(),
        "arch": module.arch.short(),
        "bitness": module.arch.bitness(),
        "entry_rva": module.entry_rva.map(hex),
        "sections": module.sections.iter().map(|section| json!({
            "name": section.name,
            "rva": hex(section.rva),
            "size": section.size,
            "executable": section.executable,
        })).collect::<Vec<_>>(),
        "needed": needed,
        "imports": module.imports.iter().map(|import| import.name.clone()).collect::<Vec<_>>(),
    }))
}

/// `module_overview`: a live module's facts from the registry, or a file's from the
/// file - see [`file_module_overview`]. Both answer the same shape.
fn module_overview(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("module_overview needs a session_id"))?;
    let module_id = arguments
        .get("module_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("module_overview needs a module_id"))?;
    // A file session has one module - the file - and its id is the session's. The
    // facts come from the file on disk, in the same fields the live door answers.
    if registry.file_reference(session_id).is_some() {
        let (_file, bytes, module) = registry
            .file_module_with_bytes(session_id)
            .map_err(file_refusal)?;
        if module_id != file_module_id(&module) {
            return Err(JsonRpcError::invalid_params(&format!(
                "module_overview: a file session has one module, {session_id:?}; {module_id:?} is not it ({})",
                file_module_id(&module)
            )));
        }
        return file_module_overview(&bytes, module.as_ref(), module_id);
    }
    let facts = registry
        .module_facts(session_id, module_id)
        .map_err(|error| match error {
            kotama_registry::ReadError::Host(_) => {
                JsonRpcError::invalid_params("module_overview: the read failed")
            }
            other => JsonRpcError::invalid_params(&format!("module_overview: {other}")),
        })?;
    let hex = |value: u64| format!("0x{value:x}");
    Ok(json!({
        "module_id": module_id,
        "container": facts.container.short(),
        "arch": facts.arch.short(),
        "bitness": facts.arch.bitness(),
        "entry_rva": facts.entry_rva.map(hex),
        "sections": facts.sections.iter().map(|section| json!({
            "name": section.name,
            "rva": hex(section.rva),
            "size": section.size,
            "executable": section.executable,
        })).collect::<Vec<_>>(),
        "needed": facts.needed,
        // The symbol-level imports (the dynsym entries the GOT relocations name),
        // read through the program headers like the libraries. A symbol does not
        // carry its library: a GOT slot does not record it.
        "imports": facts.imports,
    }))
}
/// `func_list`: one module's function table, filtered and paged. The rows are
/// `kotama.functions/1` rows - the same shape the CLI and the desktop give - so
/// an agent reads one dialect everywhere. Discovery runs on the live image
/// with the symbol tables empty (a loaded image has no symtab), so the evidence
/// is what the bytes alone give: the entry point, call targets, pointers into
/// executable loads, prologue targets. (`.pdata` is PE-only; a live ELF never
/// reaches it.)
///
/// `next` is the last row's `rva`; the page continues after it.
fn func_list(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    // The session check is a second guard behind the shape gate (which already
    // refuses a missing required argument); either alone makes the other dead
    // code, so neither is a mutation row.
    // mutate: M51 (the table is not filtered) - the filtered counts catch it.
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("func_list needs a session_id"))?;
    let module_id = arguments
        .get("module_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("func_list needs a module_id"))?;
    // A live image has no symbol table (it is not mapped), so every row's name
    // is null: a name filter would answer "count: 0" for any name at all, which
    // reads as "no such function". Refused by name; names come from the file.
    // mutate: M55 (name_contains on a live image answers an empty table instead of refusing)
    if arguments.get("name_contains").is_some() && registry.file_reference(session_id).is_none() {
        return Err(JsonRpcError::invalid_params(
            "func_list: a live image has no symbol names; name_contains matches nothing here (read the file for names)",
        ));
    }
    // On a file the name is honoured: the file has a symbol table. A live
    // image has no names, so the refusal above stands for it.
    let name_contains = arguments.get("name_contains").and_then(Value::as_str);
    let evidence = arguments.get("evidence").and_then(Value::as_str);
    let addr_range = match arguments.get("addr_range") {
        Some(Value::Array(range)) if range.len() == 2 => {
            let parse = |value: &Value| {
                value
                    .as_u64()
                    .or_else(|| {
                        value
                            .as_str()
                            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    })
                    .ok_or_else(|| {
                        JsonRpcError::invalid_params("func_list: addr_range is two integers")
                    })
            };
            Some((parse(&range[0])?, parse(&range[1])?))
        }
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "func_list: addr_range is two integers",
            ))
        }
        None => None,
    };
    // `next` is the rva the last page ended on; rows are in rva order, so the
    // cursor is an exclusive lower bound.
    let after = match arguments.get("next").and_then(Value::as_str) {
        Some(next) => Some(
            u64::from_str_radix(next.trim_start_matches("0x"), 16)
                .map_err(|_| JsonRpcError::invalid_params("func_list: next is an rva"))?,
        ),
        None => None,
    };
    // A file session has one module - the file - and its id is the session's; its
    // table comes from the file through the registry's file door. Everything after
    // this point - the cursor, the filters, the page - is the same for both doors.
    let functions = if registry.file_reference(session_id).is_some() {
        let module = file_module(registry, session_id).map_err(file_refusal)?.1;
        if module_id != file_module_id(&module) {
            return Err(JsonRpcError::invalid_params(&format!(
                "func_list: a file session has one module, {session_id:?}; {module_id:?} is not it ({})",
                file_module_id(&module)
            )));
        }
        // The same table the other four file tools read: `discover` on the
        // parsed file, with the symbol table - and, where there is one, the
        // companion PDB the loader picks up. (The host's `file_functions` parses
        // without the PDB; on a PE with one it listed one function fewer and
        // left the PDB-only names null where xref_query named them.)
        kotama_scan::discover(&module)
    } else {
        registry
            .module_functions(session_id, module_id)
            .map_err(|error| match error {
                kotama_registry::ReadError::Host(_) => {
                    JsonRpcError::invalid_params("func_list: the read failed")
                }
                other => JsonRpcError::invalid_params(&format!("func_list: {other}")),
            })?
    };
    const PAGE: usize = 256;
    let hex = |value: u64| format!("0x{value:x}");
    let mut rows: Vec<Value> = Vec::new();
    let mut last: Option<u64> = None;
    for entry in functions {
        if let Some(low) = after {
            if entry.rva <= low {
                continue;
            }
        }
        if let Some(wanted) = evidence {
            if !entry.evidence.iter().any(|e| e.short() == wanted) {
                continue;
            }
        }
        if let Some(needle) = name_contains {
            if !entry
                .name
                .as_deref()
                .is_some_and(|name| name.contains(needle))
            {
                continue;
            }
        }
        if let Some((low, high)) = addr_range {
            if !(entry.rva >= low && entry.rva < high) {
                continue;
            }
        }
        if rows.len() == PAGE {
            return Ok(json!({
                "module_id": module_id,
                "functions": rows,
                "next": last.map(hex),
                "count": PAGE,
            }));
        }
        rows.push(json!({
            "rva": hex(entry.rva),
            "name": entry.name,
            "size": entry.size,
            "size_inferred": entry.size_inferred,
            "evidence": entry.evidence.iter().map(|e| e.short().to_string()).collect::<Vec<_>>(),
        }));
        last = Some(entry.rva);
    }
    Ok(json!({
        "module_id": module_id,
        "functions": rows,
        "next": Value::Null,
        "count": rows.len(),
    }))
}

/// `func_detail`: one live function as `kotama.cfg/1` - the first page of its
/// CFG, its pseudo-C, its evidence and how far its bounds are trusted. The uri
/// is `kotama://<module_id>/<rva>`: the id is the one `live_modules` and
/// `func_list` gave, and the image is read as the target maps it now. Same
/// pipeline as the CLI's `cfg` on a file, with what a loaded image has: no
/// symbol table (so `symbols` is empty, `name` null) and bounds the discovery
/// infers ("inferred"), where a file with symbols gives "exact". The page
/// carries no `module.base` - that is the ASLR address (#258).
fn func_detail(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("func_detail needs a session_id"))?;
    let uri = arguments
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("func_detail needs a uri"))?;
    // mutate: M71 (a malformed uri is answered with the first function)
    let key = kotama_cfg::FuncKey::parse(uri).ok_or_else(|| {
        JsonRpcError::invalid_params("func_detail: uri is kotama://<module_id>/<rva>")
    })?;
    let page_size = arguments
        .get("page_size")
        .and_then(Value::as_u64)
        .unwrap_or(64) as usize;
    // A cursor that is not an rva is refused by name, not taken as "the first
    // page": the gate checks the type, not the value, and a bad hex string is
    // still a string. (Same rule as func_list's next.)
    // mutate: M74 (a malformed cursor is taken as the first page)
    // The cursor is the hex `page.next` writes (with its 0x) or the bare form -
    // lowercase hex either way, no sign, like a uri's rva. Not the first page.
    let cursor = match arguments.get("cursor") {
        None => None,
        Some(value) => match value.as_u64().or_else(|| {
            value.as_str().and_then(|s| {
                let digits = s.strip_prefix("0x").unwrap_or(s);
                let plain = !digits.is_empty()
                    && digits
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                plain
                    .then(|| u64::from_str_radix(digits, 16).ok())
                    .flatten()
            })
        }) {
            Some(rva) => Some(rva),
            None => {
                return Err(JsonRpcError::invalid_params(
                    "func_detail: cursor is an rva (lowercase hex, with or without 0x)",
                ));
            }
        },
    };
    // A file session: the page and the pseudo-C from the file, with its symbol
    // table - the live page is built without one, and this is the fuller read.
    if registry.file_reference(session_id).is_some() {
        let module = file_module(registry, session_id).map_err(file_refusal)?.1;
        if key.module.to_hex() != file_module_id(&module) {
            return Err(JsonRpcError::invalid_params(&format!(
                "func_detail: a file session has one module; the uri names {key:?}"
            )));
        }
        let request = kotama_cfg::PageRequest {
            function: Some(key.rva),
            page_size,
            cursor,
        };
        let page = kotama_cfg::project(&module, &request)
            .map_err(|error| JsonRpcError::invalid_params(&format!("func_detail: {error}")))?;
        let pseudo = kotama_cfg::pseudo(&module, Some(key.rva))
            .map_err(|error| JsonRpcError::invalid_params(&format!("func_detail: {error}")))?;
        let mut answer = serde_json::to_value(&page).expect("the page serializes");
        answer["pseudo"] = json!(pseudo.text);
        return Ok(answer);
    }
    let image = registry
        .live_image(session_id, &key.module.to_hex())
        .map_err(|error| match error {
            kotama_registry::ReadError::Host(_) => {
                JsonRpcError::invalid_params("func_detail: the read failed")
            }
            other => JsonRpcError::invalid_params(&format!("func_detail: {other}")),
        })?;
    let request = kotama_cfg::PageRequest {
        function: Some(key.rva),
        page_size,
        cursor,
    };
    let (page, pseudo) = kotama_cfg::live_project(
        kotama_cfg::LiveImage {
            module_id: image.module_id(),
            container: image.container,
            arch: image.arch,
            image_base: image.base,
            entry_rva: image.entry_rva,
            sections: image.sections(),
            space: &image,
        },
        &request,
    )
    .map_err(|error| JsonRpcError::invalid_params(&format!("func_detail: {error}")))?;
    let mut answer = serde_json::to_value(&page).expect("the page serializes");
    // The page's module block has no base: a live one is the ASLR address, and
    // #258 keeps it off the wire - the contract's field is optional for exactly
    // this, so the absence is the contract's shape and not a key stripped here.
    answer["pseudo"] = json!(pseudo);
    Ok(answer)
}
/// `xref_query`: a live function's call cross-references - who calls it and
/// who it calls - off the image the session maps now. `kind` is `calls`; the
/// other kinds the catalogue names (`strings`, `fields`, `vtables`) have no
/// live reading today and are refused by name rather than answered empty.
/// The uri is `kotama://<module_id>/<rva>`: a `module_id` alone names no
/// function, and the catalogue carries no such parameter - the shape gate
/// refuses one as an unknown key before the handler is reached.
fn xref_query(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("xref_query needs a session_id"))?;
    let kind = arguments
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("xref_query needs a kind"))?;
    // mutate: M80 (a kind with no live reading is answered with empty lists)
    if kind != "calls" {
        return Err(JsonRpcError::invalid_params(&format!(
            "xref_query: {kind} has no live reading today (calls only)"
        )));
    }
    let uri = arguments
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            JsonRpcError::invalid_params("xref_query: needs a kotama://<module_id>/<rva> uri")
        })?;
    let key = kotama_cfg::FuncKey::parse(uri).ok_or_else(|| {
        JsonRpcError::invalid_params("xref_query: uri is kotama://<module_id>/<rva>")
    })?;
    // A file session: the same cross-reference walk on the file's address space -
    // `live_xrefs` takes any `AddressSpace`, and the file's base is its link-time
    // one, not an ASLR address.
    if registry.file_reference(session_id).is_some() {
        let module = file_module(registry, session_id).map_err(file_refusal)?.1;
        if key.module.to_hex() != file_module_id(&module) {
            return Err(JsonRpcError::invalid_params(&format!(
                "xref_query: a file session has one module; the uri names {key:?}"
            )));
        }
        let space = module.address_space();
        // Over the function table the file's own discovery answers - the one
        // `func_list` reads, symbols and unwind tables included. (The live walk
        // discovers with empty tables; run on a file it answered "no function"
        // for most of what `func_list` listed.)
        let functions = kotama_scan::discover(&module);
        return kotama_cfg::xrefs_with(
            kotama_cfg::LiveImage {
                module_id: module.module_id(),
                container: module.container,
                arch: module.arch,
                image_base: module.image_base,
                entry_rva: module.entry_rva,
                sections: &module.sections,
                space: &space,
            },
            &functions,
            key.rva,
        )
        .map_err(|error| JsonRpcError::invalid_params(&format!("xref_query: {error}")));
    }
    let image = registry
        .live_image(session_id, &key.module.to_hex())
        .map_err(|error| match error {
            kotama_registry::ReadError::Host(_) => {
                JsonRpcError::invalid_params("xref_query: the read failed")
            }
            other => JsonRpcError::invalid_params(&format!("xref_query: {other}")),
        })?;
    kotama_cfg::live_xrefs(
        kotama_cfg::LiveImage {
            module_id: image.module_id(),
            container: image.container,
            arch: image.arch,
            image_base: image.base,
            entry_rva: image.entry_rva,
            sections: image.sections(),
            space: &image,
        },
        key.rva,
    )
    .map_err(|error| JsonRpcError::invalid_params(&format!("xref_query: {error}")))
}
/// `write_plan`: a write plan for one `kotama://<module_id>/<rva>` - the bytes
/// that are there, the bytes that would replace them, and what the range
/// touches. **Nothing is written**; the plan is a return value an agent can
/// diff before applying, and `write_apply` takes its id back to do the write.
fn write_plan(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("write_plan needs a session_id"))?;
    let uri = arguments
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("write_plan needs a uri"))?;
    let bytes_hex = arguments
        .get("bytes_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("write_plan needs bytes_hex"))?;
    let key = kotama_cfg::FuncKey::parse(uri).ok_or_else(|| {
        JsonRpcError::invalid_params("write_plan: uri is kotama://<module_id>/<rva>")
    })?;
    let bytes = parse_hex_bytes(
        "write_plan",
        "bytes_hex",
        kotama_registry::MAX_PLAN_BYTES,
        bytes_hex,
    )?;
    let plan = registry
        .write_plan(session_id, &key.module.to_hex(), key.rva, &bytes)
        .map_err(|error| match error {
            kotama_registry::PlanError::Host(_) => {
                JsonRpcError::invalid_params("write_plan: the read failed")
            }
            other => JsonRpcError::invalid_params(&format!("write_plan: {other}")),
        })?;
    Ok(json!({
        "plan_id": plan.plan_id,
        "module_id": plan.module_id,
        "uri": uri,
        "rva": format!("0x{:x}", plan.rva),
        "length": plan.length,
        // mutate: M92 (the plan answers the new bytes as the ones that were there)
        "old_hex": hex_bytes(&plan.old),
        "new_hex": hex_bytes(&plan.new),
        "risks": plan.risks,
        "expires_in_seconds": plan.expires_in_seconds,
    }))
}

/// `write_apply`: apply a plan by id, under the session that made it. Needs
/// `WriteMemory`, an unexpired plan, and the old bytes still to match; the
/// write is read back before it is called done, and a plan is used up once it
/// goes through. Another session asking for the plan is answered as unknown -
/// the plan is bound to the session that made it (not authentication: the
/// session id is caller-supplied on this face).
fn write_apply(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("write_apply needs a session_id"))?;
    let plan_id = arguments
        .get("plan_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("write_apply needs a plan_id"))?;
    let applied = registry
        .write_apply(session_id, plan_id)
        .map_err(|error| match error {
            kotama_registry::PlanError::Host(_) => {
                JsonRpcError::invalid_params("write_apply: the target could not be read or written")
            }
            other => JsonRpcError::invalid_params(&format!("write_apply: {other}")),
        })?;
    Ok(json!({
        "plan_id": applied.plan_id,
        "module_id": applied.module_id,
        "rva": format!("0x{:x}", applied.rva),
        "length": applied.length,
        // The read-back after the write is the bytes; this says the comparison was made.
        "verified": true,
    }))
}

/// Byte strings on the wire are lower-case hex, no separator - the same spelling
/// `live_read` uses. Bytes are data, not an address to normalise.
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `live_trace`: count INT3 breakpoint hits at one live function's entry for a
/// bounded time, then detach. The target's main thread is held for that long -
/// the gate is `Trace`, which no read-only session holds - and a multi-threaded
/// target is refused by name (the lane attaches the main thread only). Hits are
/// reported at the rva asked for; no absolute address goes out.
fn live_trace(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("live_trace needs a session_id"))?;
    let uri = arguments
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("live_trace needs a uri"))?;
    let duration_ms = arguments
        .get("duration_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| JsonRpcError::invalid_params("live_trace needs duration_ms"))?;
    // The catalogue says 1..=60000; the face checks it again.
    if !(1..=60000).contains(&duration_ms) {
        return Err(JsonRpcError::invalid_params(
            "live_trace: duration_ms is 1..=60000",
        ));
    }
    let key = kotama_cfg::FuncKey::parse(uri).ok_or_else(|| {
        JsonRpcError::invalid_params("live_trace: uri is kotama://<module_id>/<rva>")
    })?;
    let outcome = registry
        .trace(
            session_id,
            &key.module.to_hex(),
            key.rva,
            std::time::Duration::from_millis(duration_ms),
        )
        .map_err(|error| match error {
            // The host's words carry the OS's - which target, which page - and
            // are folded like live_read does. A refusal by name (no Trace, a
            // multi-threaded target, a data page, a failed detach, a target that
            // could not be stopped) is the registry's address-free wording and
            // passes through.
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("live_trace: the trace failed")
            }
            kotama_registry::ScanError::Refused { reason } => {
                JsonRpcError::invalid_params(&format!("live_trace: {reason}"))
            }
            other => JsonRpcError::invalid_params(&format!("live_trace: {other}")),
        })?;
    Ok(json!({
        "module_id": outcome.module_id,
        "uri": uri,
        "rva": format!("0x{:x}", outcome.rva),
        "hits": outcome.hits,
        "duration_ms": outcome.duration_ms,
    }))
}
fn live_read(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("live_read needs a session_id"))?;
    let module_id = arguments
        .get("module_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("live_read needs a module_id"))?;
    let rva = arguments
        .get("rva")
        .and_then(Value::as_u64)
        .ok_or_else(|| JsonRpcError::invalid_params("live_read needs rva (integer)"))?;
    let len = arguments
        .get("len")
        .and_then(Value::as_u64)
        .ok_or_else(|| JsonRpcError::invalid_params("live_read needs len (integer)"))?;
    // The catalogue says 1..=65536; the face checks it again, because the
    // catalogue is a description and this is the door.
    if !(1..=65536).contains(&len) {
        return Err(JsonRpcError::invalid_params("live_read: len is 1..=65536"));
    }
    let bytes = registry
        .read_memory(session_id, module_id, rva, len as usize)
        .map_err(|error| match error {
            // The host's words carry the OS's; folded like live_modules does,
            // so a caller cannot tell an unreadable page from a missing session.
            kotama_registry::ReadError::Host(_) => {
                JsonRpcError::invalid_params("live_read: the read failed")
            }
            other => JsonRpcError::invalid_params(&format!("live_read: {other}")),
        })?;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&bytes);
    Ok(json!({
        "module_id": module_id,
        "rva": rva,
        // Hex, lower case, no separator: bytes on a JSON wire have exactly one
        // unambiguous spelling and this is it.
        "bytes": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        // The catalogue promises the digest; a caller that stores the bytes can
        // check them against it without re-deriving what hex was sent.
        "sha256": digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    }))
}
fn scan_start(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("scan_start needs a session_id"))?;
    let kind = arguments
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("scan_start needs kind"))?;
    let value = arguments
        .get("value")
        .ok_or_else(|| JsonRpcError::invalid_params("scan_start needs a value"))?;
    let scan_value =
        match kind {
            "u32" => kotama_registry::ScanValue::U32(
                value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| {
                        JsonRpcError::invalid_params("scan_start: u32 value must be 0..=4294967295")
                    })?,
            ),
            "i32" => kotama_registry::ScanValue::I32(
                value
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| {
                        JsonRpcError::invalid_params("scan_start: i32 value must be -2^31..=2^31-1")
                    })?,
            ),
            "u64" => kotama_registry::ScanValue::U64(match value {
                // A JSON number only carries 53 bits; a string carries all 64.
                Value::Number(n) => n
                    .as_u64()
                    .ok_or_else(|| JsonRpcError::invalid_params("scan_start: u64 must be >= 0"))?,
                Value::String(text) => match text.strip_prefix("0x") {
                    Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        u64::from_str_radix(hex, 16).map_err(|_| {
                            JsonRpcError::invalid_params("scan_start: u64 0x hex is out of range")
                        })?
                    }
                    None if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
                        text.parse::<u64>().map_err(|_| {
                            JsonRpcError::invalid_params("scan_start: u64 decimal is out of range")
                        })?
                    }
                    _ => {
                        return Err(JsonRpcError::invalid_params(
                            "scan_start: u64 string must be decimal digits or 0x hex",
                        ))
                    }
                },
                _ => {
                    return Err(JsonRpcError::invalid_params(
                        "scan_start: u64 value must be a number or a string",
                    ))
                }
            }),
            "f32" => kotama_registry::ScanValue::F32(value.as_f64().map(|n| n as f32).ok_or_else(
                || JsonRpcError::invalid_params("scan_start: f32 value must be a number"),
            )?),
            "bytes" => kotama_registry::ScanValue::Bytes(
                value
                    .as_str()
                    .ok_or_else(|| {
                        JsonRpcError::invalid_params("scan_start: bytes value must be a hex string")
                    })
                    .and_then(|v| parse_hex_bytes("scan_start", "bytes", 64, v))?,
            ),
            other => {
                return Err(JsonRpcError::invalid_params(&format!(
                    "scan_start: unknown kind {other:?} (u32 | i32 | u64 | f32 | bytes)"
                )))
            }
        };
    let outcome = registry
        .scan_start(session_id, &scan_value)
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("scan_start: the scan failed")
            }
            other => JsonRpcError::invalid_params(&format!("scan_start: {other}")),
        })?;
    // Same shape the CLI prints: the addresses are hex strings (JSON has no
    // bigint), and the count and the fuse flag travel beside them.
    let hits: Vec<String> = outcome
        .hits
        .iter()
        .map(|hit| format!("0x{:x}", hit.address))
        .collect();
    Ok(json!({
        "scan_id": outcome.scan_id,
        "hits": hits,
        "count": outcome.hits.len(),
        "truncated": outcome.truncated,
        // Pages that could not be read (a hole in a merged region): the candidate set is
        // incomplete on them, which `truncated` no longer says (that flag is the fuse).
        "unreadable_pages": outcome.unreadable_pages,
    }))
}

/// 十六进制字节串：可选 `0x` 前缀、非空、偶数长、全为 hex 数字、至多 `max_bytes` 字节。
/// 错误文案带 `tool` 名——`scan_start` 的搜索模式与 `write_plan` 的写入内容共用这一条
/// 路径；负例按工具各钉一次（两边的参数名不同，文案要对得上）。
fn parse_hex_bytes(
    tool: &str,
    parameter: &str,
    max_bytes: usize,
    text: &str,
) -> Result<Vec<u8>, JsonRpcError> {
    let body = text.strip_prefix("0x").unwrap_or(text);
    let say = |what: &str| JsonRpcError::invalid_params(&format!("{tool}: {parameter} {what}"));
    if body.is_empty() {
        return Err(say("must not be empty"));
    }
    if !body.len().is_multiple_of(2) {
        return Err(say("hex must have an even number of digits"));
    }
    // A pattern wider than the ceiling would make every hit hold that much (the
    // hit list is capped at 200000), or - for a plan - ask for one write that
    // big: both are bounded here, before anything is read or planned.
    if body.len() > max_bytes * 2 {
        return Err(say(&format!("is at most {max_bytes} bytes")));
    }
    if !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(say("must be hex digits"));
    }
    let mut out = Vec::with_capacity(body.len() / 2);
    for pair in body.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).map_err(|_| say("must be ASCII"))?;
        let byte = u8::from_str_radix(pair, 16).map_err(|_| say("has a bad digit"))?;
        out.push(byte);
    }
    Ok(out)
}
fn scan_next(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let scan_id = arguments
        .get("scan_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("scan_next needs a scan_id"))?;
    let kind = arguments
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("scan_next needs kind"))?;
    let times = match arguments.get("times") {
        None => 1,
        Some(value) => value.as_u64().ok_or_else(|| {
            JsonRpcError::invalid_params("scan_next: times must be an integer in 1..=16")
        })?,
    };
    if !(1..=16).contains(&times) {
        return Err(JsonRpcError::invalid_params("scan_next: times is 1..=16"));
    }
    let predicate = match kind {
        "unchanged" => kotama_registry::ScanPredicate::Unchanged,
        "changed" => kotama_registry::ScanPredicate::Changed,
        "increased" => kotama_registry::ScanPredicate::Increased,
        "decreased" => kotama_registry::ScanPredicate::Decreased,
        other => {
            return Err(JsonRpcError::invalid_params(&format!(
                "scan_next: unknown kind {other:?} (unchanged | changed | increased | decreased)"
            )))
        }
    };
    let outcome = registry
        .scan_next(scan_id, &predicate, times as u32)
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("scan_next: the scan failed")
            }
            other => JsonRpcError::invalid_params(&format!("scan_next: {other}")),
        })?;
    let hits: Vec<String> = outcome
        .hits
        .iter()
        .map(|hit| format!("0x{:x}", hit.address))
        .collect();
    Ok(json!({
        "scan_id": outcome.scan_id,
        "hits": hits,
        "count": outcome.hits.len(),
        "truncated": outcome.truncated,
        // Pages that could not be read (a hole in a merged region): the candidate set is
        // incomplete on them, which `truncated` no longer says (that flag is the fuse).
        "unreadable_pages": outcome.unreadable_pages,
    }))
}
fn snapshot_diff(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("snapshot_diff needs a session_id"))?;
    let outcome = registry
        .snapshot_diff(session_id)
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("snapshot_diff: the snapshot failed")
            }
            other => JsonRpcError::invalid_params(&format!("snapshot_diff: {other}")),
        })?;
    // Address and words are hex strings: a JSON number drops the top bits of
    // an address, and old/new are full 64-bit words.
    let changes: Vec<Value> = outcome
        .changes
        .iter()
        .map(|change| {
            json!({
                "address": format!("0x{:x}", change.address),
                "old": format!("0x{:x}", change.old),
                "new": format!("0x{:x}", change.new),
            })
        })
        .collect();
    Ok(json!({
        "changes": changes,
        "count": outcome.changes.len(),
        "capped": outcome.capped,
    }))
}
fn schema_get(arguments: &Value) -> Result<Value, JsonRpcError> {
    let name = arguments
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("schema_get needs a name"))?;
    // No session and no registry: a contract is public data, and the answer
    // comes from the crate that defines the DTOs - the one source.
    let Some(contract) = kotama_contract::schema_of(name)
        .map_err(|error| JsonRpcError::internal_error(&format!("schema_get: {error}")))?
    else {
        return Err(JsonRpcError::invalid_params(&format!(
            "schema_get: {name:?} is not a contract ({})",
            kotama_contract::CONTRACT_NAMES
                .iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    Ok(json!({
        "schema": contract.version,
        "version": contract.version,
        "fields": contract.fields,
        "json_schema": contract.schema,
    }))
}

/// `evidence_get`: where one piece of evidence came from. `evidence_id` is
/// `kotama://<module_id>/<rva>#<rule>` - a function's uri plus the rule's
/// short name from the function table. The answer names each site the rule
/// kept (the call, the pointer slot, the immediate, the table entry), as rvas:
/// no base goes out; `points_at` is the address a site resolves to (the entry,
/// or a candidate discovery merged inside its body). A rule with no origin
/// here, or nothing pointing at the address, is a refusal by name, not an
/// empty list.
/// The answer shape of `evidence_get`, shared by both doors: one site per
/// origin, rvas as lowercase hex, no base. The sites arrive already mapped.
fn evidence_sites(evidence_id: &str, rule: &str, sites: Vec<Value>) -> Value {
    json!({
        "evidence_id": evidence_id,
        "rule": rule,
        "count": sites.len(),
        "sites": sites,
    })
}

/// One origin as a site: kind, rva, what it points at, length, and a name when
/// the table has one.
fn origin_site(origin: &kotama_registry::EvidenceOrigin) -> Value {
    let mut site = json!({
        "kind": origin.kind.short(),
        "site": format!("0x{:x}", origin.site),
        "points_at": format!("0x{:x}", origin.points_at),
        "length": origin.length,
    });
    if let Some(name) = &origin.name {
        site["name"] = json!(name);
    }
    site
}
fn evidence_get(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("evidence_get needs a session_id"))?;
    let evidence_id = arguments
        .get("evidence_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("evidence_get needs an evidence_id"))?;
    // mutate: M111 (an evidence_id with no rule is answered as if it asked for call)
    let Some((uri, rule)) = evidence_id.split_once('#') else {
        return Err(JsonRpcError::invalid_params(
            "evidence_get: evidence_id is kotama://<module_id>/<rva>#<rule>",
        ));
    };
    let key = kotama_cfg::FuncKey::parse(uri).ok_or_else(|| {
        JsonRpcError::invalid_params(
            "evidence_get: evidence_id is kotama://<module_id>/<rva>#<rule>",
        )
    })?;
    // A file session: the same rules answered on the file - its symbol and unwind
    // tables are there where a live image has none.
    if registry.file_reference(session_id).is_some() {
        let module = file_module(registry, session_id).map_err(file_refusal)?.1;
        if key.module.to_hex() != file_module_id(&module) {
            return Err(JsonRpcError::invalid_params(&format!(
                "evidence_get: a file session has one module; the evidence_id names {key:?}"
            )));
        }
        // On the module the table read, companion PDB included: a row marked
        // `pdb` by `func_list` has a `pdb` site here, not a refusal.
        let origins = registry
            .file_evidence_of(session_id, &module, key.rva, rule)
            .map_err(|error| match error {
                kotama_registry::FileEvidenceError::Read(_) => {
                    JsonRpcError::invalid_params("evidence_get: cannot read the file")
                }
                other => JsonRpcError::invalid_params(&format!("evidence_get: {other}")),
            })?;
        let sites = origins.iter().map(origin_site).collect();
        return Ok(evidence_sites(evidence_id, rule, sites));
    }
    let origins = registry
        .evidence_get(session_id, &key.module.to_hex(), key.rva, rule)
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("evidence_get: cannot read the target's module")
            }
            other => JsonRpcError::invalid_params(&format!("evidence_get: {other}")),
        })?;
    let sites = origins.iter().map(origin_site).collect();
    Ok(evidence_sites(evidence_id, rule, sites))
}

/// `hook_plan`: whether a hook can be placed at an entry, jumping to a hook
/// body - the overwrite, the jump, and the trampoline the plan assumes near
/// the entry (`hypothetical` - nothing is allocated or written). An entry that
/// cannot take the jump is an answer (`feasible: false` + `reason`), not an
/// error. A relay plan withholds the trampoline bytes (they end in the hook's
/// absolute address). Read-only; the gate is `ReadMemory`.
fn hook_plan(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("hook_plan needs a session_id"))?;
    let entry_uri = arguments
        .get("entry_uri")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("hook_plan needs an entry_uri"))?;
    let hook_uri = arguments
        .get("hook_uri")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("hook_plan needs a hook_uri"))?;
    let entry = kotama_cfg::FuncKey::parse(entry_uri).ok_or_else(|| {
        JsonRpcError::invalid_params("hook_plan: entry_uri is kotama://<module_id>/<rva>")
    })?;
    let hook = kotama_cfg::FuncKey::parse(hook_uri).ok_or_else(|| {
        JsonRpcError::invalid_params("hook_plan: hook_uri is kotama://<module_id>/<rva>")
    })?;
    let outcome = registry
        .hook_plan(
            session_id,
            &entry.module.to_hex(),
            entry.rva,
            &hook.module.to_hex(),
            hook.rva,
        )
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("hook_plan: cannot read the target's module")
            }
            other => JsonRpcError::invalid_params(&format!("hook_plan: {other}")),
        })?;
    if !outcome.feasible {
        return Ok(json!({
            "entry_uri": entry_uri,
            "hook_uri": hook_uri,
            "feasible": false,
            "reason": outcome.reason.unwrap_or_default(),
            "hypothetical": true,
        }));
    }
    // A relay trampoline ends in the hook body's absolute address; the base is
    // not the wire's to know (#258), so a relay plan answers its shape and
    // says the bytes are withheld rather than sending them.
    let mut answer = json!({
        "entry_uri": entry_uri,
        "hook_uri": hook_uri,
        "feasible": true,
        "hypothetical": true,
        "bitness": outcome.bitness,
        "overwrite": outcome.overwrite,
        "original_hex": hex_bytes(&outcome.original),
        "jump_hex": hex_bytes(&outcome.jump),
        "via_relay": outcome.via_relay,
        "trampoline_offset": format!("0x{:x}", outcome.trampoline_offset),
    });
    if outcome.via_relay {
        answer["trampoline_withheld"] =
            json!("a relay trampoline carries the hook's absolute address");
    } else {
        answer["trampoline_hex"] = json!(hex_bytes(&outcome.trampoline));
    }
    Ok(answer)
}

fn live_stacks(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("live_stacks needs a session_id"))?;
    let report = registry.stack(session_id).map_err(|error| match error {
        // The host's words carry the OS's - which target, which page - and
        // are folded like live_read does. An unknown session is a different
        // answer (the registry's own words); what is folded is why a known
        // one could not be captured.
        kotama_registry::ScanError::Host(_) => {
            JsonRpcError::invalid_params("live_stacks: the capture failed")
        }
        other => JsonRpcError::invalid_params(&format!("live_stacks: {other}")),
    })?;
    // A frame is a stable identity - uri, module, rva as a hex string (a JSON
    // number drops the top bits of an address) - and nothing carries an
    // absolute address: rip minus the first frame's rva is the module base,
    // which is exactly what live_modules keeps home.
    let threads: Vec<Value> = report
        .threads
        .iter()
        .map(|thread| {
            let frames: Vec<Value> = thread
                .frames
                .iter()
                .map(|frame| {
                    json!({
                        "uri": frame.uri,
                        "module": frame.module,
                        "rva": format!("0x{:x}", frame.rva),
                        "symbol": frame.symbol,
                        "displacement": frame.displacement,
                    })
                })
                .collect();
            json!({
                "thread_id": thread.thread_id,
                "in_image": thread.in_image,
                "frames": frames,
            })
        })
        .collect();
    Ok(json!({
        "threads": threads,
        "count": threads.len(),
        "skipped": report.skipped,
    }))
}

fn ptr_scan(registry: &Registry, arguments: &Value) -> Result<Value, JsonRpcError> {
    let session_id = arguments
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("ptr_scan needs a session_id"))?;
    let address_ref = arguments
        .get("address_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::invalid_params("ptr_scan needs an address_ref"))?;
    let target = parse_address(address_ref)?;
    let depth = match arguments.get("depth") {
        None => 4,
        Some(value) => value.as_u64().ok_or_else(|| {
            JsonRpcError::invalid_params("ptr_scan: depth must be an integer in 1..=7")
        })?,
    };
    if !(1..=7).contains(&depth) {
        return Err(JsonRpcError::invalid_params("ptr_scan: depth is 1..=7"));
    }
    // Optional budgets. The defaults cut a live scan of a big process (max_slots
    // 100M slots is 763 MiB of address space; max_visits 2M pairs), so a caller that
    // knows the process can name its own - and the answer says which budget was hit.
    let budget = |key: &str| -> Result<Option<usize>, JsonRpcError> {
        match arguments.get(key) {
            None => Ok(None),
            Some(value) => {
                let number = value.as_u64().ok_or_else(|| {
                    JsonRpcError::invalid_params(&format!(
                        "ptr_scan: {key} must be a non-negative integer"
                    ))
                })?;
                usize::try_from(number).map(Some).map_err(|_| {
                    JsonRpcError::invalid_params(&format!("ptr_scan: {key} is too large"))
                })
            }
        }
    };
    let mut options = kotama_registry::PointerScanOptions::default();
    if let Some(slots) = budget("max_slots")? {
        options.max_slots = slots;
    }
    if let Some(visits) = budget("max_visits")? {
        options.max_visits = visits;
    }
    let outcome = registry
        .ptr_scan_with(session_id, target, depth as usize, &options)
        .map_err(|error| match error {
            kotama_registry::ScanError::Host(_) => {
                JsonRpcError::invalid_params("ptr_scan: the scan failed")
            }
            other => JsonRpcError::invalid_params(&format!("ptr_scan: {other}")),
        })?;
    // A chain is a stable identity, not an address: the anchor is a kotama://
    // uri (or just its module path when the module has no fingerprint) and the
    // offsets are hex strings - JSON numbers lose the top bits of an address.
    let chains: Vec<Value> = outcome
        .chains
        .iter()
        .map(|chain| {
            json!({
                "uri": chain.uri,
                "module": chain.module,
                "rva": format!("0x{:x}", chain.rva),
                "offsets": chain
                    .offsets
                    .iter()
                    .map(|offset| format!("0x{offset:x}"))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "chains": chains,
        "count": outcome.chains.len(),
        "truncated": outcome.truncated,
        // The truncation causes travel beside the aggregate: a live scan on Linux is
        // almost always truncated on unreadable kernel pages alone, which tells the
        // caller nothing about whether its own budget was hit.
        "slots_truncated": outcome.slots_truncated,
        "visits_truncated": outcome.visits_truncated,
        "unreadable_pages": outcome.unreadable_pages,
    }))
}

/// 解析一个地址引用：`0x` hex 或纯十进制。
fn parse_address(text: &str) -> Result<u64, JsonRpcError> {
    let parsed = match text.strip_prefix("0x") {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            u64::from_str_radix(hex, 16).ok()
        }
        None if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse::<u64>().ok()
        }
        _ => None,
    };
    parsed.ok_or_else(|| {
        JsonRpcError::invalid_params("ptr_scan: address_ref must be a 0x hex address")
    })
}
fn session_status(registry: &Registry, session_id: &str) -> Result<Value, JsonRpcError> {
    if let Some(file) = registry.file_reference(session_id) {
        // The file's module id - its content fingerprint - is the one id every
        // static tool wants; without it here an agent could only learn it from
        // a wrong-id error. None when the file no longer parses.
        let module_id = file_module_id_of(registry, session_id);
        let mut target = json!({ "kind": "file", "path": file.path });
        if let Some(id) = &module_id {
            target["module_id"] = json!(id);
        }
        return Ok(json!({
            "session_id": file.id,
            "target": target,
            "grant": grant_of(&file.grant),
        }));
    }
    let Some(reference) = registry.reference(session_id) else {
        return Err(unknown_session(session_id));
    };
    Ok(json!({
        "session_id": reference.id,
        "target": { "kind": "pid", "pid": reference.target.pid(), "boot_token": reference.target.boot_token() },
        "grant": grant_of(&reference.grant),
    }))
}

/// `session_open kind: file`: a path on disk, opened read-only, no process
/// handle. The id is minted from the path so the same file opened twice is the
/// same session - a file has no boot token to tell two openings apart, and
/// there is nothing in it that can change between them that an id should track.
/// `write` is refused by name: patching a file on disk is a different act than
/// patching a process, and has no door yet.
fn open_file_session(
    registry: &Registry,
    id: &str,
    path: &str,
    arguments: &Value,
) -> Result<Value, JsonRpcError> {
    // mutate: M119 (a file session is opened for writing when asked)
    if arguments.get("write").and_then(Value::as_bool) == Some(true) {
        return Err(JsonRpcError::invalid_params(
            "session_open: a file session is read-only; write is not taken for kind file",
        ));
    }
    let path = resolve_file_target(path)?;
    let path = path.as_str();
    let reference = match registry.open_file(id, path) {
        Ok(reference) => reference,
        // The id is the path's hash, so the same path asks for the same session:
        // hand back the one that is open. The hash is 64 bits and FNV-1a is
        // linear, so two different paths can be made to share an id - a taken id
        // whose open session is another path is a collision, refused by name rather
        // than answered with the other file's reference.
        Err(kotama_registry::FileOpenError::Register(_)) => match registry.file_reference(id) {
            Some(open) if open.path == path => open,
            Some(open) => {
                return Err(JsonRpcError::invalid_params(&format!(
                    "session_open: the id this path hashes to is taken by another path ({})",
                    open.path
                )));
            }
            None => return Err(JsonRpcError::invalid_params("session_open: id taken")),
        },
        Err(error) => {
            return Err(JsonRpcError::invalid_params(&format!(
                "session_open: {error}"
            )));
        }
    };
    let mut target = json!({ "kind": "file", "path": reference.path });
    if let Some(id) = file_module_id_of(registry, &reference.id) {
        target["module_id"] = json!(id);
    }
    Ok(json!({
        "session_id": reference.id,
        "target": target,
        "grant": grant_of(&reference.grant),
    }))
}

/// The session id for a file: `f` and the path's FNV-1a in hex, 16 wide. Stable
/// across runs and across machines for the same path; the path itself is not
/// put in the id because an id travels in logs.
fn file_session_id(path: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("f{hash:016x}")
}

fn unknown_session(session_id: &str) -> JsonRpcError {
    JsonRpcError::invalid_params(&format!("unknown session {session_id:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotama_proto::Grant;

    /// Where the fixture lanes land: one root, named once, so a probe and the
    /// required-fixture question cannot drift onto two paths.
    fn fixture_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/generated")
    }

    /// Whether a missing fixture is a missing build: the gate's own mode.
    fn require_fixtures() -> bool {
        std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1")
    }

    fn fixture(rel: &str) -> Option<std::path::PathBuf> {
        let path = fixture_root().join(rel);
        if path.exists() {
            Some(path)
        } else if require_fixtures() {
            panic!(
                "required fixture missing: {}; run tools/build_fixtures.py",
                path.display()
            );
        } else {
            None
        }
    }

    /// A PE fixture with its companion PDB - either name the loader accepts -
    /// when that pair stands: two regular files, a companion reached through a
    /// symlink being refused as the registry door refuses one. It serves a test
    /// that accepts any one of several lanes: a lane this host cannot build is
    /// not a missing build, so the required-fixture question is asked once, for
    /// the lane every host can build - and for both halves of it.
    fn pe_with_pdb(exe: &std::path::Path) -> Option<std::path::PathBuf> {
        // The metadata is read as the door reads the companion's: a half that is
        // not a regular file is no half.
        // mutate: M133-M134 (a symlinked half is followed / a directory counts)
        fn regular_file(path: &std::path::Path) -> bool {
            std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
        }
        // The names come from the same function the registry door opens the
        // companion with, so the two lists cannot drift apart.
        let shown = exe.to_string_lossy();
        let paired = kotama_cfg::companion_pdb_candidates(&shown)
            .iter()
            .any(|candidate| regular_file(candidate));
        (regular_file(exe) && paired).then(|| exe.to_path_buf())
    }

    /// What a skip says about the half that stands: the note names it, so the
    /// line is not read as "no fixtures at all". A function of the two halves,
    /// pinned by a test.
    fn skip_note(image: bool, companion: bool) -> &'static str {
        match (image, companion) {
            (true, false) => " (the GNU image stands without its companion)",
            (false, true) => " (the GNU companion stands without its image)",
            _ => "",
        }
    }

    /// The pair is judged by both names the loader accepts, and by both files,
    /// each a regular file: an image without its companion is not a pair, nor is
    /// a companion without its image, nor a directory or a symlink standing where
    /// a half belongs. Bytes do not matter here - the test that uses it parses
    /// the real thing.
    #[test]
    fn a_pe_counts_as_paired_only_with_its_companion() {
        let dir = ScratchDir::new("pdb-pair");
        let exe = dir.0.join("loops.exe");
        std::fs::write(&exe, b"MZ").expect("places the image");
        assert_eq!(pe_with_pdb(&exe), None, "an image alone is not a pair");
        std::fs::write(dir.0.join("loops.pdb"), b"MSF").expect("places the stem companion");
        assert_eq!(pe_with_pdb(&exe), Some(exe.clone()));
        std::fs::remove_file(dir.0.join("loops.pdb")).expect("removes the stem companion");
        std::fs::write(dir.0.join("loops.exe.pdb"), b"MSF").expect("places the appended companion");
        assert_eq!(pe_with_pdb(&exe), Some(exe.clone()));
        // A directory is not a file, whatever its name says.
        std::fs::remove_file(dir.0.join("loops.exe.pdb")).expect("removes the appended companion");
        std::fs::create_dir_all(dir.0.join("loops.pdb")).expect("makes a directory in its place");
        assert_eq!(pe_with_pdb(&exe), None, "a directory is not a companion");
        std::fs::remove_dir_all(dir.0.join("loops.pdb")).expect("removes the directory");
        // A symlink is not followed: the door reads the companion's metadata
        // without following one and opens it the same way, so a probe that
        // followed one would promise a pair the door refuses.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.0.join("real.pdb"), dir.0.join("loops.pdb"))
                .expect("places a symlink");
            std::fs::write(dir.0.join("real.pdb"), b"MSF").expect("places the target");
            assert_eq!(
                pe_with_pdb(&exe),
                None,
                "a symlinked companion is not a pair"
            );
            std::fs::remove_file(dir.0.join("loops.pdb")).expect("removes the symlink");
        }
        // A companion alone is not a pair either: the image goes, the
        // companion stays.
        std::fs::write(dir.0.join("loops.pdb"), b"MSF").expect("leaves the companion standing");
        std::fs::remove_file(&exe).expect("removes the image");
        assert_eq!(pe_with_pdb(&exe), None, "a companion alone is not a pair");
    }

    /// A skip names the half that is missing: the note is a function of the two
    /// halves, pinned here rather than only by a run on a host with half a pair.
    #[test]
    fn a_skip_names_the_half_that_is_missing() {
        assert_eq!(skip_note(false, false), "");
        assert_eq!(
            skip_note(true, false),
            " (the GNU image stands without its companion)"
        );
        assert_eq!(
            skip_note(false, true),
            " (the GNU companion stands without its image)"
        );
        assert_eq!(skip_note(true, true), "");
    }
    /// 与 registry 同一件事：这些测试读写**本进程**内存（`scan_start` 的基线是全进程
    /// 快照，`ptr_scan` 的夹具靠「窗口里没有别的槽」）。全进程快照会把夹具指针复制进堆，
    /// 两者并行时 pointer scan 会看见重复指针而漏链——串行跑。
    #[cfg(target_os = "linux")]
    static SELF_MEMORY: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(target_os = "linux")]
    fn self_memory() -> std::sync::MutexGuard<'static, ()> {
        SELF_MEMORY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Unwrap the protocol shape: the tool JSON is one text block.
    fn tool_json(result: &Value) -> Value {
        assert_eq!(result["isError"], json!(false), "{result}");
        let text = result["content"][0]["text"].as_str().expect("a text block");
        serde_json::from_str(text).expect("the block holds the tool JSON")
    }

    fn tool_json_owned(result: Value) -> Value {
        tool_json(&result)
    }

    fn self_pid() -> i32 {
        i32::try_from(std::process::id()).expect("pid fits")
    }

    /// A fresh directory under the temp dir, removed when dropped. The pid alone
    /// is not enough for a name: a killed run leaves its directory behind and a
    /// later run can be handed the same pid.
    struct ScratchDir(std::path::PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "kotama-server-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("makes a dir");
            Self(path)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A file under the temp dir, removed when dropped (the registry's tests
    /// use the same shape; no dev-dependency for it).
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(bytes: &[u8]) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "kotama-server-file-{}-{}.bin",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, bytes).expect("writes the scratch file");
            Self(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().expect("a utf-8 temp path")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn open_file(registry: &Registry, path: &str) -> Value {
        tool_json_owned(
            tools_call(
                registry,
                &json!({"name": "session_open", "arguments": {"kind": "file", "target": path}}),
            )
            .expect("opens"),
        )
    }

    /// `session_open kind: file` opens a file session: the id is minted from
    /// the path, the target names the file, the grant is the read-only set,
    /// and `session_status` reads it back. The same path is the same session.
    #[test]
    fn a_file_session_opens_by_path_and_is_listed_read_only() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"bytes on disk");
        let opened = open_file(&registry, scratch.path());
        let id = opened["session_id"].as_str().expect("an id");
        assert!(id.starts_with('f') && id.len() == 17, "{id}");
        assert_eq!(
            opened["target"],
            json!({"kind": "file", "path": scratch.path()})
        );
        assert_eq!(opened["grant"], json!(["list-modules", "read-memory"]));
        // The same path again is the same session, not a duplicate error.
        let again = open_file(&registry, scratch.path());
        assert_eq!(again["session_id"], opened["session_id"]);
        let status = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "session_status", "arguments": {"session_id": id}}),
            )
            .expect("status"),
        );
        assert_eq!(
            status["target"],
            json!({"kind": "file", "path": scratch.path()})
        );
        let listed =
            crate::mcp_face::tools_list(&registry, &json!({ "session": id })).expect("lists");
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|tool| tool["name"].as_str().expect("a name"))
            .collect();
        assert!(names.contains(&"module_overview"), "{names:?}");
        assert!(
            !names.contains(&"write_apply") && !names.contains(&"live_stacks"),
            "the file session's grant is the read-only set: {names:?}"
        );
        // And nothing that needs a process: every tool the list names can be
        // called on this session.
        for process_tool in [
            "live_modules",
            "live_read",
            "scan_start",
            "scan_next",
            "snapshot_diff",
            "ptr_scan",
            "write_plan",
            "hook_plan",
        ] {
            assert!(
                !names.contains(&process_tool),
                "{process_tool} needs a process; a file session is not shown it: {names:?}"
            );
        }
        for file_tool in [
            "session_open",
            "session_status",
            "session_close",
            "module_overview",
            "func_list",
            "func_detail",
            "xref_query",
            "evidence_get",
            "schema_get",
        ] {
            assert!(
                names.contains(&file_tool),
                "{file_tool} serves a file session: {names:?}"
            );
        }
    }

    /// The call agrees with the list: a process tool is refused by name on a
    /// file session - the same gate, asked at call time - while a tool that
    /// serves either kind answers.
    #[test]
    fn a_file_session_is_not_served_a_process_tool() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"x");
        let opened = open_file(&registry, scratch.path());
        let id = opened["session_id"].as_str().expect("an id");
        // Each with a well-shaped argument set, so the shape gate passes and
        // the kind is what refuses.
        let zero = "0".repeat(64);
        for (process_tool, arguments) in [
            ("live_modules", json!({})),
            ("scan_start", json!({"kind": "u32", "value": "7"})),
            (
                "ptr_scan",
                json!({"address_ref": format!("kotama://{zero}/0")}),
            ),
            (
                "write_plan",
                json!({"uri": format!("kotama://{zero}/0"), "bytes_hex": "90"}),
            ),
        ] {
            let mut arguments = arguments;
            arguments["session_id"] = json!(id);
            let error = tools_call(
                &registry,
                &json!({"name": process_tool, "arguments": arguments}),
            )
            .expect_err("needs a process");
            assert_eq!(error.code, -32602, "{process_tool}: {error:?}");
            assert!(
                error.message.contains("needs a process"),
                "{process_tool}: {}",
                error.message
            );
        }
        // A tool of either kind still answers - the gate is the kind, not the session.
        let status = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "session_status", "arguments": {"session_id": id}}),
            )
            .expect("status serves a file session"),
        );
        assert_eq!(status["session_id"], id);
    }

    /// `write` is refused for a file session, a directory and a missing path
    /// are refused by name, and `kind: snapshot` is still not a thing.
    #[test]
    fn a_file_session_refuses_write_directories_missing_paths_and_snapshots() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"x");
        let refused = |arguments: Value| {
            let error = tools_call(
                &registry,
                &json!({"name": "session_open", "arguments": arguments}),
            )
            .expect_err("refused");
            assert_eq!(error.code, -32602, "{error:?}");
            error.message
        };
        let message = refused(json!({"kind": "file", "target": scratch.path(), "write": true}));
        assert!(message.contains("read-only"), "{message}");
        let dir = std::env::temp_dir();
        let message = refused(json!({"kind": "file", "target": dir.to_str().expect("utf-8")}));
        assert!(
            message.contains("not a regular file") || message.contains("open file"),
            "{message}"
        );
        let message = refused(json!({"kind": "file", "target": "/nonexistent/kotama/file.bin"}));
        assert!(message.contains("open file"), "{message}");
        let message = refused(json!({"kind": "snapshot", "target": "whatever"}));
        assert!(message.contains("refused by name"), "{message}");
        assert_eq!(registry.len(), 0, "nothing was registered");
    }

    /// A file session's `module_overview` answers from the bytes the door
    /// judged, in the same shape the live door answers: the dynamic facts come
    /// from that read, and the wrong module id is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_session_overview_reads_the_file_in_the_live_shape() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let overview = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "module_overview", "arguments": {"session_id": id, "module_id": module_id}}),
        )
        .expect("answers"));
        assert_eq!(overview["module_id"], module_id);
        assert_eq!(overview["container"], module.container.short());
        assert_eq!(overview["arch"], module.arch.short());
        assert_eq!(overview["bitness"], module.arch.bitness());
        // The dynamic facts come from the bytes the door read - a second read
        // by path is what the mutant drops, and this is what notices.
        let needed = overview["needed"].as_array().expect("needed");
        assert!(
            needed.iter().any(|name| name.as_str() == Some("libc.so.6")),
            "{needed:?}"
        );
        let sections = overview["sections"].as_array().expect("sections");
        assert!(
            sections.iter().any(|s| s["executable"] == true),
            "{sections:?}"
        );
        // A wrong module id for a file session is refused by name.
        let error = tools_call(
            &registry,
            &json!({"name": "module_overview", "arguments": {"session_id": id, "module_id": "0".repeat(64)}}),
        )
        .expect_err("refused");
        assert_eq!(error.code, -32602, "{error:?}");
    }

    /// A file session's `func_list` answers from the file: rows with names (the
    /// file has a symbol table; the live image does not, which is why the live
    /// door refuses `name_contains` and this one honours it), the cursor works,
    /// and a wrong module id is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_session_func_list_reads_the_file_with_names() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let page = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id}}),
            )
            .expect("answers"),
        );
        assert_eq!(page["count"], 256, "a full first page");
        assert!(page["next"].is_string(), "there is more: {}", page["next"]);
        let rows = page["functions"].as_array().expect("rows");
        assert!(
            rows.iter().any(|r| !r["name"].is_null()),
            "the file has names: {rows:?}"
        );
        // The cursor is exclusive: the next page starts past where this one ended.
        let next = page["next"].as_str().expect("cursor").to_owned();
        let second = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id, "next": next}}),
        )
        .expect("second page"));
        assert!(second["count"].as_u64().unwrap() > 0);
        // The filter is a filter: a needle that matches nothing answers zero,
        // and a needle taken from a row's own name answers at least that row.
        let miss = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id, "name_contains": "zzz-no-such-name"}}),
        )
        .expect("no match"));
        assert_eq!(miss["count"], 0, "{miss}");
        let some_name = rows
            .iter()
            .find_map(|r| r["name"].as_str())
            .expect("a named row")
            .to_owned();
        let needle = some_name.chars().take(3).collect::<String>();
        let named = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id, "name_contains": needle}}),
        )
        .expect("by name"));
        let hits = named["count"].as_u64().unwrap();
        assert!(hits >= 1, "{named}");
        assert!(
            named["functions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["name"].as_str().is_some_and(|n| n.contains(&needle))),
            "{named}"
        );
        let error = tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": "not-it"}}),
        )
        .expect_err("one module only");
        assert_eq!(error.code, -32602);
    }

    /// A file session's `func_detail` answers the page and the pseudo-C from the
    /// file, under the file's fingerprint as the uri's module id. The page is
    /// built with the file's symbol table; the pseudo text is not empty.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_session_func_detail_answers_from_the_file() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let page = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id}}),
        )
        .expect("lists"));
        // A uri carries bare lowercase hex; the table writes `0x`-prefixed rvAs.
        let rva = page["functions"][0]["rva"]
            .as_str()
            .expect("an rva")
            .trim_start_matches("0x");
        let uri = format!("kotama://{module_id}/{rva}");
        let detail = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "func_detail", "arguments": {"session_id": id, "uri": uri}}),
            )
            .expect("answers"),
        );
        assert_eq!(detail["module"]["id"], module_id, "{detail}");
        assert!(
            detail["pseudo"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "the pseudo-C text is present"
        );
        let error = tools_call(
            &registry,
            &json!({"name": "func_detail", "arguments": {"session_id": id, "uri": "kotama://0000000000000000/0"}}),
        )
        .expect_err("another module");
        assert_eq!(error.code, -32602);
    }

    /// A file session's `xref_query` walks the file's address space: callers of
    /// a function the file's symbol table names, answered in the live shape.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_session_xref_query_walks_the_file() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let page = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id}}),
        )
        .expect("lists"));
        let rva = page["functions"][0]["rva"]
            .as_str()
            .expect("an rva")
            .trim_start_matches("0x");
        let xrefs = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "xref_query", "arguments": {"session_id": id, "uri": format!("kotama://{module_id}/{rva}"), "kind": "calls"}}),
        )
        .expect("answers"));
        assert!(
            xrefs.get("callers").is_some() && xrefs.get("callees").is_some(),
            "{xrefs}"
        );
        let error = tools_call(
            &registry,
            &json!({"name": "xref_query", "arguments": {"session_id": id, "uri": "kotama://0000000000000000000000000000000000000000000000000000000000000000/0"}}),
        )
        .expect_err("another module");
        assert_eq!(error.code, -32602);
    }

    /// `xref_query` on a file agrees with `func_list` and `func_detail` on the
    /// same file: the first rows the table lists are functions the walk knows
    /// (the live walk, discovering with empty tables, answered "no function"
    /// for most of a file's rows), and the callees of one of them are the call
    /// edges its own page carries.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_sessions_xrefs_agree_with_its_function_table_and_pages() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        // The open and the status both name the module: the one id every static
        // tool wants, learned without a wrong-id error.
        assert_eq!(
            opened["target"]["module_id"],
            module_id.as_str(),
            "{opened}"
        );
        let status = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "session_status", "arguments": {"session_id": id}}),
            )
            .expect("status"),
        );
        assert_eq!(
            status["target"]["module_id"],
            module_id.as_str(),
            "{status}"
        );
        let page = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id}}),
        )
        .expect("lists"));
        // Each walk builds the whole graph (about ten seconds on a test binary),
        // so the sample is small: six rows show agreement, and one of them has
        // callees to compare against its page.
        let rows: Vec<Value> = page["functions"]
            .as_array()
            .expect("rows")
            .iter()
            .take(6)
            .cloned()
            .collect();
        assert!(
            rows.len() >= 4,
            "a test binary has more functions than this"
        );
        // Every listed function is known to the walk: none answers "no function".
        let mut with_callees = None;
        for row in &rows {
            let rva = row["rva"]
                .as_str()
                .expect("an rva")
                .trim_start_matches("0x");
            let xrefs = tool_json_owned(tools_call(
                &registry,
                &json!({"name": "xref_query", "arguments": {"session_id": id, "uri": format!("kotama://{module_id}/{rva}"), "kind": "calls"}}),
            )
            .expect("every listed function is a function to the walk"));
            assert_eq!(xrefs["rva"], row["rva"], "{xrefs}");
            let callees = xrefs["callees"].as_array().expect("callees");
            if with_callees.is_none() && !callees.is_empty() {
                with_callees = Some((rva.to_owned(), callees.clone()));
            }
        }
        // The callees of one function are its page's call edges, target for target,
        // read through every page of the function as the live test does.
        // A function the walk does not know is refused by name, not answered as
        // an empty graph: the module is right, the rva is not a function.
        let error = tools_call(
            &registry,
            &json!({"name": "xref_query", "arguments": {"session_id": id, "uri": format!("kotama://{module_id}/1"), "kind": "calls"}}),
        )
        .expect_err("rva 1 is not a function");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("no function"), "{}", error.message);
        let (rva, callees) = with_callees.expect("some function on the page calls something");
        let mut page_targets: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut arguments =
                json!({"session_id": id, "uri": format!("kotama://{module_id}/{rva}")});
            if let Some(next) = &cursor {
                arguments["cursor"] = json!(next);
            }
            let page = tool_json_owned(
                tools_call(
                    &registry,
                    &json!({"name": "func_detail", "arguments": arguments}),
                )
                .expect("the page"),
            );
            page_targets.extend(
                page["edges"]
                    .as_array()
                    .expect("edges")
                    .iter()
                    .filter(|e| e["kind"] == "call")
                    .map(|e| e["to"].as_str().expect("a target").to_string()),
            );
            match page["page"]["next"].as_str() {
                Some(next) if page["page"]["complete"] == json!(false) => {
                    cursor = Some(next.to_string())
                }
                _ => break,
            }
        }
        page_targets.sort();
        page_targets.dedup();
        let mut xref_targets: Vec<String> = callees
            .iter()
            .filter_map(|c| c["rva"].as_str())
            .map(str::to_owned)
            .collect();
        xref_targets.sort();
        xref_targets.dedup();
        assert!(!page_targets.is_empty(), "{page_targets:?}");
        assert_eq!(
            xref_targets, page_targets,
            "callees vs the page's call edges"
        );
    }

    /// `session_status` reads the module id through the read door, like every
    /// file tool: with the session's file swapped for a FIFO it answers at once
    /// (no module id) instead of blocking the face, and swapped for a symlink
    /// into /proc it does not read it. The reference itself stays answerable.
    #[cfg(target_os = "linux")]
    #[test]
    fn session_status_reads_the_module_id_through_the_door() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"not an image, but a file");
        let path = std::path::PathBuf::from(scratch.path());
        let opened = open_file(&registry, path.to_str().expect("utf-8"));
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        // Not an image: the open answers without a module id, by name.
        assert!(opened["target"].get("module_id").is_none(), "{opened}");
        std::fs::remove_file(&path).expect("unlinks");
        // mkfifo(1) rather than libc: this crate does not take unsafe.
        let ok = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(ok.success());
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = Guard(path.clone());
        let started = std::time::Instant::now();
        let status = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "session_status", "arguments": {"session_id": id}}),
            )
            .expect("status answers without blocking"),
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "blocked on the FIFO"
        );
        assert!(status["target"].get("module_id").is_none(), "{status}");
        assert_eq!(status["session_id"], id.as_str());
    }

    /// A file session's `evidence_get` answers the table rules the file has - a
    /// live image has no symbol table and says `NotFound` for `sym`; the file
    /// names its functions. A rule discovery does not use is refused by name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_session_evidence_get_reads_the_tables() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let entry = module.entry_rva.expect("an entry");
        let evidence_id = format!("kotama://{module_id}/{entry:x}#entry");
        let answer = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "evidence_get", "arguments": {"session_id": id, "evidence_id": evidence_id}}),
        )
        .expect("answers"));
        assert_eq!(answer["rule"], "entry");
        assert!(answer["count"].as_u64().unwrap() >= 1, "{answer}");
        let error = tools_call(
            &registry,
            &json!({"name": "evidence_get", "arguments": {"session_id": id, "evidence_id": format!("kotama://{module_id}/{entry:x}#nota")}}),
        )
        .expect_err("not a rule");
        assert_eq!(error.code, -32602);
    }
    /// Two different files opened through the face get two different ids. The
    /// id is the path's hash; a constant id would make the second file collide
    /// with the first and be refused as "taken by another path" - and nothing
    /// else in the suite would see it, since the collision test hands in its id.
    #[test]
    fn two_different_files_open_under_two_different_ids() {
        let registry = Registry::new();
        let first = Scratch::new(b"one");
        let second = Scratch::new(b"two");
        let a = open_file(&registry, first.path());
        let b = open_file(&registry, second.path());
        assert_ne!(
            a["session_id"], b["session_id"],
            "the id must depend on the path"
        );
        assert_eq!(a["target"]["path"], first.path());
        assert_eq!(b["target"]["path"], second.path());
        assert_eq!(registry.len(), 2);
    }

    /// The same file reached by a symlink or a './' prefix is the same session:
    /// the path is resolved before the id is minted, so reopening through
    /// another spelling answers with the session that is open.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_reopened_through_a_symlink_or_dots_is_the_same_session() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"bytes");
        let path = std::path::PathBuf::from(scratch.path());
        let first = open_file(&registry, scratch.path());
        let dir = path.parent().expect("a dir").to_path_buf();
        let dot = dir.join(".").join(path.file_name().expect("a name"));
        let again = open_file(&registry, dot.to_str().expect("utf-8"));
        assert_eq!(again["session_id"], first["session_id"], "through './'");
        let link = dir.join(format!(
            "{}-link",
            path.file_name().expect("a name").to_str().expect("utf-8")
        ));
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = Guard(link.clone());
        let again = open_file(&registry, link.to_str().expect("utf-8"));
        assert_eq!(
            again["session_id"], first["session_id"],
            "through a symlink"
        );
        assert_eq!(registry.len(), 1, "one session, three spellings");
    }

    /// Every file tool records its read decision: calling one puts an allowed
    /// ReadMemory entry for the session in the registry's audit. Pinned on the
    /// server side so a lookup that skips the door reddens it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_tool_records_its_read_decision_in_the_audit() {
        let registry = Registry::new();
        let me = std::env::current_exe().expect("this binary");
        let path = me.to_str().expect("utf-8");
        let opened = open_file(&registry, path);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        let (module, _) = kotama_cfg::load_module(path).expect("loads");
        let module_id = module.module_id().to_hex();
        let before = registry.audit().len();
        let _ = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "module_overview", "arguments": {"session_id": id, "module_id": module_id}}),
            )
            .expect("answers"),
        );
        let audit = registry.audit();
        assert!(
            audit[before..]
                .iter()
                .any(|d| d.session == id && d.verdict == kotama_registry::Verdict::Allowed),
            "{audit:?}"
        );
    }

    /// The face refuses a relative file target the same way the registry does:
    /// the face has no cwd a caller could reason about.
    #[test]
    fn session_open_refuses_a_relative_file_target() {
        let registry = Registry::new();
        let error = tools_call(
            &registry,
            &json!({"name": "session_open", "arguments": {"kind": "file", "target": "Cargo.toml"}}),
        )
        .expect_err("relative");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("relative"), "{}", error.message);
        assert_eq!(registry.len(), 0);
    }

    /// Two paths can be made to share an id - FNV-1a is linear and 64 bits is
    /// small. Opening the second must then refuse by name, never answer with the
    /// first file's reference: the next slice reads the file, and a wrong
    /// reference is a silent analysis of the wrong file. The id is handed in
    /// here rather than searched for, so the branch is pinned without a hunt.
    #[test]
    fn a_colliding_path_is_refused_not_answered_with_the_other_file() {
        let registry = Registry::new();
        let first = Scratch::new(b"first");
        let second = Scratch::new(b"second");
        let id = "fcollide";
        let opened = open_file_session(&registry, id, first.path(), &json!({})).expect("opens");
        assert_eq!(opened["target"]["path"], first.path());
        let error = open_file_session(&registry, id, second.path(), &json!({}))
            .expect_err("a colliding path is refused");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(error.message.contains("taken by another path"), "{error:?}");
        // The same path is still idempotent, and the first session is untouched.
        let again = open_file_session(&registry, id, first.path(), &json!({})).expect("reopens");
        assert_eq!(again["session_id"], opened["session_id"]);
        assert_eq!(registry.len(), 1);
    }

    /// An id a live session already holds is refused by name too: the two
    /// tables share the id space, and a file never takes a live session's id.
    #[test]
    fn an_id_a_live_session_holds_is_refused() {
        let registry = Registry::new();
        let scratch = Scratch::new(b"x");
        let me = self_pid();
        registry.open_read_only("taken", me).expect("live");
        let error =
            open_file_session(&registry, "taken", scratch.path(), &json!({})).expect_err("refused");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("id taken"), "{error:?}");
    }

    /// A live session's status says its kind too, so the two read alike.

    #[test]
    fn a_live_session_status_names_its_kind() {
        let registry = Registry::new();
        let status = tools_call(
            &registry,
            &json!({"name": "session_status", "arguments": {"session_id": format!("s{}", self_pid())}}),
        )
        .expect_err("not opened yet");
        assert_eq!(status.code, -32602);
        tool_json_owned(tools_call(
            &registry,
            &json!({"name": "session_open", "arguments": {"kind": "pid", "target": self_pid().to_string()}}),
        ).expect("opens"));
        let status = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "session_status", "arguments": {"session_id": format!("s{}", self_pid())}}),
        ).expect("status"));
        assert_eq!(status["target"]["kind"], "pid");
        assert!(status["target"]["pid"].is_u64());
    }

    #[test]
    fn a_call_without_a_name_is_invalid_params() {
        let registry = Registry::new();
        let error = tools_call(&registry, &json!({})).expect_err("no name");
        assert_eq!(error.code, -32602);
    }

    #[test]
    fn an_unknown_tool_is_named_in_the_error() {
        let registry = Registry::new();
        let error = tools_call(&registry, &json!({ "name": "frobnicate" })).expect_err("unknown");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("frobnicate"), "{error:?}");
    }

    /// Every tool the catalog lists but this face does not serve is refused by
    /// name - none of them answers with a result.
    #[test]
    fn every_unwired_tool_is_refused_by_name_not_answered() {
        let registry = Registry::new();
        let wired = [
            "session_open",
            "session_status",
            "live_modules",
            "live_read",
            "module_overview",
            "func_list",
            "func_detail",
            "xref_query",
            "write_plan",
            "write_apply",
            "scan_start",
            "scan_next",
            "snapshot_diff",
            "ptr_scan",
            "live_stacks",
            "live_trace",
            "hook_plan",
            "evidence_get",
            "schema_get",
        ];
        let mut refused = kotama_mcp::tools()
            .iter()
            .filter(|tool| !wired.contains(&tool.name))
            .map(|tool| tool.name)
            .collect::<Vec<_>>();
        refused.sort_unstable();
        // The count is exact, not a floor: a name dropped from this list (and
        // so pushed into refused) has to fail here, or a tool can fall out of
        // the wired list unnoticed. (Empty calls never reach the dispatch's
        // "not served" branch - the shape gate refuses missing required
        // arguments first - so the list and the count are what hold it.)
        // The names are exact, not just the count: `data_query` left the catalog
        // (its kinds are `live_read` and the resource face), so it is no longer a
        // declared-but-unserved tool here.
        let mut expected = ["hook_ctl", "freeze_ctl", "session_close"];
        expected.sort_unstable();
        assert_eq!(
            refused, expected,
            "the unwired set is the catalog minus the wired list"
        );
        for name in refused {
            let error = tools_call(&registry, &json!({ "name": name, "arguments": {} }))
                .expect_err("not served");
            assert_eq!(error.code, -32602, "{name}: {error:?}");
            assert!(error.message.contains(name), "{name}: {error:?}");
        }
        // The other direction - a wired name with no dispatch arm - is held by
        // the wired tool's own test, which calls it for real and would hear
        // "declared but not served" if the arm were gone.
    }

    #[test]
    fn a_session_opens_and_statuses_but_close_is_refused() {
        let registry = Registry::new();
        let opened = tool_json(&tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"));
        let id = opened["session_id"].as_str().expect("an id").to_string();
        assert_eq!(opened["target"]["pid"], json!(self_pid()));
        let status = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_status", "arguments": { "session_id": id } }),
            )
            .expect("status"),
        );
        assert_eq!(status["session_id"], json!(id));
        // `close` is not on this wire: #240 took it off until there is an
        // authentication model, and a different route does not change that.
        let refused = tools_call(
            &registry,
            &json!({ "name": "session_close", "arguments": { "session_id": id } }),
        )
        .expect_err("not on the wire");
        assert_eq!(refused.code, -32602, "{refused:?}");
        assert!(refused.message.contains("session_close"), "{refused:?}");
        // And the session is still there.
        assert!(registry.reference(&id).is_some());
        // A session nobody opened is an error that names it - the refusal of
        // `close` took the only test of this branch with it, so it is pinned here.
        let ghost = tools_call(
            &registry,
            &json!({ "name": "session_status", "arguments": { "session_id": "ghost" } }),
        )
        .expect_err("unknown");
        assert_eq!(ghost.code, -32602, "{ghost:?}");
        assert!(ghost.message.contains("unknown session"), "{ghost:?}");
    }

    /// The result is the protocol's shape, and the block is text: a client that
    /// validates against the schema rejects anything else.
    #[test]
    fn the_result_is_a_text_content_block() {
        let registry = Registry::new();
        let result = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens");
        assert_eq!(result["content"][0]["type"], json!("text"), "{result}");
        assert_eq!(result["isError"], json!(false), "{result}");
        assert_eq!(result["content"].as_array().expect("a list").len(), 1);
    }

    #[test]
    fn a_grant_object_is_not_a_parameter_a_caller_passes() {
        let registry = Registry::new();
        // The shape gate refuses the argument by name: a grant is not something
        // a caller passes (a write session is asked for with `write: true`, and
        // the registry builds the grant). Before the gate this call opened a
        // read-only session and silently dropped the grant; a refusal is louder.
        let error = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": {
            "kind": "pid", "target": self_pid().to_string(),
            "grant": { "capabilities": ["write-memory"] },
        } }),
        )
        .expect_err("a grant is not an argument");
        assert!(error.message.contains("grant"), "{error:?}");
        assert!(registry.is_empty(), "no session was opened");
    }

    /// The grant reported is the one the registry holds, not a constant. A
    /// session registered through the public API with a write capability - the
    /// same shape `session_open(write: true)` builds - must be reported as holding it.
    #[test]
    fn a_wider_session_is_reported_as_what_it_was_granted() {
        use kotama_host::control::Session;
        use kotama_proto::Capability;
        let registry = Registry::new();
        let process = kotama_host::TargetProcess::open(self_pid()).expect("open self");
        registry
            .register(
                "wide",
                Session::read_only(process),
                Grant::read_only().with(Capability::WriteMemory),
            )
            .expect("register");
        let status = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_status", "arguments": { "session_id": "wide" } }),
            )
            .expect("status"),
        );
        let grant = status["grant"].as_array().expect("a list of capabilities");
        assert!(
            grant.contains(&json!("write-memory")),
            "the grant the registry holds, not a constant: {status}"
        );
        // And a read-only one names only the read-only set.
        let process = kotama_host::TargetProcess::open(self_pid()).expect("open self");
        registry
            .register("narrow", Session::read_only(process), Grant::read_only())
            .expect("register");
        let narrow = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_status", "arguments": { "session_id": "narrow" } }),
            )
            .expect("status"),
        );
        assert!(!narrow["grant"]
            .as_array()
            .unwrap()
            .contains(&json!("write-memory")));
    }
    /// `kind: "snapshot"` is refused by name too, and the refusal is a parameter
    /// error: the guard is on everything but pid, not on the one value a test
    /// happened to try.
    #[test]
    fn a_snapshot_target_is_refused_by_name() {
        let registry = Registry::new();
        let error = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "snapshot", "target": self_pid().to_string() } }),
        )
        .expect_err("not served");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(error.message.contains("snapshot"), "{error:?}");
        assert_eq!(registry.len(), 0, "nothing was opened");
    }

    /// Both ways an open can fail are reported, and with the Display form: a dead
    /// pid is the host's error, a second open of a live one is the registry's.
    #[test]
    fn a_dead_pid_and_a_second_open_are_reported() {
        let registry = Registry::new();
        let dead = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": "2147483646" } }),
        )
        .expect_err("no such pid");
        assert_eq!(dead.code, -32602, "{dead:?}");
        assert!(
            dead.message.contains("gone or not permitted"),
            "the two cases folded into one, as the CLI does: {dead:?}"
        );
        // And nothing that would tell a caller which pids exist.
        assert!(
            !dead.message.contains("os error") && !dead.message.contains("Host("),
            "no errno on the wire: {dead:?}"
        );
        let opened = tool_json(&tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"));
        let again = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect_err("already registered");
        assert_eq!(again.code, -32602, "{again:?}");
        assert!(
            again.message.contains("already registered") && !again.message.contains("Register("),
            "the registry's own words, not the enum's Debug: {again:?}"
        );
        let _ = opened;
        assert_eq!(registry.len(), 1, "one session, not two");
    }

    /// The module table the face returns, and **no base**.
    ///
    /// The contract (`crates/mcp/src/catalog.rs` 的 `live_read` 描述与
    /// `AGENTS.md` 的 kotama-mcp 条) is that the server adds the base and an
    /// agent does not: an agent holding one can compute addresses the grant
    /// model did not agree to. So the absence is asserted as hard as the
    /// presence.
    ///
    /// And the content fingerprint *is* here now: module_id, computed from the
    /// mapped image rather than the file on disk (a file replaced after mapping
    /// would change the id while the memory did not). It is the id `live_read`
    /// will take, on Linux; other platforms have no fingerprint reader yet.
    ///
    /// mutate: base-in-the-table (returning `module.base` hands out exactly
    /// what the tool descriptions promise it will not).
    #[test]
    fn the_module_table_carries_no_base() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("reads the table"),
        );
        let modules = table["modules"].as_array().expect("a list");
        // More than one: a table cut to a single row would still look like a
        // table, and nothing downstream would notice.
        assert!(
            modules.len() > 1,
            "a live process maps more than one image: {table}"
        );
        assert!(
            modules
                .iter()
                .any(|module| module["path"].as_str().is_some_and(|p| !p.is_empty())),
            "at least one module has a path: {table}"
        );
        // Only on Linux: the fingerprint reader has no Windows twin (it returns
        // Unsupported, and live_modules then sends no ids at all).
        #[cfg(target_os = "linux")]
        assert!(
            modules.iter().any(|m| m["module_id"].is_string()),
            "a read-only session gets fingerprints for its real images: {table}"
        );
        for module in modules {
            // The whole key set, not just the absence of `base`: the fields this
            // tool does not send are as much of the contract as the ones it does.
            let mut keys: Vec<&str> = module
                .as_object()
                .expect("an object")
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                ["kind", "module_id", "path", "size"],
                "exactly these fields: {module}"
            );
            assert!(
                module.get("base").is_none(),
                "the base must not be on the wire: {module}"
            );
            // The fingerprint is the identity that replaces the base: 64 hex
            // characters, the same shape a kotama:// URI carries.
            // A null id is only ever explained on Linux, where the table is
            // built from a maps view: there it is a bracketed mapping or an
            // image the reader could not fingerprint. Elsewhere the reader is
            // Unsupported and every id is null.
            if let Some(id) = module["module_id"].as_str() {
                assert_eq!(id.len(), 64, "32 bytes in hex: {id}");
                assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "hex: {id}");
            }
            assert!(module["size"].is_number(), "size travels: {module}");
            // Kebab, like the CLI prints and like Capability reads - not the
            // PascalCase ModuleKind keeps inside proto.
            assert!(
                matches!(
                    module["kind"].as_str(),
                    Some("elf" | "wine-pe" | "native-pe")
                ),
                "kind is kebab on this wire: {module}"
            );
        }
    }
    /// A session nobody opened has no table, and the refusal is the registry's.
    #[test]
    fn a_table_for_an_unknown_session_is_refused() {
        let registry = Registry::new();
        let error = tools_call(
            &registry,
            &json!({ "name": "live_modules", "arguments": { "session_id": "ghost" } }),
        )
        .expect_err("no such session");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(error.message.contains("no session by that id"), "{error:?}");
    }

    /// `live_stacks` 回线程栈：一条线程一个条目、帧带 module + rva；
    /// 只读会话按名拒（要 `Trace`），未知会话按名拒。
    #[cfg(target_os = "linux")]
    #[test]
    fn live_stacks_answers_thread_stacks_with_module_and_rva() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(150));
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": child.id().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        // A read-only session (the default) may read the target but not stop
        // it. live_stacks is refused by name, saying Trace.
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_stacks", "arguments": { "session_id": id } }),
        )
        .expect_err("a read-only session cannot stack");
        assert_eq!(refused.code, -32602, "{refused:?}");
        assert!(refused.message.contains("denied (Refused)"), "{refused:?}");
        // Granted Trace through the registry (the face does not hand it out),
        // the same target stacks.
        let pid = i32::try_from(child.id()).expect("pid fits");
        registry
            .register(
                "traced",
                kotama_host::control::Session::read_only(
                    kotama_host::TargetProcess::open(pid).expect("open"),
                ),
                kotama_proto::Grant::read_only().with(kotama_proto::Capability::Trace),
            )
            .expect("register the traced session");
        let report = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_stacks", "arguments": { "session_id": "traced" } }),
            )
            .expect("stacks"),
        );
        let threads = report["threads"].as_array().expect("threads");
        assert!(!threads.is_empty(), "at least one thread: {report}");
        assert_eq!(report["count"].as_u64(), Some(threads.len() as u64));
        // No absolute address on the wire: rip minus the first frame's rva is
        // the module base, which is live_modules' to keep home.
        assert!(
            !threads.iter().any(|thread| thread.get("rip").is_some()),
            "no absolute address on the wire: {report}"
        );
        let mut saw_uri = false;
        for thread in threads {
            let frames = thread["frames"].as_array().expect("frames");
            assert!(!frames.is_empty(), "a thread has frames: {thread}");
            for frame in frames {
                assert!(
                    frame["rva"]
                        .as_str()
                        .is_some_and(|rva| rva.starts_with("0x")),
                    "rva is a hex string: {frame}"
                );
                let module = frame["module"].as_str().expect("module is a path");
                if !module.is_empty() {
                    assert!(
                        frame["uri"]
                            .as_str()
                            .is_some_and(|uri| uri.starts_with("kotama://")),
                        "a frame in a fingerprinted module carries a uri: {frame}"
                    );
                    saw_uri = true;
                }
            }
        }
        assert!(saw_uri, "sleep's own frames carry uris: {report}");
        let error = tools_call(
            &registry,
            &json!({ "name": "live_stacks", "arguments": { "session_id": "ghost" } }),
        )
        .expect_err("no such session");
        assert_eq!(error.code, -32602, "{error:?}");
        // The registry's own words for an unknown id (the scan lane's
        // wording, same as ptr_scan): refused by name, not answered.
        assert!(error.message.contains("denied (Unknown)"), "{error:?}");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 抓不到时 host 的话被折成一句：目标 attach 不了、线程表读不到、找不到主映像
    /// 都是一个答案——调用方分不出目标还在不在。
    ///
    /// mutate: host-words-leak (the host's own message reaches the caller).
    #[cfg(target_os = "linux")]
    #[test]
    fn live_stacks_folds_the_host_error_into_one_phrase() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(150));
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": child.id().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        // The face opens sessions read-only by default and live_stacks needs Trace: widen
        // the registered grant here (the face itself does not hand it out) so
        // the call reaches the host, whose words are what this test folds.
        let reference = registry.reference(&id).expect("the session is registered");
        registry
            .register(
                "traced",
                kotama_host::control::Session::read_only(
                    kotama_host::TargetProcess::open(reference.target.pid())
                        .expect("open the sleeper"),
                ),
                reference
                    .grant
                    .clone()
                    .with(kotama_proto::Capability::Trace),
            )
            .expect("register the traced session");
        let _ = child.kill();
        let _ = child.wait();
        let error = tools_call(
            &registry,
            &json!({ "name": "live_stacks", "arguments": { "session_id": "traced" } }),
        )
        .expect_err("the target is gone");
        assert_eq!(error.code, -32602, "{error:?}");
        assert_eq!(
            error.message, "Invalid params: live_stacks: the capture failed",
            "the host's words do not reach the caller"
        );
    }
    /// `module_overview` answers one module of the session's target as it is
    /// mapped now: container, architecture, entry, its loads, the libraries
    /// it needs and the symbols it imports - read off the program headers,
    /// since the process never maps the section table. The session is the
    /// door, as for `live_read`.
    ///
    /// mutate: M2 (the tool answers without a session) - the refusal is what
    /// catches it.
    #[test]
    fn module_overview_answers_one_module_of_the_session() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let row = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped");
        let module_id = row["module_id"].as_str().expect("it has an id").to_string();
        let overview = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": id, "module_id": module_id } }),
            )
            .expect("answers"),
        );
        assert_eq!(overview["module_id"], module_id.as_str());
        assert_eq!(
            overview["container"], "elf64",
            "the test binary is an ELF64"
        );
        assert_eq!(overview["arch"], "x86_64");
        assert_eq!(overview["bitness"], 64);
        let sections = overview["sections"].as_array().expect("sections");
        assert!(
            sections.iter().any(|s| s["executable"] == true),
            "one section is executable: {sections:?}"
        );
        // A live image has no section table: the sections are the PT_LOADs,
        // named `LOAD`, the same shape the live view builds.
        assert!(
            sections.iter().all(|s| s["name"] == "LOAD"),
            "a live image names its sections by segment: {sections:?}"
        );
        assert!(
            sections
                .iter()
                .all(|s| s["rva"].as_str().is_some_and(|r| r.starts_with("0x"))),
            "an address is a 0x string"
        );
        // Libraries (DT_NEEDED), not symbol-level imports: the dynamic symbol
        // table is reached through the section table, which a live image lacks.
        let needed = overview["needed"].as_array().expect("needed");
        assert!(
            !needed.is_empty(),
            "a dynamically linked test binary names its libraries: {needed:?}"
        );
        assert!(needed
            .iter()
            .all(|n| n.as_str().is_some_and(|l| !l.is_empty())));
        let imports = overview["imports"].as_array().expect("imports");
        assert!(
            !imports.is_empty(),
            "a dynamically linked test binary imports symbols: {imports:?}"
        );
        assert!(imports
            .iter()
            .all(|i| i.as_str().is_some_and(|s| !s.is_empty())));
        assert!(
            overview.get("version").is_none(),
            "no PE version resource on an ELF"
        );
        assert!(overview.get("base").is_none(), "no base on the wire");
        assert!(overview.get("path").is_none(), "no path on the wire");
        // Without a session the tool does not answer; with an unknown one it is refused.
        let error = tools_call(
            &registry,
            &json!({ "name": "module_overview", "arguments": { "module_id": module_id } }),
        )
        .expect_err("needs a session");
        assert!(error.message.contains("session_id"), "{error:?}");
        let error = tools_call(
            &registry,
            &json!({ "name": "module_overview", "arguments": { "session_id": "ghost", "module_id": module_id } }),
        )
        .expect_err("refused");
        assert!(error.message.contains("denied"), "{error:?}");
    }
    /// `func_list` answers the live function table of one module: the rows are
    /// `kotama.functions/1` rows, in rva order, with the evidence the bytes
    /// alone give; the filters narrow, `next` continues, and a missing session
    /// or module is refused by name. Discovery on a test binary takes a few
    /// seconds - it reads every executable load.
    ///
    /// M51 / M54 / M55 are anchored at the handler and the gate; this is the
    /// test that catches them.
    #[cfg(target_os = "linux")]
    #[test]
    fn func_list_answers_the_live_function_table_of_one_module() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let row = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped");
        let module_id = row["module_id"].as_str().expect("it has an id").to_string();
        let call = |arguments: Value| {
            tools_call(
                &registry,
                &json!({ "name": "func_list", "arguments": arguments }),
            )
        };
        let parse = |row: &Value| {
            u64::from_str_radix(
                row["rva"].as_str().expect("hex").trim_start_matches("0x"),
                16,
            )
            .expect("an rva")
        };
        let page =
            tool_json(&call(json!({ "session_id": id, "module_id": module_id })).expect("answers"));
        assert_eq!(page["module_id"], module_id.as_str());
        let rows = page["functions"].as_array().expect("rows").clone();
        assert!(!rows.is_empty(), "the test binary has functions: {page}");
        let rvas: Vec<u64> = rows.iter().map(parse).collect();
        assert!(
            rvas.windows(2).all(|pair| pair[0] < pair[1]),
            "rows are in rva order: {rvas:?}"
        );
        assert!(rows.iter().all(|row| {
            row.get("name").is_some()
                && row.get("size").is_some()
                && row.get("size_inferred").is_some()
                && row["evidence"].is_array()
        }));
        assert_eq!(page["count"].as_u64().expect("count") as usize, rows.len());
        // A full page is 256 rows, and the next page really continues after it.
        assert_eq!(
            rows.len(),
            256,
            "the first page of the test binary is full: {}",
            rows.len()
        );
        let next = page["next"]
            .as_str()
            .expect("a full page hands back a cursor");
        let second = tool_json(
            &call(json!({ "session_id": id, "module_id": module_id, "next": next }))
                .expect("answers"),
        );
        let second_rows = second["functions"].as_array().expect("rows");
        assert!(!second_rows.is_empty(), "there is a second page: {second}");
        assert_eq!(
            second["module_id"],
            module_id.as_str(),
            "the next page names the module too"
        );
        let first_rva = parse(&second_rows[0]);
        assert!(
            first_rva > rvas[rvas.len() - 1],
            "the cursor is exclusive: {first_rva:x} > {:x}",
            rvas[rvas.len() - 1]
        );
        // name_contains is refused by name: a live image has no symbol names.
        let refused =
            call(json!({ "session_id": id, "module_id": module_id, "name_contains": "main" }))
                .expect_err("no names on a live image");
        assert!(
            refused.message.contains("no symbol names"),
            "{}",
            refused.message
        );
        // The shape gate, through the face: a wrong-typed optional argument is
        // refused, not taken as absent; so are an unknown key, a short range and
        // a non-integer item in it.
        let cases: Vec<(Value, &str)> = vec![
            (
                json!({ "session_id": id, "module_id": module_id, "evidence": ["entry"] }),
                "evidence is a string",
            ),
            (
                json!({ "session_id": id, "module_id": module_id, "next": 4096 }),
                "next is a string",
            ),
            (
                json!({ "session_id": id, "module_id": module_id, "no_such_arg": 1 }),
                "not an argument",
            ),
            (
                json!({ "session_id": id, "module_id": module_id, "addr_range": [rvas[0]] }),
                "at least 2 items",
            ),
            (
                json!({ "session_id": id, "module_id": module_id, "addr_range": [1, "x"] }),
                "is a integer",
            ),
        ];
        for (arguments, expected) in cases {
            let refused = call(arguments).expect_err("the shape gate refused it");
            assert!(refused.message.contains(expected), "{}", refused.message);
        }
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": 0, "len": 0 } }),
        )
        .expect_err("len below the minimum");
        assert!(
            refused.message.contains("at least 1"),
            "{}",
            refused.message
        );
        // The evidence filter narrows to rows that carry it; an unknown kind gives none.
        let evidence = rows[0]["evidence"][0]
            .as_str()
            .expect("a short name")
            .to_string();
        let narrowed = tool_json(
            &call(json!({ "session_id": id, "module_id": module_id, "evidence": evidence }))
                .expect("answers"),
        );
        let narrowed = narrowed["functions"].as_array().expect("rows");
        assert!(narrowed.iter().all(|row| row["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .any(|e| e == &json!(evidence))));
        let none = tool_json(
            &call(json!({ "session_id": id, "module_id": module_id, "evidence": "no-such-kind" }))
                .expect("answers"),
        );
        assert_eq!(none["count"], 0, "an unknown kind matches nothing");
        // An address range keeps only the rows inside it.
        let (low, high) = (rvas[0], rvas[rvas.len() - 1]);
        let ranged = tool_json(
            &call(json!({ "session_id": id, "module_id": module_id, "addr_range": [low, high] }))
                .expect("answers"),
        );
        let ranged = ranged["functions"].as_array().expect("rows");
        assert!(ranged.iter().all(|row| {
            let rva = parse(row);
            rva >= low && rva < high
        }));
        // Refusals, by name.
        let refused = call(json!({ "module_id": module_id })).expect_err("no session");
        assert!(
            refused.message.contains("session_id"),
            "{}",
            refused.message
        );
        let refused =
            call(json!({ "session_id": id, "module_id": "0".repeat(64) })).expect_err("no module");
        assert!(refused.message.contains("no module"), "{}", refused.message);
        let refused =
            call(json!({ "session_id": "ghost", "module_id": module_id })).expect_err("no session");
        assert!(refused.message.contains("denied"), "{}", refused.message);
    }

    /// `func_detail` answers one live function as `kotama.cfg/1` plus its
    /// pseudo-C: the uri is the one `func_list` gave, the page is the first
    /// page of the CFG with its edges and bounds, and `cursor` pages it. A
    /// malformed uri, a missing session or a module the target does not map is
    /// refused by name.
    ///
    /// M71 (a malformed uri answered with the first function), M73 (the live
    /// base on the wire) and M74 (a malformed cursor taken as the first page) are
    /// anchored at the handler and the projection, M72 (the page built off
    /// nothing) at the cfg door; this is the test that catches them.
    #[cfg(target_os = "linux")]
    #[test]
    fn func_detail_answers_one_live_function_as_a_cfg_page() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let row = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped");
        let module_id = row["module_id"].as_str().expect("an id").to_string();
        // Pick a function that has more than one block: the lowest-rva entry is
        // often a one-block PLT stub, which pages trivially.
        let list = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "func_list", "arguments": { "session_id": id, "module_id": module_id, "evidence": "call" } }),
            )
            .expect("lists"),
        );
        let rows = list["functions"].as_array().expect("rows");
        let rva = rows[rows.len() / 2]["rva"]
            .as_str()
            .expect("hex")
            .to_string();
        let uri = format!("kotama://{module_id}/{}", rva.trim_start_matches("0x"));
        let call = |arguments: Value| {
            tools_call(
                &registry,
                &json!({ "name": "func_detail", "arguments": arguments }),
            )
        };
        let page = tool_json(&call(json!({ "session_id": id, "uri": uri })).expect("answers"));
        assert_eq!(page["schema"], "kotama.cfg/1");
        assert_eq!(page["module"]["id"], module_id.as_str());
        assert!(
            page["module"].get("base").is_none(),
            "no base on the wire: {}",
            page["module"]
        );
        assert_eq!(
            page["function"]["rva"],
            rva.as_str(),
            "the function asked for"
        );
        assert!(page["function"]["evidence"].is_array());
        assert!(page["function"]["bounds"]["trust"].is_string());
        // The body bound is the next discovered function's start - the live
        // rule; the file path uses section_at for the same "where does this
        // function end" question.
        let rva_num = u64::from_str_radix(rva.trim_start_matches("0x"), 16).expect("an rva");
        // `func_list` pages at 256 rows; ask past the chosen rva instead of
        // assuming the whole table fits on one page (it does not once the
        // module grows past it).
        let after = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "func_list", "arguments": { "session_id": id, "module_id": module_id, "next": rva } }),
            )
            .expect("lists"),
        );
        let bound = after["functions"]
            .as_array()
            .expect("rows")
            .first()
            .and_then(|row| {
                u64::from_str_radix(row["rva"].as_str()?.trim_start_matches("0x"), 16).ok()
            })
            .expect("a later function");
        let limit = u64::from_str_radix(
            page["function"]["bounds"]["limit"]
                .as_str()
                .expect("hex")
                .trim_start_matches("0x"),
            16,
        )
        .expect("an rva");
        assert_eq!(
            limit, bound,
            "the body bound is the next discovered function"
        );
        assert_eq!(
            page["function"]["covered"].as_u64().expect("a size"),
            bound - rva_num,
            "covered = limit - rva"
        );
        assert!(
            page["nodes"].is_array() && !page["nodes"].as_array().unwrap().is_empty(),
            "a CFG page has blocks: {page}"
        );
        assert!(page["page"]["blocks_total"].as_u64().unwrap() >= 1);
        assert!(
            page["pseudo"].as_str().is_some_and(|text| !text.is_empty()),
            "pseudo-C is there"
        );
        // Every edge whose source is on this page is on the page.
        let ids: Vec<&str> = page["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        assert!(page["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| ids.contains(&e["from"].as_str().unwrap())));
        // The cursor pages: with page_size 1 the first page holds one block and
        // hands back a cursor; the next page starts there.
        let first = tool_json(
            &call(json!({ "session_id": id, "uri": uri, "page_size": 1 })).expect("answers"),
        );
        assert_eq!(first["nodes"].as_array().unwrap().len(), 1);
        if let Some(next) = first["page"]["next"].as_str() {
            assert_eq!(first["page"]["complete"], json!(false));
            let second = tool_json(
                &call(json!({ "session_id": id, "uri": uri, "page_size": 1, "cursor": next }))
                    .expect("answers"),
            );
            assert_eq!(
                second["nodes"][0]["id"].as_str().unwrap(),
                next,
                "the next page starts at the cursor"
            );
        }
        // Refusals, by name.
        let refused = call(json!({ "session_id": id, "uri": "kotama://nope/1" }))
            .expect_err("a malformed uri");
        assert!(refused.message.contains("kotama://"), "{}", refused.message);
        let refused = call(json!({ "uri": uri })).expect_err("no session");
        assert!(
            refused.message.contains("session_id"),
            "{}",
            refused.message
        );
        let ghost = format!("kotama://{}/1", "0".repeat(64));
        let refused = call(json!({ "session_id": id, "uri": ghost })).expect_err("no module");
        assert!(refused.message.contains("no module"), "{}", refused.message);
        let refused = call(json!({ "session_id": id, "uri": uri, "page_size": 0 }))
            .expect_err("page_size under the minimum");
        assert!(
            refused.message.contains("at least 1"),
            "{}",
            refused.message
        );
        // A malformed cursor is refused by name, not taken as the first page.
        // (The shape gate checks the type; a bad hex string is still a string.)
        for bad in ["zzz", "", "0x", "0X1640", "+10", "1A", " 10"] {
            let refused = call(json!({ "session_id": id, "uri": uri, "cursor": bad }))
                .expect_err("a malformed cursor");
            assert!(
                refused.message.contains("cursor is an rva"),
                "{bad:?}: {}",
                refused.message
            );
        }
    }

    /// `xref_query` answers one live function's call cross-references off the
    /// image: `callees` agrees with the `call` edges of the same function's
    /// `func_detail` page, every `callers` entry names a discovered function,
    /// and a kind with no live reading is refused by name - not answered empty.
    ///
    /// M80 (a kind with no live reading is answered with empty lists) and M81
    /// (the xrefs are built off nothing) are anchored at the handler and the
    /// cfg door; this is the test that catches them.
    #[cfg(target_os = "linux")]
    #[test]
    fn xref_query_answers_the_live_call_graph_of_one_function() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let row = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped");
        let module_id = row["module_id"].as_str().expect("an id").to_string();
        let list = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "func_list", "arguments": { "session_id": id, "module_id": module_id, "evidence": "call" } }),
            )
            .expect("lists"),
        );
        let rows = list["functions"].as_array().expect("rows");
        let call = |arguments: Value| {
            tools_call(
                &registry,
                &json!({ "name": "xref_query", "arguments": arguments }),
            )
        };
        // The call-evidence list is mostly PLT targets (calls through the PLT
        // are indirect edges), so a picked one may have neither callers nor a
        // named callee. Try a few around the middle until one has an edge to
        // look at.
        let mid = rows.len() / 2;
        let mut picked = None;
        for offset in 0..3 {
            let candidate_rva = rows[(mid + offset) % rows.len()]["rva"]
                .as_str()
                .expect("hex")
                .to_string();
            let candidate_uri = format!(
                "kotama://{module_id}/{}",
                candidate_rva.trim_start_matches("0x")
            );
            let got = tool_json(
                &call(json!({ "session_id": id, "kind": "calls", "uri": candidate_uri }))
                    .expect("answers"),
            );
            let has_edge = !got["callers"].as_array().unwrap().is_empty()
                || got["callees"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["uri"].is_string());
            if has_edge {
                picked = Some((candidate_rva, candidate_uri, got));
                break;
            }
        }
        let Some((rva, uri, xrefs)) = picked else {
            panic!("three picks around the middle all had no edge");
        };
        assert_eq!(xrefs["kind"], "calls");
        assert_eq!(xrefs["module_id"], module_id.as_str());
        assert_eq!(xrefs["uri"], uri.as_str());
        assert!(xrefs["callers"].is_array());
        assert!(xrefs["callees"].is_array());
        assert!(xrefs.get("base").is_none(), "no base on the wire");
        // The picked function is a call target, which does not mean a Call edge
        // lands on its entry: calls through the PLT are indirect edges. Its
        // caller list may be empty; the inbound edge is checked below, on one of
        // its own callees - that edge is a Call by construction.
        let callers = xrefs["callers"].as_array().unwrap();
        // Every caller names a discovered function of this module, its rva is
        // that function's own entry (matching a callee's target), and insn is
        // where the call is.
        for caller in callers {
            let name = caller["uri"].as_str().expect("uri");
            let rva_hex = caller["rva"].as_str().expect("rva");
            assert!(
                name.starts_with(&format!("kotama://{module_id}/")),
                "{caller}"
            );
            assert!(
                name.ends_with(&format!("/{}", rva_hex.trim_start_matches("0x"))),
                "a caller's rva is its own entry: {caller}"
            );
            assert!(caller["insn"].as_str().is_some_and(|s| s.starts_with("0x")));
            // `external` is the edge's own flag (the target lies outside the
            // function whose blocks the edge starts in), the same meaning the
            // cfg page's edges carry - not "is not a discovered function".
            assert!(caller["external"].is_boolean(), "{caller}");
            assert!(
                caller["via"].as_str().is_some_and(|v| !v.is_empty()),
                "{caller}"
            );
        }
        for callee in xrefs["callees"].as_array().unwrap() {
            assert!(callee["external"].is_boolean(), "{callee}");
            assert!(
                callee["via"].as_str().is_some_and(|v| !v.is_empty()),
                "{callee}"
            );
            // `uri: null` marks a target that is not a discovered function; the
            // address is still given. A named target is this module's.
            if callee["uri"].is_null() {
                assert!(callee["rva"].as_str().is_some_and(|s| s.starts_with("0x")));
            } else {
                assert!(callee["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("kotama://{module_id}/")));
            }
        }
        // Both lists are strictly ascending by (rva, insn) and de-duplicated.
        for list in [&xrefs["callers"], &xrefs["callees"]] {
            let mut prev: Option<(u64, u64)> = None;
            for row in list.as_array().unwrap() {
                let rva =
                    u64::from_str_radix(row["rva"].as_str().unwrap().trim_start_matches("0x"), 16)
                        .unwrap();
                let insn =
                    u64::from_str_radix(row["insn"].as_str().unwrap().trim_start_matches("0x"), 16)
                        .unwrap();
                if let Some(p) = prev {
                    assert!(
                        p < (rva, insn),
                        "strictly ascending by (rva, insn): {p:?} then {:?}",
                        (rva, insn)
                    );
                }
                prev = Some((rva, insn));
            }
        }
        // A self-call is both an outbound and an inbound edge.
        if xrefs["callees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rva"] == rva.as_str())
        {
            assert!(
                callers
                    .iter()
                    .any(|c| c["uri"] == uri.as_str() && c["rva"] == rva.as_str()),
                "a self-call is in callers too: {xrefs}"
            );
        }
        // The callees are the function's call edges: the same set, by target,
        // as the func_detail page of the same uri reports. Both sides cut their
        // graph at the same body width (`live_body_limit`), so the page's call
        // edges and these callees are the same edge set. Pages are walked to
        // the end - a function can have more blocks than one page holds.
        let mut page_targets: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut arguments = json!({ "session_id": id, "uri": uri, "page_size": 1024 });
            if let Some(c) = &cursor {
                arguments["cursor"] = json!(c);
            }
            let page = tool_json(
                &tools_call(
                    &registry,
                    &json!({ "name": "func_detail", "arguments": arguments }),
                )
                .expect("page"),
            );
            page_targets.extend(
                page["edges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|e| e["kind"] == "call")
                    .map(|e| e["to"].as_str().unwrap().to_string()),
            );
            match page["page"]["next"].as_str() {
                Some(next) if page["page"]["complete"] == json!(false) => {
                    cursor = Some(next.to_string());
                }
                _ => break,
            }
        }
        page_targets.sort();
        page_targets.dedup();
        let mut xref_targets: Vec<String> = xrefs["callees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["rva"].as_str().unwrap().to_string())
            .collect();
        xref_targets.sort();
        xref_targets.dedup();
        assert_eq!(
            xref_targets, page_targets,
            "callees == the page's call edges by target"
        );
        // An inbound edge is what makes the graph a graph. Ask for the callers
        // of a callee that is a known function - the picked function must be
        // among them, by its own uri and entry - or, if the picked function has
        // no named callee, look at the callees of one of its callers.
        let callee_uri = xrefs["callees"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["uri"].as_str())
            .next()
            .map(str::to_string);
        if let Some(callee_uri) = callee_uri {
            let back = tool_json(
                &call(json!({ "session_id": id, "kind": "calls", "uri": callee_uri }))
                    .expect("answers"),
            );
            let back_callers = back["callers"].as_array().expect("callers");
            assert!(
                back_callers
                    .iter()
                    .any(|c| c["uri"] == uri.as_str() && c["rva"] == rva.as_str()),
                "a callee's callers hold the picked function, by uri and entry: {back}"
            );
            for caller in back_callers {
                let name = caller["uri"].as_str().expect("uri");
                let rva_hex = caller["rva"].as_str().expect("rva");
                assert!(
                    name.ends_with(&format!("/{}", rva_hex.trim_start_matches("0x"))),
                    "{caller}"
                );
            }
        } else {
            let caller_uri = callers
                .iter()
                .filter_map(|c| c["uri"].as_str())
                .next()
                .expect("the picked function has a caller (it was picked for its edge)")
                .to_string();
            let back = tool_json(
                &call(json!({ "session_id": id, "kind": "calls", "uri": caller_uri }))
                    .expect("answers"),
            );
            assert!(
                back["callees"]
                    .as_array()
                    .expect("callees")
                    .iter()
                    .any(|c| c["uri"] == uri.as_str() && c["rva"] == rva.as_str()),
                "a caller's callees hold the picked function, by uri and entry: {back}"
            );
        }
        // Kinds with no live reading are refused by name, not answered empty.
        for kind in ["strings", "fields", "vtables"] {
            let refused = call(json!({ "session_id": id, "kind": kind, "uri": uri }))
                .expect_err("no live reading");
            assert!(
                refused.message.contains("no live reading"),
                "{kind}: {}",
                refused.message
            );
        }
        // A module_id alone names no function.
        let refused = call(json!({ "session_id": id, "kind": "calls" })).expect_err("no uri");
        assert!(refused.message.contains("uri"), "{}", refused.message);
        let refused = call(json!({ "kind": "calls", "uri": uri })).expect_err("no session");
        assert!(
            refused.message.contains("session_id"),
            "{}",
            refused.message
        );
        let ghost = format!("kotama://{}/1", "0".repeat(64));
        let refused = call(json!({ "session_id": id, "kind": "calls", "uri": ghost }))
            .expect_err("no module");
        assert!(refused.message.contains("no module"), "{}", refused.message);
    }

    /// `write_plan` answers a plan (the old bytes, the new bytes, the risks) and
    /// writes nothing; `write_apply` needs `WriteMemory` - a read-only session
    /// is refused by name.
    ///
    /// M92 (the plan answers the new bytes as the old ones) is anchored at the
    /// handler; this is the test that catches it.
    #[cfg(target_os = "linux")]
    #[test]
    fn write_plan_answers_a_plan_and_write_apply_needs_the_capability() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped")["module_id"]
            .as_str()
            .expect("an id")
            .to_string();
        let overview = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": id, "module_id": module_id } }),
            )
            .expect("overview"),
        );
        let entry = overview["entry_rva"]
            .as_str()
            .expect("an entry rva")
            .to_string();
        let rva_hex = entry.trim_start_matches("0x");
        let uri = format!("kotama://{module_id}/{rva_hex}");
        let read = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": u64::from_str_radix(rva_hex, 16).unwrap(), "len": 4 } }),
            )
            .expect("reads"),
        );
        let old_hex = read["bytes"].as_str().expect("hex").to_string();
        // Plan a two-byte NOP at the entry: nothing is written.
        let plan = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": uri, "bytes_hex": "9090" } }),
            )
            .expect("plans"),
        );
        assert_eq!(plan["module_id"], module_id.as_str());
        assert_eq!(plan["uri"], uri.as_str());
        assert_eq!(plan["rva"], entry.as_str());
        assert_eq!(plan["length"], json!(2));
        assert_eq!(plan["new_hex"], json!("9090"));
        assert!(
            plan["old_hex"]
                .as_str()
                .is_some_and(|old| old_hex.starts_with(old)),
            "the plan reads the bytes that are there: {old_hex} vs {}",
            plan["old_hex"]
        );
        assert!(
            plan["risks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "executable-load"),
            "planning over the entry flags the executable load: {plan}"
        );
        assert!(plan["plan_id"]
            .as_str()
            .is_some_and(|p| p.starts_with("plan-")));
        assert!(plan.get("base").is_none(), "no base on the wire");
        // Planning wrote nothing: the bytes at the entry are still the old ones.
        let again = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": u64::from_str_radix(rva_hex, 16).unwrap(), "len": 4 } }),
            )
            .expect("reads"),
        );
        assert_eq!(again["bytes"], json!(old_hex), "write_plan does not write");
        // A read-only session cannot apply its own plan: the door is WriteMemory.
        let plan_id = plan["plan_id"].as_str().expect("a plan id");
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_apply", "arguments": { "session_id": id, "plan_id": plan_id } }),
        )
        .expect_err("a read-only session cannot apply");
        assert!(refused.message.contains("denied"), "{}", refused.message);
        // The plan is bound to the session that made it: another session asking
        // for it is answered as unknown, whatever its own grant.
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_apply", "arguments": { "session_id": "s-other", "plan_id": plan_id } }),
        )
        .expect_err("another session's plan");
        assert!(
            refused.message.contains("no plan has that id"),
            "{}",
            refused.message
        );
        // Both arguments are named when missing.
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_apply", "arguments": { "plan_id": plan_id } }),
        )
        .expect_err("no session");
        assert!(
            refused.message.contains("session_id"),
            "{}",
            refused.message
        );
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_apply", "arguments": { "session_id": id } }),
        )
        .expect_err("no plan id");
        assert!(refused.message.contains("plan_id"), "{}", refused.message);
        // The hex string is checked by the same parser scan_start uses: an odd
        // digit count is refused rather than silently read as a shifted byte,
        // and the ceiling is enforced before a byte is decoded.
        for bad in ["909", "zz"] {
            let refused = tools_call(
                &registry,
                &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": uri, "bytes_hex": bad } }),
            )
            .expect_err("a malformed hex string");
            assert!(
                refused.message.contains("write_plan: bytes_hex"),
                "{bad:?}: {}",
                refused.message
            );
        }
        // Exactly at the ceiling is a plan; one byte more is refused by name,
        // with the number in the message - the boundary is the registry's own.
        let at_ceiling = "00".repeat(kotama_registry::MAX_PLAN_BYTES);
        let full_plan = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": uri, "bytes_hex": at_ceiling } }),
            )
            .expect("a plan at the ceiling"),
        );
        assert_eq!(full_plan["length"], json!(kotama_registry::MAX_PLAN_BYTES));
        let huge = "00".repeat(kotama_registry::MAX_PLAN_BYTES + 1);
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": uri, "bytes_hex": huge } }),
        )
        .expect_err("over the ceiling");
        assert_eq!(
            refused.message,
            format!(
                "Invalid params: write_plan: bytes_hex is at most {} bytes",
                kotama_registry::MAX_PLAN_BYTES
            )
        );
        let with_prefix = tool_json(&tools_call(
            &registry,
            &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": uri, "bytes_hex": "0x9090" } }),
        )
        .expect("plans"));
        assert_eq!(with_prefix["new_hex"], json!("9090"));
    }

    /// `live_trace` is gated on `Trace` (a read-only session is refused by
    /// name, not answered zero), and a session that holds it gets the hits at
    /// the rva it asked for - no absolute address on the wire.
    ///
    /// M100 (trace gated on ReadMemory) is anchored at the registry door; this
    /// is the test that catches it.
    #[cfg(target_os = "linux")]
    #[test]
    fn live_trace_needs_trace_and_answers_hits_at_the_rva() {
        let registry = Registry::new();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = i32::try_from(child.id()).expect("pid fits");
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Granted Trace through the registry (the face does not hand it out):
        // open read-only, then re-register the same handle with the wider grant.
        registry.open_read_only("ro", pid).expect("opens");
        let reference = registry.reference("ro").expect("registered");
        let process = kotama_host::TargetProcess::open(reference.target.pid()).expect("open");
        registry
            .register(
                "tr",
                kotama_host::control::Session::read_only(process),
                kotama_proto::Grant::read_only().with(kotama_proto::Capability::Trace),
            )
            .expect("registers");
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": "tr" } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| m["path"].as_str().is_some_and(|p| p.ends_with("sleep")))
            .expect("sleep is mapped")["module_id"]
            .as_str()
            .expect("an id")
            .to_string();
        let overview = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": "tr", "module_id": module_id } }),
            )
            .expect("overview"),
        );
        let entry = overview["entry_rva"]
            .as_str()
            .expect("an entry")
            .to_string();
        let uri = format!("kotama://{module_id}/{}", entry.trim_start_matches("0x"));
        // A read-only session is refused by name: stopping a thread is not reading it.
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_trace", "arguments": { "session_id": "ro", "uri": uri, "duration_ms": 50 } }),
        )
        .expect_err("a read-only session cannot trace");
        assert!(refused.message.contains("denied"), "{}", refused.message);
        // The boundary is enforced at the door: the shape gate reads the
        // catalogue's minimum/maximum before the handler is reached.
        for (bad, word) in [(0u64, "at least 1"), (60001, "at most 60000")] {
            let refused = tools_call(
                &registry,
                &json!({ "name": "live_trace", "arguments": { "session_id": "tr", "uri": uri, "duration_ms": bad } }),
            )
            .expect_err("out of range");
            assert!(refused.message.contains(word), "{bad}: {}", refused.message);
        }
        // A session with Trace gets the shape back at the rva asked for. The
        // target's entry ran before the breakpoint went in, so zero hits is the
        // honest count here; the positive count is the host e2e's to pin.
        let traced = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_trace", "arguments": { "session_id": "tr", "uri": uri, "duration_ms": 50 } }),
            )
            .expect("traces"),
        );
        assert_eq!(traced["module_id"], module_id.as_str());
        assert_eq!(traced["uri"], uri.as_str());
        assert_eq!(traced["rva"], entry.as_str());
        assert_eq!(traced["hits"], json!(0), "{traced}");
        assert_eq!(traced["duration_ms"], json!(50));
        assert!(traced.get("base").is_none(), "no base on the wire");
        assert!(
            traced.get("address").is_none(),
            "no absolute address on the wire"
        );
        // A malformed uri and a missing session are refused by name.
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_trace", "arguments": { "session_id": "tr", "uri": "nope", "duration_ms": 50 } }),
        )
        .expect_err("a malformed uri");
        assert!(refused.message.contains("uri"), "{}", refused.message);
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_trace", "arguments": { "uri": uri, "duration_ms": 50 } }),
        )
        .expect_err("no session");
        assert!(
            refused.message.contains("session_id"),
            "{}",
            refused.message
        );
        // A multi-threaded target is refused by name, and the name reaches the
        // wire: the test harness itself is multi-threaded, so tracing this
        // process answers with the thread count - not "the trace failed", and
        // not zero hits.
        let process = kotama_host::TargetProcess::open(self_pid()).expect("open self");
        registry
            .register(
                "self",
                kotama_host::control::Session::read_only(process),
                kotama_proto::Grant::read_only().with(kotama_proto::Capability::Trace),
            )
            .expect("registers");
        let self_id = registry
            .module_fingerprints("self")
            .expect("fingerprints")
            .into_iter()
            .find(|(path, _)| path.contains("kotama_server"))
            .map(|(_, id)| id)
            .expect("the test binary is mapped");
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_trace", "arguments": { "session_id": "self", "uri": format!("kotama://{self_id}/1000"), "duration_ms": 20 } }),
        )
        .expect_err("a multi-threaded target is refused by name");
        assert!(
            refused.message.contains("main thread only") && refused.message.contains("threads"),
            "{}",
            refused.message
        );
        assert!(
            !refused.message.contains("trace failed"),
            "the refusal must not be folded: {}",
            refused.message
        );
        // A breakpoint goes into executable code only: the ELF header (rva 0) is
        // data, and the single-threaded sleeper is refused there by name too -
        // the thread guard runs first, so this is the sleeper, not the harness.
        let refused = tools_call(
            &registry,
            &json!({ "name": "live_trace", "arguments": { "session_id": "tr", "uri": format!("kotama://{module_id}/0"), "duration_ms": 20 } }),
        )
        .expect_err("a data page is refused by name");
        assert!(
            refused.message.contains("executable code only"),
            "{}",
            refused.message
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    /// `live_read` 以 module_id 定位、以 RVA 读；面拿不到 base。ELF 头是现成的
    /// 已知量：任何 ELF 模块的 rva 0..4 都是 `\x7fELF`。
    ///
    /// mutate: rva-ignored (reading from base regardless of rva gives the header at
    /// any rva, and the second read below would also say ELF).
    #[cfg(target_os = "linux")]
    #[test]
    fn live_read_returns_the_bytes_at_the_rva() {
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped (self is the target)")["module_id"]
            .as_str()
            .expect("it has an id")
            .to_string();
        let header = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": 0, "len": 4 } }),
        )
        .expect("reads"),
    );
        assert_eq!(header["bytes"], "7f454c46", "the ELF magic at rva 0");
        assert_eq!(header["rva"], 0);
        // The catalogue promises the digest; these four bytes have a known one.
        assert_eq!(
            header["sha256"],
            "3bdbb4fe8397cd2b842430b39ccff01a8663c751945ef5e9a09e267fb8b1d359"
        );
        assert!(header.get("base").is_none(), "no base on the wire");
        // Off the header: rva 4 is the class byte, not the magic.
        let second = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": 4, "len": 1 } }),
        )
        .expect("reads"),
    );
        assert_eq!(second["bytes"], "02", "64-bit ELF class at rva 4");
    }

    /// 越界与未知模块都被拒，且不泄露 base。
    #[cfg(target_os = "linux")]
    #[test]
    fn live_read_refuses_what_leaves_the_module() {
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let unknown = tools_call(
        &registry,
        &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": "0".repeat(64), "rva": 0, "len": 4 } }),
    )
    .expect_err("an id that maps nothing");
        assert!(
            format!("{unknown:?}").contains("no module has that id"),
            "{unknown:?}"
        );
        let too_long = tools_call(
        &registry,
        &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": "0".repeat(64), "rva": 0, "len": 65537 } }),
    )
    .expect_err("over the catalogue ceiling");
        assert!(
            format!("{too_long:?}").contains("at most 65536"),
            "{too_long:?}"
        );
    }

    /// `scan_start` 经 tools/call：命中是 `0x%x` 字符串，count 与 truncated 同来。
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_start_returns_hits_as_hex_strings() {
        let _serial = self_memory();
        let sentinel = Box::new(0x0123_4567_89ab_cdef_u64);
        let address = std::ptr::from_ref(&*sentinel) as u64;
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let result = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": id,
                "kind": "u64",
                "value": 0x0123_4567_89ab_cdef_u64,
            } }),
            )
            .expect("scans"),
        );
        let hits = result["hits"].as_array().expect("hits");
        assert!(
            hits.iter()
                .any(|h| h.as_str() == Some(&format!("0x{address:x}"))),
            "the sentinel at 0x{address:x} is a hit: {result}"
        );
        assert_eq!(result["count"].as_u64(), Some(hits.len() as u64));
        // The page count rides beside the fuse flag: pages the scan could not read are
        // an incomplete-candidate fact of their own.
        assert!(
            result["unreadable_pages"].as_u64().is_some(),
            "unreadable_pages is on the wire: {result}"
        );
        // A distinctive value does not hit the fuse: truncated is a fact, not a
        // constant.
        assert_eq!(
            result["truncated"], false,
            "no fuse on a few hits: {result}"
        );
        // bytes is a hex string; a sentinel pattern is found the same way.
        let blob = Box::new([0xde_u8, 0xad, 0xbe, 0xef]);
        let blob_address = std::ptr::from_ref(&*blob) as u64;
        let bytes = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": id,
                "kind": "bytes",
                "value": "0xdeadbeef",
            } }),
            )
            .expect("scans bytes"),
        );
        assert!(
            bytes["hits"]
                .as_array()
                .expect("hits")
                .iter()
                .any(|h| h.as_str() == Some(&format!("0x{blob_address:x}"))),
            "the sentinel blob is a hit: {bytes}"
        );
        // An odd or empty hex string is refused before any scan runs, and so is
        // one byte over the 64-byte pattern ceiling; exactly 64 is accepted.
        for bad_value in ["abc", "", "zz", "00+a", &"ab".repeat(65)] {
            let bad = tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": id, "kind": "bytes", "value": bad_value,
            } }),
            )
            .expect_err("bad bytes");
            assert!(format!("{bad:?}").contains("scan_start: bytes"), "{bad:?}");
        }
        let at_ceiling = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": id, "kind": "bytes", "value": "ab".repeat(64),
            } }),
            )
            .expect("a 64-byte pattern scans"),
        );
        assert!(
            at_ceiling["count"].is_u64(),
            "answered a scan: {at_ceiling}"
        );
        // A session that does not exist is refused by the door, not answered.
        let ghost = tools_call(
            &registry,
            &json!({ "name": "scan_start", "arguments": {
            "session_id": "ghost", "kind": "u64", "value": 1,
        } }),
        )
        .expect_err("ghost session");
        assert!(
            format!("{ghost:?}").contains("scan_start: denied"),
            "{ghost:?}"
        );
        drop(blob);
        // A bad kind is refused by name.
        let bad = tools_call(
        &registry,
        &json!({ "name": "scan_start", "arguments": { "session_id": id, "kind": "i16", "value": 1 } }),
    )
    .expect_err("unknown kind");
        assert!(format!("{bad:?}").contains("kind is one of"), "{bad:?}");
        drop(sentinel);
    }

    /// `u64` 字符串：十进制与 `0x` hex 分得开，`+` 不收。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_u64_string_is_decimal_or_0x_hex() {
        let _serial = self_memory();
        let hundred = Box::new(100_u64);
        let address = std::ptr::from_ref(&*hundred) as u64;
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        for literal in ["100", "0x64"] {
            let result = tool_json(
                &tools_call(
                    &registry,
                    &json!({ "name": "scan_start", "arguments": {
                    "session_id": id, "kind": "u64", "value": literal,
                } }),
                )
                .expect("scans"),
            );
            assert!(
                result["hits"]
                    .as_array()
                    .expect("hits")
                    .iter()
                    .any(|h| h.as_str() == Some(&format!("0x{address:x}"))),
                "{literal} means 100: {result}"
            );
        }
        let plus = tools_call(
            &registry,
            &json!({ "name": "scan_start", "arguments": {
            "session_id": id, "kind": "u64", "value": "+100",
        } }),
        )
        .expect_err("+100 is not a u64 literal here");
        assert!(format!("{plus:?}").contains("u64 string"), "{plus:?}");
        drop(hundred);
    }

    /// A common value hits the fuse: two hundred thousand hits and `truncated` says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_start_marks_a_fused_scan_as_truncated() {
        let _serial = self_memory();
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        // Zero is everywhere: every zeroed 4-byte slot in a writable region is a hit.
        let result = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": id, "kind": "u32", "value": 0,
            } }),
            )
            .expect("scans"),
        );
        assert_eq!(
            result["truncated"], true,
            "a scan over zero hits the cap: {}",
            result["count"]
        );
        assert_eq!(result["hits"].as_array().expect("hits").len(), 200000);
    }

    /// `scan_next` 经 tools/call：改掉哨兵值后 Changed 仍命中它的地址。
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_next_narrows_through_tools_call() {
        let _serial = self_memory();
        let mut sentinel = Box::new(0x1111_2222_3333_4444_u64);
        let address = std::ptr::from_ref(&*sentinel) as u64;
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let session_id = opened["session_id"].as_str().expect("an id").to_string();
        let started = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": session_id, "kind": "u64", "value": 0x1111_2222_3333_4444_u64,
            } }),
            )
            .expect("starts"),
        );
        let scan_id = started["scan_id"].as_str().expect("a scan id").to_string();
        assert!(!scan_id.is_empty());
        *sentinel = 0x5555_6666_7777_8888;
        let changed = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "changed",
            } }),
            )
            .expect("narrows"),
        );
        assert!(
            changed["hits"]
                .as_array()
                .expect("hits")
                .iter()
                .any(|h| h.as_str() == Some(&format!("0x{address:x}"))),
            "the changed slot is still a hit: {changed}"
        );
        assert_eq!(changed["scan_id"].as_str(), Some(scan_id.as_str()));
        let unknown = tools_call(
        &registry,
        &json!({ "name": "scan_next", "arguments": { "scan_id": "scan-999", "kind": "changed" } }),
    )
    .expect_err("unknown scan");
        assert!(
            format!("{unknown:?}").contains("no scan has that id"),
            "{unknown:?}"
        );
        drop(sentinel);
    }

    /// times 只是缺省 1：写错（字符串 / 0）要报错，不是静默 1。
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_next_rejects_a_bad_times() {
        let _serial = self_memory();
        let sentinel = Box::new(0x1111_2222_3333_4444_u64);
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let session_id = opened["session_id"].as_str().expect("an id").to_string();
        let started = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": session_id, "kind": "u64", "value": 0x1111_2222_3333_4444_u64,
            } }),
            )
            .expect("starts"),
        );
        let scan_id = started["scan_id"].as_str().expect("a scan id").to_string();
        for bad in [json!("16"), json!(0), json!(-1), json!(1.5), json!(null)] {
            let error = tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "changed", "times": bad,
            } }),
            )
            .expect_err("bad times");
            assert!(format!("{error:?}").contains("times"), "{bad}: {error:?}");
        }
        drop(sentinel);
    }

    /// 其余谓词与 times 的边界：increased / decreased 判定与 1..=16 闸。
    #[cfg(target_os = "linux")]
    #[test]
    fn the_other_predicates_and_times_limits_hold() {
        let _serial = self_memory();
        let mut sentinel = Box::new(100_u64);
        let address = std::ptr::from_ref(&*sentinel) as u64;
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let session_id = opened["session_id"].as_str().expect("an id").to_string();
        let started = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": session_id, "kind": "u64", "value": 100_u64,
            } }),
            )
            .expect("starts"),
        );
        let scan_id = started["scan_id"].as_str().expect("a scan id").to_string();
        *sentinel = 200;
        let up = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "increased",
            } }),
            )
            .expect("increased"),
        );
        assert!(up["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .any(|h| h.as_str() == Some(&format!("0x{address:x}"))));
        *sentinel = 50;
        let down = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "decreased",
            } }),
            )
            .expect("decreased"),
        );
        assert!(
            down["hits"]
                .as_array()
                .expect("hits")
                .iter()
                .any(|h| h.as_str() == Some(&format!("0x{address:x}"))),
            "the value fell from 200 to 50"
        );
        // times repeats without waiting: two rounds on a static value keep it.
        let twice = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "unchanged", "times": 2,
            } }),
            )
            .expect("twice"),
        );
        assert!(twice["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .any(|h| h.as_str() == Some(&format!("0x{address:x}"))));
        let over = tools_call(
            &registry,
            &json!({ "name": "scan_next", "arguments": {
            "scan_id": scan_id, "kind": "unchanged", "times": 17,
        } }),
        )
        .expect_err("17 is over the cap");
        assert!(format!("{over:?}").contains("at most 16"), "{over:?}");
        drop(sentinel);
    }

    /// `times` 真的跑两轮：Changed 第一轮收进并刷新历史，第二轮同值就不再算 changed。
    #[cfg(target_os = "linux")]
    #[test]
    fn times_runs_the_rounds_it_says() {
        let _serial = self_memory();
        let mut sentinel = Box::new(100_u64);
        let address = std::ptr::from_ref(&*sentinel) as u64;
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let session_id = opened["session_id"].as_str().expect("an id").to_string();
        let started = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                "session_id": session_id, "kind": "u64", "value": 100_u64,
            } }),
            )
            .expect("starts"),
        );
        let scan_id = started["scan_id"].as_str().expect("a scan id").to_string();
        *sentinel = 200;
        // Two rounds: first keeps it and records 200, second sees 200 == 200 and drops it.
        let twice = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_next", "arguments": {
                "scan_id": scan_id, "kind": "changed", "times": 2,
            } }),
            )
            .expect("twice"),
        );
        assert!(
            !twice["hits"]
                .as_array()
                .expect("hits")
                .iter()
                .any(|h| h.as_str() == Some(&format!("0x{address:x}"))),
            "round two sees the value it just recorded, so it is not changed: {twice}"
        );
        drop(sentinel);
    }

    /// `snapshot_diff` 经 tools/call：没有 `scan_start` 就没有基线（按名拒）；有基线
    /// 后改一个 8 字节字，diff 里报出这个地址的 old/new 与 count/capped 形状；
    /// ghost 会话按名拒。
    ///
    /// mutate: M9 (the diff compares the baseline with itself) - the changed word is
    /// missing; this test catches it.
    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_diff_answers_changes_against_the_scan_baseline() {
        let _serial = self_memory();
        let mut sentinel = Box::new(0x1122_3344_5566_7788_u64);
        let address = std::ptr::from_ref(&*sentinel) as u64;
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        // Before any scan: no baseline, and the refusal names it.
        let error = tools_call(
            &registry,
            &json!({ "name": "snapshot_diff", "arguments": { "session_id": id } }),
        )
        .expect_err("no baseline yet");
        assert_eq!(error.code, -32602, "{error:?}");
        assert!(
            error
                .message
                .contains("snapshot_diff: no snapshot baseline"),
            "{error:?}"
        );
        // scan_start leaves the baseline; a word changed after it shows up.
        let _ = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "scan_start", "arguments": {
                    "session_id": id, "kind": "u64", "value": 0x1122_3344_5566_7788_u64 } }),
            )
            .expect("scans"),
        );
        *sentinel = 0x8899_aabb_ccdd_eeff;
        let diff = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "snapshot_diff", "arguments": { "session_id": id } }),
            )
            .expect("diff"),
        );
        let changes = diff["changes"].as_array().expect("changes");
        assert_eq!(diff["count"].as_u64(), Some(changes.len() as u64));
        assert!(diff["capped"].is_boolean(), "capped is a fact: {diff}");
        let found = changes.iter().any(|change| {
            change["address"].as_str() == Some(&format!("0x{address:x}"))
                && change["old"].as_str() == Some("0x1122334455667788")
                && change["new"].as_str() == Some("0x8899aabbccddeeff")
        });
        // A cut list can drop our word; the escape hatch is the list being at the
        // report limit - `capped` alone also covers "a region was skipped", which is
        // true on any real target, so it would make this assertion vacuous.
        assert!(
            found || diff["count"].as_u64().is_some_and(|count| count >= 10_000),
            "the word at {address:#x} changed and is reported: {diff}"
        );
        // A ghost session is refused by the door, not answered.
        let ghost = tools_call(
            &registry,
            &json!({ "name": "snapshot_diff", "arguments": { "session_id": "ghost" } }),
        )
        .expect_err("ghost");
        assert!(
            format!("{ghost:?}").contains("snapshot_diff: denied (Unknown)"),
            "{ghost:?}"
        );
        drop(sentinel);
    }
    /// `schema_get` answers from the contract crate: the four wire contracts
    /// each come back with their schema, the field list and the version; an
    /// unknown name is refused by name with the known ones listed; a call
    /// with no name is refused. No session is involved - a contract is public.
    ///
    /// mutate: M8 (two contracts answer with each other's schema) -
    /// the field lists differ, so the per-name check below catches it.
    #[test]
    fn schema_get_answers_each_contract_from_the_dto() {
        let registry = Registry::new();
        let mut seen = Vec::new();
        for name in kotama_contract::CONTRACT_NAMES {
            let result = tool_json(
                &tools_call(
                    &registry,
                    &json!({ "name": "schema_get", "arguments": { "name": name } }),
                )
                .expect("a contract"),
            );
            assert_eq!(result["schema"], *name);
            assert_eq!(result["version"], *name);
            let fields = result["fields"].as_array().expect("fields");
            assert!(
                fields.iter().any(|f| f.as_str() == Some("schema")),
                "{name}: every document names its schema: {result}"
            );
            assert_eq!(
                result["json_schema"]["type"], "object",
                "{name}: a JSON Schema object: {}",
                result["json_schema"]
            );
            seen.push(fields.clone());
        }
        for (i, a) in seen.iter().enumerate() {
            for b in &seen[i + 1..] {
                assert_ne!(a, b, "two contracts with the same field list");
            }
        }
        // And a swap is visible on the wire too: each contract's schema carries
        // a field only it has.
        for (name, field) in [
            ("kotama.cfg/1", "nodes"),
            ("kotama.functions/1", "functions"),
            ("kotama.pseudo/1", "text"),
            ("kotama.hex/1", "bytes"),
        ] {
            let result = tool_json(
                &tools_call(
                    &registry,
                    &json!({ "name": "schema_get", "arguments": { "name": name } }),
                )
                .expect("a contract"),
            );
            assert!(
                result["json_schema"]["properties"].get(field).is_some(),
                "{name} carries {field}: {result}"
            );
        }
        // Unknown: refused by name, and the known contracts are listed.
        let error = tools_call(
            &registry,
            &json!({ "name": "schema_get", "arguments": { "name": "kotama.cfg/2" } }),
        )
        .expect_err("not a contract");
        assert_eq!(error.code, -32602, "{error:?}");
        let message = format!("{error:?}");
        assert!(message.contains("kotama.cfg/2"), "{message}");
        assert!(
            message.contains("kotama.hex/1"),
            "the known ones are named: {message}"
        );
        // No name: refused before anything is answered.
        let error = tools_call(&registry, &json!({ "name": "schema_get", "arguments": {} }))
            .expect_err("no name");
        assert_eq!(error.code, -32602, "{error:?}");
    }
    /// ptr_scan 经 tools/call：链的锚是 kotama:// uri，count 一致；坏地址/深度被拒。
    #[cfg(target_os = "linux")]
    #[test]
    fn ptr_scan_answers_a_stable_chain_through_tools_call() {
        let _serial = self_memory();
        use std::sync::atomic::{AtomicU64, Ordering};
        static SLOT: AtomicU64 = AtomicU64::new(0);
        let target = Box::new(0x1111_2222_3333_4444_u64);
        let address = std::ptr::from_ref(&*target) as u64;
        SLOT.store(address, Ordering::SeqCst);
        let registry = Registry::new();
        let opened = tool_json(
        &tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
        )
        .expect("opens"),
    );
        let session_id = opened["session_id"].as_str().expect("an id").to_string();
        let out = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "ptr_scan", "arguments": {
                "session_id": session_id, "address_ref": format!("0x{address:x}"), "depth": 2,
                "max_slots": 4_000_000_000u64, "max_visits": 1_000_000_000u64,
            } }),
            )
            .expect("scans"),
        );
        let chains = out["chains"].as_array().expect("chains");
        assert!(
            chains.iter().any(|chain| chain["uri"]
                .as_str()
                .is_some_and(|uri| uri.starts_with("kotama://"))),
            "the anchor is a stable identity: {out}"
        );
        assert_eq!(out["count"].as_u64(), Some(chains.len() as u64));
        assert_eq!(out["slots_truncated"].as_bool(), Some(false), "{out}");
        assert_eq!(out["visits_truncated"].as_bool(), Some(false), "{out}");
        assert!(out["unreadable_pages"].is_u64(), "{out}");
        let bad = tools_call(
            &registry,
            &json!({ "name": "ptr_scan", "arguments": {
            "session_id": session_id, "address_ref": "not-an-address",
        } }),
        )
        .expect_err("bad address_ref");
        assert!(format!("{bad:?}").contains("address_ref"), "{bad:?}");
        let deep = tools_call(
            &registry,
            &json!({ "name": "ptr_scan", "arguments": {
            "session_id": session_id, "address_ref": format!("0x{address:x}"), "depth": 8,
        } }),
        )
        .expect_err("depth over the cap");
        assert!(format!("{deep:?}").contains("at most 7"), "{deep:?}");
        let starved = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "ptr_scan", "arguments": {
                "session_id": session_id, "address_ref": format!("0x{address:x}"), "max_slots": 0,
            } }),
            )
            .expect("scans with no slots"),
        );
        assert_eq!(
            starved["slots_truncated"].as_bool(),
            Some(true),
            "{starved}"
        );
        assert_eq!(starved["count"].as_u64(), Some(0), "{starved}");
        let negative = tools_call(
            &registry,
            &json!({ "name": "ptr_scan", "arguments": {
            "session_id": session_id, "address_ref": format!("0x{address:x}"), "max_slots": -1,
        } }),
        )
        .expect_err("negative budget");
        assert!(
            format!("{negative:?}").contains("max_slots")
                && format!("{negative:?}").contains("at least 0"),
            "{negative:?}"
        );
        let starved_visits = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "ptr_scan", "arguments": {
                "session_id": session_id, "address_ref": format!("0x{address:x}"),
                "max_slots": 4_000_000_000u64, "max_visits": 0,
            } }),
            )
            .expect("scans with no visits"),
        );
        assert_eq!(
            starved_visits["visits_truncated"].as_bool(),
            Some(true),
            "{starved_visits}"
        );
        assert_eq!(
            starved_visits["slots_truncated"].as_bool(),
            Some(false),
            "{starved_visits}"
        );
        assert_eq!(
            starved_visits["count"].as_u64(),
            Some(0),
            "{starved_visits}"
        );
        SLOT.store(0, Ordering::SeqCst);
        drop(target);
    }

    /// 写会话入口（round 106 裁决）：`session_open(write:true)` 开 `s<pid>w` 并带
    /// `WriteMemory`；只读会话仍能同时存在（另一个 id）且仍无写能力。写会话能
    /// apply 自己的计划（同一字节的 no-op 写）。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_write_session_opens_by_flag_and_applies_a_plan() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SCRATCH: AtomicU64 = AtomicU64::new(0x1122_3344_5566_7788);
        // Make sure the static is touched so it sits in the data segment.
        let _ = SCRATCH.load(Ordering::SeqCst);
        let registry = Registry::new();
        let ro = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens read-only"),
        );
        let id_ro = ro["session_id"].as_str().expect("an id").to_string();
        assert_eq!(id_ro, format!("s{}", self_pid()));
        assert!(!ro["grant"]
            .as_array()
            .expect("grant")
            .contains(&json!("write-memory")));
        // Explicit write: false is not "the key is present": it asks for the same
        // read-only session, which is already open under s<pid> - a duplicate.
        let dup = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string(), "write": false } }),
        )
        .expect_err("false asks for the same read-only session");
        assert!(
            dup.message
                .contains(&format!("session id \"s{}\" is already", self_pid())),
            "{dup:?}"
        );
        let w = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string(), "write": true } }),
            )
            .expect("opens a write session"),
        );
        let id = w["session_id"].as_str().expect("an id").to_string();
        assert_eq!(id, format!("s{}w", self_pid()));
        assert!(w["grant"]
            .as_array()
            .expect("grant")
            .contains(&json!("write-memory")));
        // Both sessions exist for the same pid.
        assert!(registry.reference(&id_ro).is_some());
        assert!(registry.reference(&id).is_some());
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped")["module_id"]
            .as_str()
            .expect("an id")
            .to_string();
        let base = registry.live_image(&id, &module_id).expect("image").base;
        let address = (&SCRATCH as *const AtomicU64) as u64;
        let rva = address - base;
        let old = registry
            .read_memory(&id, &module_id, rva, 8)
            .expect("reads the old bytes");
        // Plan the same bytes: a no-op write that still goes through the door.
        let plan = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "write_plan", "arguments": { "session_id": id, "uri": format!("kotama://{module_id}/{rva:x}"), "bytes_hex": hex_bytes(&old) } }),
            )
            .expect("plans"),
        );
        let plan_id = plan["plan_id"].as_str().expect("a plan id");
        let applied = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "write_apply", "arguments": { "session_id": id, "plan_id": plan_id } }),
            )
            .expect("applies with the write session"),
        );
        assert_eq!(applied["length"], json!(8));
        // The plan is gone after apply: any session asking for it now gets no plan.
        let refused = tools_call(
            &registry,
            &json!({ "name": "write_apply", "arguments": { "session_id": id_ro, "plan_id": plan_id } }),
        )
        .expect_err("the plan is gone after apply");
        assert!(refused.message.contains("no plan"), "{}", refused.message);
        // A non-boolean write is refused by the shape gate, not read as absent.
        let bad = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string(), "write": "yes" } }),
        )
        .expect_err("write must be a boolean");
        assert!(bad.message.contains("write"), "{bad:?}");
        // null is not a boolean either: the gate refuses it rather than reading it as absent.
        let bad = tools_call(
            &registry,
            &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string(), "write": null } }),
        )
        .expect_err("null is not a boolean");
        assert!(bad.message.contains("boolean"), "{bad:?}");
    }

    /// `hook_plan` 答一份活体规划（overwrite / jump / trampoline 假定在 entry+0x10000）：
    /// 无绝对地址；数据页入口是 `feasible:false` 的答案而不是错误；错 uri 按名拒。
    #[cfg(target_os = "linux")]
    #[test]
    fn hook_plan_answers_a_plan_without_an_address() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped")["module_id"]
            .as_str()
            .expect("an id")
            .to_string();
        let overview = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": id, "module_id": module_id } }),
            )
            .expect("overview"),
        );
        let entry = overview["entry_rva"]
            .as_str()
            .expect("an entry")
            .to_string();
        let uri = format!("kotama://{module_id}/{}", entry.trim_start_matches("0x"));
        let plan = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "hook_plan", "arguments": { "session_id": id, "entry_uri": uri, "hook_uri": uri } }),
            )
            .expect("plans"),
        );
        assert_eq!(plan["feasible"], json!(true), "{plan}");
        assert_eq!(plan["hypothetical"], json!(true));
        assert_eq!(plan["bitness"], json!(64));
        let overwrite = plan["overwrite"].as_u64().expect("a length");
        assert!(overwrite >= 5, "{plan}");
        assert_eq!(plan["jump_hex"].as_str().expect("jump").len(), 10);
        assert_eq!(
            plan["original_hex"].as_str().expect("orig").len(),
            overwrite as usize * 2
        );
        assert_eq!(plan["trampoline_offset"], json!("0x10000"));
        assert_eq!(plan["via_relay"], json!(false));
        // A near plan delivers its trampoline (displaced bytes + the jump back),
        // and says nothing about withholding.
        let trampoline_hex = plan["trampoline_hex"]
            .as_str()
            .expect("a near plan delivers its trampoline");
        assert_eq!(trampoline_hex.len(), (overwrite as usize + 5) * 2, "{plan}");
        assert!(plan.get("trampoline_withheld").is_none(), "{plan}");
        assert!(plan.get("base").is_none() && plan.get("address").is_none());
        // A data-page entry is an answer, not a decode of noise.
        let data_uri = format!("kotama://{module_id}/0");
        let refused = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "hook_plan", "arguments": { "session_id": id, "entry_uri": data_uri, "hook_uri": uri } }),
            )
            .expect("an answer"),
        );
        assert_eq!(refused["feasible"], json!(false), "{refused}");
        assert!(
            refused["reason"]
                .as_str()
                .is_some_and(|r| r.contains("executable code")),
            "{refused}"
        );
        assert!(refused.get("jump_hex").is_none());
        // A malformed uri and an unknown module are refused by name.
        let bad = tools_call(
            &registry,
            &json!({ "name": "hook_plan", "arguments": { "session_id": id, "entry_uri": "nope", "hook_uri": uri } }),
        )
        .expect_err("bad uri");
        assert!(bad.message.contains("entry_uri"), "{bad:?}");
        let ghost = tools_call(
            &registry,
            &json!({ "name": "hook_plan", "arguments": { "session_id": id, "entry_uri": format!("kotama://{}/0", "0".repeat(64)), "hook_uri": uri } }),
        )
        .expect_err("unknown module");
        assert!(ghost.message.contains("no module"), "{ghost:?}");
    }

    /// adv @8adb92fa 的 S1-1：relay 的 trampoline 带钩子体绝对地址——线上
    /// **不下发**（`trampoline_withheld`），其余形状照答。exe → libc 恒超 rel32。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_relay_plan_never_puts_the_hook_address_on_the_wire() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let modules = table["modules"].as_array().expect("a list");
        let module_id = |part: &str| {
            modules
                .iter()
                .find(|m| m["path"].as_str().is_some_and(|p| p.contains(part)))
                .unwrap_or_else(|| panic!("{} is mapped", part))["module_id"]
                .as_str()
                .expect("an id")
                .to_string()
        };
        let exe_id = module_id("kotama_server");
        let libc_id = module_id("libc.so");
        let overview = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": id, "module_id": exe_id } }),
            )
            .expect("overview"),
        );
        let entry = overview["entry_rva"]
            .as_str()
            .expect("an entry")
            .to_string();
        let libc = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "module_overview", "arguments": { "session_id": id, "module_id": libc_id } }),
            )
            .expect("libc overview"),
        );
        let code_rva = libc["sections"]
            .as_array()
            .expect("loads")
            .iter()
            .find(|load| load["executable"] == json!(true))
            .map(|load| {
                let rva = u64::from_str_radix(
                    load["rva"].as_str().expect("hex").trim_start_matches("0x"),
                    16,
                )
                .expect("an rva");
                rva + 0x10
            })
            .expect("libc has an executable load");
        let plan = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "hook_plan", "arguments": {
                "session_id": id,
                "entry_uri": format!("kotama://{exe_id}/{}", entry.trim_start_matches("0x")),
                "hook_uri": format!("kotama://{libc_id}/{code_rva:x}"),
            } }),
            )
            .expect("plans"),
        );
        assert_eq!(plan["feasible"], json!(true), "{plan}");
        assert_eq!(plan["via_relay"], json!(true), "{plan}");
        assert!(plan.get("trampoline_hex").is_none(), "{plan}");
        assert!(plan["trampoline_withheld"]
            .as_str()
            .is_some_and(|w| w.contains("absolute address")));
        // The whole answer carries no pointer to the hook: look for its address
        // in every 6/7-byte little-endian prefix. The hook's address is the
        // image base plus its rva; the image base is libc's lowest mapping (rva
        // 0 is the ELF header), not the executable mapping's start - the two
        // differ by the executable segment's own rva. Both are worked out and
        // cross-checked, so the scan looks for the address the plan would use.
        let text = plan.to_string();
        let maps = std::fs::read_to_string("/proc/self/maps").expect("maps");
        let libc_start = |perm: &str| {
            maps.lines()
                .filter(|line| line.contains("libc.so") && line.contains(perm))
                .filter_map(|line| line.split('-').next())
                .filter_map(|start| u64::from_str_radix(start, 16).ok())
                .min()
        };
        let image_base = libc_start("r--p").expect("libc's lowest mapping");
        let exec_base = libc_start("r-xp").expect("libc's executable mapping");
        let exec_rva = libc["sections"]
            .as_array()
            .expect("sections")
            .iter()
            .find(|section| section["executable"] == json!(true))
            .map(|section| {
                u64::from_str_radix(
                    section["rva"]
                        .as_str()
                        .expect("hex")
                        .trim_start_matches("0x"),
                    16,
                )
                .expect("an rva")
            })
            .expect("libc has an executable section");
        let hook = image_base + code_rva;
        let hook_again = exec_base - exec_rva + code_rva;
        assert_eq!(
            hook, hook_again,
            "the image base and the executable mapping disagree: {exec_rva:#x}"
        );
        for bytes in 6..8 {
            let needle = hook.to_le_bytes()[..bytes]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert!(
                !text.contains(&needle),
                "the hook address {hook:#x} leaks in the answer: {text}"
            );
        }
    }

    /// `evidence_get` 的 evidence_id = `kotama://<m>/<rva>#<rule>`：对一个有 `call` 证据的
    /// 函数问 `#call`，答真实 call 指令的 rva（回读 E8 + disp32 指向它）；无 base；
    /// 不是规则的短名 / 本片不答的规则 / 畸形 id 按名拒。
    #[cfg(target_os = "linux")]
    #[test]
    fn evidence_get_answers_the_sites_a_rule_kept() {
        let registry = Registry::new();
        let opened = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "session_open", "arguments": { "kind": "pid", "target": self_pid().to_string() } }),
            )
            .expect("opens"),
        );
        let id = opened["session_id"].as_str().expect("an id").to_string();
        let table = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "live_modules", "arguments": { "session_id": id } }),
            )
            .expect("table"),
        );
        let module_id = table["modules"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|m| {
                m["path"]
                    .as_str()
                    .is_some_and(|p| p.contains("kotama_server"))
            })
            .expect("the test binary is mapped")["module_id"]
            .as_str()
            .expect("an id")
            .to_string();
        let functions = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "func_list", "arguments": { "session_id": id, "module_id": module_id } }),
            )
            .expect("functions"),
        );
        let callee = functions["functions"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|function| {
                function["evidence"]
                    .as_array()
                    .is_some_and(|evidence| evidence.contains(&json!("call")))
            })
            .expect("a function the table lists under call");
        let rva = callee["rva"].as_str().expect("hex").to_string();
        let evidence_id = format!("kotama://{module_id}/{}#call", rva.trim_start_matches("0x"));
        let answer = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "evidence_get", "arguments": { "session_id": id, "evidence_id": evidence_id } }),
            )
            .expect("answers"),
        );
        assert_eq!(answer["evidence_id"], json!(evidence_id));
        assert_eq!(answer["rule"], json!("call"));
        let sites = answer["sites"].as_array().expect("sites");
        assert_eq!(answer["count"], json!(sites.len()));
        assert!(!sites.is_empty(), "{answer}");
        assert!(answer.get("base").is_none(), "{answer}");
        let callee_rva = u64::from_str_radix(rva.trim_start_matches("0x"), 16).expect("an rva");
        for site in sites {
            assert_eq!(site["kind"], json!("call"));
            // The wire carries the site's width and the address it resolves to -
            // for a direct hit that is the entry asked about, not the site.
            assert_eq!(site["length"], json!(5), "{site}");
            // Wire addresses are lower-case `0x%x` strings (the contract).
            assert_eq!(
                site["points_at"],
                json!(format!("0x{callee_rva:x}")),
                "{site}"
            );
            let site_rva = u64::from_str_radix(
                site["site"].as_str().expect("hex").trim_start_matches("0x"),
                16,
            )
            .expect("an rva");
            // Read the site back through the face: E8 + disp32 to the callee.
            let code = tool_json(
                &tools_call(
                    &registry,
                    &json!({ "name": "live_read", "arguments": { "session_id": id, "module_id": module_id, "rva": site_rva, "len": 5 } }),
                )
                .expect("reads the site"),
            );
            let bytes = code["bytes"].as_str().expect("hex");
            assert!(bytes.starts_with("e8"), "{site}: {bytes}");
        }
        // Another rule on the wire: a function the table lists under `pointer`
        // answers with `pointer_slot` sites, each as wide as the pointer word or
        // the 4-byte RVA table entry it came from.
        let pointer_function = functions["functions"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|function| {
                function["evidence"]
                    .as_array()
                    .is_some_and(|evidence| evidence.contains(&json!("pointer")))
            })
            .expect("a function the table lists under pointer");
        let pointer_rva = pointer_function["rva"].as_str().expect("hex").to_string();
        let pointer_id = format!(
            "kotama://{module_id}/{}#pointer",
            pointer_rva.trim_start_matches("0x")
        );
        let pointer = tool_json(
            &tools_call(
                &registry,
                &json!({ "name": "evidence_get", "arguments": { "session_id": id, "evidence_id": pointer_id } }),
            )
            .expect("answers"),
        );
        let pointer_sites = pointer["sites"].as_array().expect("sites");
        assert!(!pointer_sites.is_empty(), "{pointer}");
        for site in pointer_sites {
            assert_eq!(site["kind"], json!("pointer_slot"), "{pointer}");
            assert!(
                site["length"] == json!(4) || site["length"] == json!(8),
                "a slot is 4 or 8 wide: {pointer}"
            );
        }
        // Refusals by name: not a rule, a rule not answered here, a malformed id.
        for (bad, word) in [
            (
                format!("kotama://{module_id}/{}#nope", rva.trim_start_matches("0x")),
                "not a rule",
            ),
            (
                format!(
                    "kotama://{module_id}/{}#prologue",
                    rva.trim_start_matches("0x")
                ),
                "no origin",
            ),
            ("kotama://nope".to_string(), "evidence_id"),
            // A well-formed uri with no rule at all is not a question about
            // `call`: it is refused, not answered as if it asked for one.
            (
                format!("kotama://{module_id}/{}", rva.trim_start_matches("0x")),
                "evidence_id",
            ),
            (
                format!("kotama://{module_id}/{}#", rva.trim_start_matches("0x")),
                "not a rule",
            ),
        ] {
            let refused = tools_call(
                &registry,
                &json!({ "name": "evidence_get", "arguments": { "session_id": id, "evidence_id": bad } }),
            )
            .expect_err("refused by name");
            assert!(refused.message.contains(word), "{refused:?}");
        }
    }

    /// `data_query` is gone from the catalog: its three kinds are `live_read`
    /// and the resource face today. A call for it is an unknown tool - refused
    /// with the known ones named, not as a declared-but-unserved one.
    #[test]
    fn data_query_is_no_longer_a_tool() {
        let registry = Registry::new();
        assert!(
            kotama_mcp::tools()
                .iter()
                .all(|tool| tool.name != "data_query"),
            "data_query is not declared"
        );
        let error = tools_call(
            &registry,
            &json!({ "name": "data_query", "arguments": { "kind": "bytes", "module_id": "0".repeat(64), "rva": 0, "len": 1 } }),
        )
        .expect_err("not a tool");
        assert_eq!(error.code, -32602, "{error:?}");
        let message = format!("{error:?}");
        assert!(
            !message.contains("declared but not served"),
            "it is not declared at all: {message}"
        );
        assert!(
            message.contains("unknown tool") && message.contains("data_query"),
            "refused as unknown, by name: {message}"
        );
    }

    /// On a PE with a companion PDB, `func_list` itself carries the PDB rows -
    /// the face reads the module the loader parsed, not the host's PDB-less twin -
    /// and a row it marks `pdb` has a `pdb` site in `evidence_get`. Both halves
    /// are pinned here: the row is taken from `func_list`'s own answer, so a
    /// `func_list` that dropped the PDB fails, and the site is asked on it. Needs
    /// a PE fixture with a companion PDB - the MSVC pair on the Windows bench, the
    /// GNU pair on any host with the zig lane. With no pair standing it skips,
    /// and under the required-fixture mode the lane every host can build is
    /// demanded whole: a missing half is a missing build.
    #[test]
    fn a_file_sessions_pdb_row_answers_pdb_evidence() {
        // Any PE fixture with a companion PDB: the MSVC pair exists only on the
        // native Windows bench, the GNU pair is built on every host by the zig
        // lane. The lanes are alternatives, so each is judged by existence -
        // asking `fixture()` for the MSVC pair on a host that cannot build it
        // would trip the required-fixture panic before the GNU pair is looked
        // at, which is what made the gate's own environment red here.
        let Some(path) = ["x86_64-windows-msvc/-O0", "x86_64-windows-gnu/-O2"]
            .into_iter()
            .map(|dir| fixture_root().join(dir).join("loops.exe"))
            .filter_map(|exe| pe_with_pdb(&exe))
            .next()
        else {
            // No pair stands. The GNU pair is the one every host can build, so
            // `fixture` is asked for the whole of it here: a missing half panics
            // under the mode (a missing build), and the skip below is the plain
            // lane answer when no pair was built at all.
            let image = fixture("x86_64-windows-gnu/-O2/loops.exe");
            let companion = fixture("x86_64-windows-gnu/-O2/loops.pdb");
            // Reaching the skip with the mode on means a half stood as something
            // other than a regular file (a directory the probe refused), which is
            // a broken fixture tree rather than a lane answer - and the question
            // is answered here, not compiled away with the mode.
            assert!(
                !require_fixtures(),
                "the required-fixture mode found no pair under {}; run tools/build_fixtures.py",
                fixture_root().join("x86_64-windows-gnu/-O2").display()
            );
            eprintln!(
                "skip: no PE fixture with a companion pdb{}",
                skip_note(image.is_some(), companion.is_some())
            );
            return;
        };
        let path_str = path.to_str().expect("utf-8");
        let registry = Registry::new();
        let opened = open_file(&registry, path_str);
        let id = opened["session_id"].as_str().expect("an id").to_owned();
        // The row comes from `func_list` on the face, not from a table computed
        // here: the claim is that the face's own table carries the PDB.
        let module_id = opened["target"]["module_id"]
            .as_str()
            .expect("the open names the module");
        let page = tool_json_owned(tools_call(
            &registry,
            &json!({"name": "func_list", "arguments": {"session_id": id, "module_id": module_id}}),
        )
        .expect("lists"));
        let rows = page["functions"].as_array().expect("rows");
        let Some(pdb_row) = rows.iter().find(|r| {
            r["evidence"]
                .as_array()
                .is_some_and(|e| e.iter().any(|x| x == "pdb"))
        }) else {
            // The fixture is there and carries no pdb row: that is the test's
            // premise failing, not an environment absence.
            panic!(
                "func_list carries no pdb row for {}: the companion PDB was not picked up",
                path.display()
            );
        };
        let rva = pdb_row["rva"]
            .as_str()
            .expect("an rva")
            .trim_start_matches("0x");
        let answer = tool_json_owned(
            tools_call(
                &registry,
                &json!({"name": "evidence_get", "arguments": {"session_id": id, "evidence_id": format!("kotama://{module_id}/{rva}#pdb")}}),
            )
            .expect("answers"),
        );
        assert_eq!(answer["rule"], "pdb");
        assert!(answer["count"].as_u64().unwrap() >= 1, "{answer}");
    }
}
