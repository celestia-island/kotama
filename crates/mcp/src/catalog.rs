use super::{Group, Target, Tool};
use kotama_proto::Capability::{Freeze, ListModules, ReadMemory, Trace, WriteMemory};
use serde_json::json;

/// Every tool the face declares, read-only first within each group.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![
        // 3.1 session
        Tool::new(
            "session_open",
            Group::Session,
            Some(ListModules),
            "Open a target and get a session id. kind: pid (a live process) | file (a path on disk, read-only, id minted from the path) | snapshot (refused by name). The id is all an agent holds; pid and base are diagnostic only. Read-only unless write is true: then the session carries WriteMemory (id s<pid>w).",
            json!({
                "kind": {"type": "string", "enum": ["file", "pid", "snapshot"]},
                "target": {"type": "string"},
                "write": {"type": "boolean", "description": "ask for a write session: adds WriteMemory to the grant (default false, read-only)"}
            }),
            &["kind", "target"],
            false,
        ),
        Tool::new(
            "session_status",
            Group::Session,
            Some(ListModules),
            "Read a session's state and capability account: what it was granted, what was refused, which handles exist, how many freezes and hooks are live.",
            json!({"session_id": {"type": "string"}}),
            &["session_id"],
            false,
        ),
        Tool::new(
            "session_close",
            Group::Session,
            None,
            "Close a session: detach, release handles. History stays in the audit. Not served by the face today - refused by name until there is an authentication model.",
            json!({"session_id": {"type": "string"}}),
            &["session_id"],
            false,
        ),
        // 3.2 static facts
        Tool::new(
            "module_overview",
            Group::StaticFacts,
            Some(ReadMemory),
            "Container, architecture, entry, loads, needed libraries and imported symbols of one module, read off the image the session maps now.",
            json!({
                "session_id": {"type": "string", "description": "the session that maps the module"},
                "module_id": {"type": "string", "description": "64 lowercase hex characters"}
            }),
            &["session_id", "module_id"],
            false,
        ),
        Tool::new(
            "func_list",
            Group::StaticFacts,
            Some(ReadMemory),
            "List functions with a cursor, discovered off the image the session maps now. A live image has no symbol table, so every name is null there and name_contains is refused by name; a file session has names and the filter is honoured. filter: evidence | addr_range, each optional; page with next.",
            json!({
                "session_id": {"type": "string"},
                "module_id": {"type": "string"},
                "name_contains": {"type": "string", "description": "on a live image refused by name (no symbol names are mapped); on a file session a substring filter"},
                "evidence": {"type": "string", "description": "an Evidence kind"},
                "addr_range": {"type": "array", "items": {"type": "integer"}, "minItems": 2, "maxItems": 2},
                "next": {"type": "string"}
            }),
            &["session_id", "module_id"],
            false,
        ),
        Tool::new(
            "func_detail",
            Group::StaticFacts,
            Some(ReadMemory),
            "One function off the image the session maps now, as kotama.cfg/1: the first page of its CFG, pseudo-C, evidence, and how far the boundaries are trusted. uri is kotama://<module_id>/<rva> with the id live_modules or func_list gave; page_size (default 64) and cursor page the blocks.",
            json!({
                "session_id": {"type": "string"},
                "uri": {"type": "string", "description": "kotama://<module_id>/<rva>"},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 1024},
                "cursor": {"type": "string"}
            }),
            &["session_id", "uri"],
            false,
        ),
        Tool::new(
            "xref_query",
            Group::StaticFacts,
            Some(ReadMemory),
            "Cross-references off the image the session maps now. kind: calls only today (who calls a function and who it calls; strings / fields / vtables have no live reading and are refused by name). Input is a kotama://<module_id>/<rva> uri; output is callers and callees, no base.",
            json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["calls", "strings", "fields", "vtables"]},
                "uri": {"type": "string", "description": "kotama://<module_id>/<rva>"}
            }),
            &["session_id", "kind", "uri"],
            false,
        ),
        // 3.3 live read-only
        Tool::new(
            "live_modules",
            Group::LiveReadOnly,
            Some(ListModules),
            "Live module table: path and kind, with size being the span of the module's executable mappings on ELF and the image size on PE - never the file's length. Carries no base address, and takes none. Each image also carries module_id, the live content fingerprint (64 hex) of the mapped image, not of the file; it costs a memory read, so it is absent without ReadMemory, and bracketed mappings have none.",
            json!({"session_id": {"type": "string"}}),
            &["session_id"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "live_read",
            Group::LiveReadOnly,
            Some(ReadMemory),
            "Read target memory by session, module and RVA. The server adds the base: an agent never computes base + rva. Returns bytes, their sha256, and the module.",
            json!({
                "session_id": {"type": "string"},
                "module_id": {"type": "string"},
                "rva": {"type": "integer"},
                "len": {"type": "integer", "minimum": 1, "maximum": 65536}
            }),
            &["session_id", "module_id", "rva", "len"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "live_stacks",
            Group::LiveReadOnly,
            // Stopping threads is its own grant, not reading (2026-12-23).
            // mutate: M21 stacks-declared-read-memory (the catalogue says ReadMemory while
            // the registry gates on Trace: a session granted only read is promised
            // a tool that refuses it).
            Some(Trace),
            "Thread stacks; frames carry a kotama:// uri, module and RVA, so a frame can be followed up without an address. Invasive but read-only: each thread is stopped briefly. No symbols on Linux; an -O2 image may yield few or spurious frames.",
            json!({"session_id": {"type": "string"}}),
            &["session_id"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "live_trace",
            Group::LiveReadOnly,
            Some(Trace),
            "Count INT3 breakpoint hits at one live function's entry for a bounded time, then detach. Holds the target's main thread for that long (the Trace capability; a read-only session does not have it). Main thread only: a multi-threaded target is refused by name. Answers hits at the rva asked for; no base.",
            json!({
                "session_id": {"type": "string"},
                "uri": {"type": "string", "description": "kotama://<module_id>/<rva>"},
                "duration_ms": {"type": "integer", "minimum": 1, "maximum": 60000}
            }),
            &["session_id", "uri", "duration_ms"],
            false,
        ).on_target(Target::Process),
        // 3.4 scan
        Tool::new(
            "scan_start",
            Group::Scan,
            Some(ReadMemory),
            "First scan of writable regions. kind: u32 | i32 | u64 | f32 | bytes. Answers the hits, the count, the truncation flag (the hit cap) and unreadable_pages (pages the scan could not read).",
            json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["u32", "i32", "u64", "f32", "bytes"]},
                "value": {}
            }),
            &["session_id", "kind", "value"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "scan_next",
            Group::Scan,
            Some(ReadMemory),
            "Narrow a scan. kind: unchanged | changed | increased | decreased; times repeats it with no pause. Returns the hits, the count, the truncation flag (the hit cap) and unreadable_pages (pages the scan could not read).",
            json!({
                "scan_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["unchanged", "changed", "increased", "decreased"]},
                "times": {"type": "integer", "minimum": 1, "maximum": 16}
            }),
            &["scan_id", "kind"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "snapshot_diff",
            Group::Scan,
            Some(ReadMemory),
            "Diff the session's writable-region baseline against now, as 8-byte words. The baseline is taken when scan_start runs and re-taken on each later scan_start; capped says the answer is incomplete: the change list was cut at the limit, either side skipped a region (too big to snapshot) or could not read a page, or a baseline run was not compared in full.",
            json!({"session_id": {"type": "string"}}),
            &["session_id"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "ptr_scan",
            Group::Scan,
            Some(ReadMemory),
            "From a hit, find what points at it, as stable identity chains (uri + offset), not raw pointers. The uri's module part is the live fingerprint live_modules hands out; no fingerprint, null uri. offset is its chain, not identity. truncated is the OR of slots_truncated (slot budget), visits_truncated (visit budget) and unreadable_pages > 0 (pages skipped).",
            json!({
                "session_id": {"type": "string"},
                "address_ref": {"type": "string", "description": "a prior hit's reference"},
                "depth": {"type": "integer", "minimum": 1, "maximum": 7},
                "max_slots": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "index at most this many slots (default 100000000); the scan stops there and sets slots_truncated"
                },
                "max_visits": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "expand at most this many address x slot pairs (default 2000000); the walk stops there and sets visits_truncated"
                }
            }),
            &["session_id", "address_ref"],
            false,
        ).on_target(Target::Process),
        // 3.5 mutation: declared, not registered by default
        Tool::new(
            "write_plan",
            Group::Mutation,
            Some(ReadMemory),
            "Compute a write plan (the bytes there, the bytes to write, what the range touches, a plan id) without executing it. A plan is a return value an agent can diff before applying; write_apply takes its id.",
            json!({
                "session_id": {"type": "string"},
                "uri": {"type": "string", "description": "kotama://<module_id>/<rva>"},
                "bytes_hex": {"type": "string", "description": "hex bytes to write, with or without 0x; even length"}
            }),
            &["session_id", "uri", "bytes_hex"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "write_apply",
            Group::Mutation,
            Some(WriteMemory),
            "Apply a plan: requires write-memory, the plan to be unexpired, and the old bytes still to match. Reads back and verifies.",
            json!({
                "session_id": {"type": "string", "description": "the session the plan was made under"},
                "plan_id": {"type": "string", "description": "the id write_plan returned"}
            }),
            &["session_id", "plan_id"],
            true,
        ).on_target(Target::Process),
        Tool::new(
            "freeze_ctl",
            Group::Mutation,
            Some(Freeze),
            "Start or stop freezing a value. kind: start | stop.",
            json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["start", "stop"]},
                "freeze_id": {"type": "string"}
            }),
            &["session_id", "kind"],
            true,
        ).on_target(Target::Process),
        Tool::new(
            "hook_plan",
            Group::Mutation,
            Some(ReadMemory),
            "Whether a hook can be placed at an entry, jumping to a hook body: the overwrite, the jump, the trampoline the plan assumes at entry+0x10000 (hypothetical; nothing is allocated or written; withheld when a relay would carry the hook's address), and why not if not. Read-only.",
            json!({
                "session_id": {"type": "string"},
                "entry_uri": {"type": "string", "description": "kotama://<module_id>/<rva>"},
                "hook_uri": {"type": "string", "description": "kotama://<module_id>/<rva>"}
            }),
            &["session_id", "entry_uri", "hook_uri"],
            false,
        ).on_target(Target::Process),
        Tool::new(
            "hook_ctl",
            Group::Mutation,
            Some(WriteMemory),
            "Install or remove a hook. kind: install | remove. Needs write-memory, which is what the host checks when it writes the trampoline and the jump; whether the payload has a hook body is the handshake's question, asked separately. Returns the original bytes' sha256.",
            json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["install", "remove"]},
                "hook_id": {"type": "string"}
            }),
            &["session_id", "kind"],
            true,
        ).on_target(Target::Process),
        // 3.6 contract
        Tool::new(
            "schema_get",
            Group::Contract,
            None,
            "Fetch one wire contract's JSON Schema by name: kotama.cfg/1, kotama.functions/1, kotama.pseudo/1, kotama.hex/1 or kotama.scan/1. Answers {schema, version, fields, json_schema} from the contract crate, so schemas need not be inlined into every tool. No session needed.",
            json!({"name": {"type": "string", "description": "contract name, e.g. kotama.cfg/1"}}),
            &["name"],
            false,
        ),
        Tool::new(
            "evidence_get",
            Group::StaticFacts,
            Some(ReadMemory),
            "Where one piece of evidence came from: evidence_id is a function's uri plus #<rule> (kotama://<module_id>/<rva>#call). Answers the sites the rule kept - call instruction, pointer slot, immediate, table entry - as rvas; no base. points_at is what each site resolves to (the entry, or a merged candidate inside its body). A rule with no origin here, or nothing pointing there, is refused by name.",
            json!({
                "session_id": {"type": "string"},
                "evidence_id": {"type": "string", "description": "kotama://<module_id>/<rva>#<rule>; rule is a name from the function table's evidence[]"}
            }),
            &["session_id", "evidence_id"],
            false,
        ),
    ]
}
