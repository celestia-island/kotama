//! The catalog is checked against its budgets as data. These pin that the
//! shipped catalog passes, that each limit bites, and that write tools stay
//! out of the default list.

use super::*;
use kotama_proto::Grant;

/// The shipped catalog is under every ceiling, and reports what it weighs.
///
/// mutate: budgets-not-checked (a `check` that always returns `Ok` lets the
/// face creep back toward the ~798 KB that broke a gateway).
#[test]
fn the_catalog_is_within_budget() {
    let report = check().unwrap_or_else(|error| panic!("the catalog broke its budget: {error}"));
    assert!(report.tools <= MAX_TOOLS, "{} tools", report.tools);
    assert_eq!(report.tools, 22, "22 tools in six groups");
    assert!(
        report.total_bytes < MAX_TOTAL_BYTES,
        "{} bytes",
        report.total_bytes
    );
    assert!(
        report.total_bytes < 32 * 1024,
        "the whole face should weigh a fraction of the ceiling, not near it: {} bytes",
        report.total_bytes
    );
}

/// Write-class tools are declared but carry the change label; what a session sees
/// is `registered_for` on its grant.
///
/// mutate: writes-registered-by-default (every tool in `tools/list` hands an
/// agent the means to write before any capability was granted).
#[test]
fn write_tools_are_not_registered_by_default() {
    let all = tools();
    for tool in &all {
        // The two *_plan tools only compute and are marked `ReadMemory`; they
        // are registered because they change nothing. The ones that execute a
        // change are not, whatever their capability.
        let executes_a_change = matches!(tool.name, "write_apply" | "freeze_ctl" | "hook_ctl");
        assert_eq!(
            tool.registered_by_default(),
            !executes_a_change,
            "{}: only a tool that executes a change is withheld by default",
            tool.name
        );
    }
    let report = check().unwrap();
    assert_eq!(
        report.registered_by_default, 19,
        "19 carry the static no-change label: every read-only tool plus the two plan precursors; the three that execute a change are not; a fresh session is shown 17 of them"
    );
}

/// Every tool's schema carries no regex and no reference, at any depth — the
/// incident's exact trigger, and the thing the gate refuses. This asks the
/// gate itself rather than searching the text: a property *named* `pattern`
/// is an argument, and a description saying "pattern" is prose.
///
/// mutate: pattern-allowed (a walker that returns false lets a regex through
/// to the gateway that rated it as an attack).
#[test]
fn no_schema_carries_a_pattern_regex() {
    for tool in tools() {
        assert!(
            !budget::has_pattern(&tool.schema),
            "{}: {}",
            tool.name,
            tool.schema
        );
    }
}

/// An agent holds ids, not addresses: every tool that takes a target names a
/// `session_id`, a `module_id` or a `uri`, and none asks for a base address.
///
/// mutate: base-address-parameter (a tool that takes `base` makes the agent
/// compute base + rva, the mistake the design exists to prevent).
#[test]
fn no_tool_asks_for_a_base_address() {
    for tool in tools() {
        let text = tool.schema.to_string();
        assert!(
            !text.contains("\"base\""),
            "{}: a tool must not take a base address",
            tool.name
        );
    }
}

/// Each ceiling fails the check when a catalog breaks it — the broken
/// catalog goes through `check_catalog`, the same gate the shipped one does.
#[test]
fn each_limit_bites() {
    // Too many tools.
    let mut many = tools();
    while many.len() < MAX_TOOLS {
        many.push(Tool::new(
            "filler",
            Group::Contract,
            None,
            "A filler tool to exceed the ceiling.",
            serde_json::json!({}),
            &[],
            false,
        ));
    }
    assert!(matches!(
        check_catalog(many),
        Err(BudgetError::TooManyTools { count: 24, max: 24 })
    ));

    // A description over the limit.
    let mut long = tools();
    long.pop();
    let long_text: &'static str = Box::leak("x".repeat(MAX_DESCRIPTION_CHARS + 1).into_boxed_str());
    long.push(Tool::new(
        "long_desc",
        Group::Contract,
        None,
        long_text,
        serde_json::json!({}),
        &[],
        false,
    ));
    assert!(matches!(
        check_catalog(long),
        Err(BudgetError::DescriptionTooLong { .. })
    ));

    // A pattern in a schema.
    let mut with_pattern = tools();
    with_pattern.pop();
    with_pattern.push(Tool::new(
        "bad_pattern",
        Group::Contract,
        None,
        "A tool with a regex.",
        serde_json::json!({"x": {"type": "string", "pattern": "^a+$"}}),
        &[],
        false,
    ));
    assert!(matches!(
        check_catalog(with_pattern),
        Err(BudgetError::PatternRegex { tool }) if tool == "bad_pattern"
    ));

    // A duplicate name.
    let mut duplicate = tools();
    duplicate.pop();
    duplicate.push(Tool::new(
        "session_open",
        Group::Contract,
        None,
        "A second tool with a taken name.",
        serde_json::json!({}),
        &[],
        false,
    ));
    assert!(matches!(
        check_catalog(duplicate),
        Err(BudgetError::DuplicateName { name }) if name == "session_open"
    ));

    // An empty description.
    let mut empty = tools();
    empty.pop();
    empty.push(Tool::new(
        "empty_desc",
        Group::Contract,
        None,
        "",
        serde_json::json!({}),
        &[],
        false,
    ));
    assert!(matches!(
        check_catalog(empty),
        Err(BudgetError::EmptyField { tool }) if tool == "empty_desc"
    ));
}

/// The limits are what the ruling set: under 24 tools, and a total far below
/// the incident's ~798 KB. Compile-time assertions — they are facts about
/// constants, and the build refuses if they stop being true.
const _: () = {
    assert!(MAX_TOOLS == 24, "an exclusive bound: fewer than 24");
    // The ruling asks for a total byte ceiling under the design's "≪ 100 KB";
    // 96 KiB is this crate's figure for it.
    assert!(MAX_TOTAL_BYTES == 96 * 1024);
    assert!(
        MAX_TOTAL_BYTES * 8 < 798 * 1024,
        "about eight times under the incident"
    );
    assert!(MAX_SCHEMA_BYTES == 4 * 1024);
    assert!(MAX_DESCRIPTION_CHARS == 400);
};

/// The groups are the six the design named, and every tool is in one.
#[test]
fn the_six_groups_are_all_present() {
    let groups: std::collections::HashSet<Group> = tools().iter().map(|t| t.group).collect();
    assert_eq!(
        groups.len(),
        6,
        "session, static, live, scan, mutation, contract"
    );
}

/// Tool names are snake_case and stable-looking: the agent types them.
#[test]
fn tool_names_are_snake_case() {
    for tool in tools() {
        assert!(
            tool.name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()),
            "{} is not snake_case",
            tool.name
        );
    }
}

/// `check` is deterministic: the same catalog gives the same report.
#[test]
fn the_report_is_stable() {
    assert_eq!(check().unwrap(), check().unwrap());
}
/// The wire shape is MCP's, not the catalog's: `name`, `description`,
/// `inputSchema` and nothing else. A client reading `tools/list` must not see
/// `group` or `capability`, and must find the schema under `inputSchema`.
///
/// mutate: record-on-the-wire (shipping the catalog record leaks `group` and
/// `capability` as invented schema keys and leaves `inputSchema` missing).
#[test]
fn the_wire_shape_is_mcp_s() {
    for tool in tools() {
        let wire = serde_json::to_value(tool.to_wire()).unwrap();
        let object = wire.as_object().expect("a tool is an object");
        assert_eq!(
            object.len(),
            3,
            "{}: exactly name/description/inputSchema, got {:?}",
            tool.name,
            object.keys().collect::<Vec<_>>()
        );
        assert!(object.contains_key("inputSchema"), "{}", tool.name);
        assert!(object.contains_key("name"));
        assert!(object.contains_key("description"));
        assert!(
            !object.contains_key("schema"),
            "{}: the record's field name",
            tool.name
        );
        assert_eq!(wire["inputSchema"], tool.schema, "{}", tool.name);
    }
}

/// The budget weighs the wire body, not the catalog records — they differ.
///
/// mutate: weigh-the-record (a budget measured on the record's shape, which
/// carries `group` and `capability`, is not the body a gateway will see).
#[test]
fn the_budget_weighs_the_wire_body() {
    let all = tools();
    let report = check().unwrap();
    let total = wire_tools(&all, false).unwrap().len();
    let default = wire_tools(&all, true).unwrap().len();
    assert_eq!(report.total_bytes, total);
    assert_eq!(report.default_bytes, default);
    // The record is heavier than the wire: it carries routing the wire drops.
    let record: usize = all
        .iter()
        .map(|t| serde_json::to_string(&McpRecord::from(t)).unwrap().len())
        .sum();
    assert!(
        total < record,
        "wire {total} must be lighter than the record {record} — otherwise the budget is weighing the wrong thing"
    );
}

/// A mirror of the catalog record's old serialised shape, to show the wire is
/// not it. Test-only; the real `Tool` no longer serialises at all.
#[derive(serde::Serialize)]
struct McpRecord<'a> {
    name: &'a str,
    group: Group,
    capability: Option<Capability>,
    description: &'a str,
    schema: &'a serde_json::Value,
}

impl<'a> From<&'a Tool> for McpRecord<'a> {
    fn from(tool: &'a Tool) -> Self {
        Self {
            name: tool.name,
            group: tool.group,
            capability: tool.capability,
            description: tool.description,
            schema: &tool.schema,
        }
    }
}

/// A regex buried in a combinator's array, under nesting, is still found.
/// That is the incident's shape; a `has_pattern` that stops at a depth or
/// skips arrays lets it through.
///
/// mutate: shallow-pattern-search (truncating the recursion, or not walking
/// arrays, lets the exact schema that broke a gateway pass the gate).
#[test]
fn a_buried_pattern_is_still_found() {
    // Built directly: `Tool::new` nests its argument under `properties`, where
    // every key is an argument name and no key is a keyword.
    for (name, schema) in [
        (
            "deep_pattern",
            serde_json::json!({"a": {"b": {"c": {"d": {"e": {"pattern": "^x"}}}}}}),
        ),
        (
            "anyof_pattern",
            serde_json::json!({"anyOf": [{"type": "string", "pattern": "^y"}]}),
        ),
        (
            "allof_items_pattern",
            serde_json::json!({"allOf": [{"items": [{"pattern": "^z"}]}]}),
        ),
        (
            "defs_ref_pattern",
            serde_json::json!({"$defs": {"s": {"pattern": "^w"}}, "$ref": "#/$defs/s"}),
        ),
    ] {
        let mut buried = tools();
        buried.pop();
        buried.push(Tool {
            name,
            target: Target::Any,
            group: Group::Contract,
            capability: None,
            description: "A tool whose regex is buried in a combinator.",
            changes_target: false,
            schema,
        });
        assert!(
            matches!(check_catalog(buried), Err(BudgetError::PatternRegex { tool }) if tool == name),
            "{name}: a pattern in a combinator's array must still be found"
        );
    }
}

/// The wire weighs what the PR says it weighs. A report that hard-codes its
/// numbers, or a catalog that grew, moves this.
///
/// mutate: report-hardcoded (a `BudgetReport` with literal counts passes every
/// shape test and tells the gateway nothing about the body it will carry).
#[test]
fn the_wire_weighs_what_it_says() {
    let report = check().unwrap();
    assert_eq!(report.tools, 22);
    assert_eq!(report.registered_by_default, 19);
    assert_eq!(report.total_bytes, 11192, "all 22 tools on the wire");
    // 17: the fresh session cannot call live_stacks / live_trace (they need Trace).
    assert_eq!(
        report.default_bytes, 8908,
        "the 17 a fresh session can call"
    );
}

/// A golden snapshot of the whole wire list. One file pins every schema: a
/// tool that quietly loses `additionalProperties`, gains an `addr_range` bound,
/// or has any value edited fails here, and the diff is the review.
///
/// mutate: schema-edited (any change to any tool's schema changes the snapshot).
#[test]
fn the_wire_list_matches_its_snapshot() {
    let body = String::from_utf8(wire_tools(&tools(), false).unwrap()).unwrap();
    let snapshot = include_str!("../snapshots/tools-list.json");
    if body != snapshot {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/snapshots/tools-list.fresh.json"
            ),
            &body,
        )
        .expect("write the fresh snapshot");
        panic!(
            "the wire list moved; diff snapshots/tools-list.fresh.json against snapshots/tools-list.json"
        );
    }
}

/// The gate a transport actually consults takes the session's grant. A write
/// tool reaches the list only when the grant names its capability; with the
/// read-only grant, it does not. So does a tool that stops threads:
/// `registered_for` follows the grant, and a fresh session does not hold `Trace`.
///
/// mutate: grant-ignored (a `registered_for` that answers like the default
/// hands every session the means to write before any capability was granted).
#[test]
fn the_grant_decides_which_tools_a_session_sees() {
    let read_only = Grant::read_only();
    let writer = Grant::read_only().with(Capability::WriteMemory);
    let tracer = Grant::read_only().with(Capability::Trace);
    for tool in tools() {
        let executes = matches!(tool.name, "write_apply" | "freeze_ctl" | "hook_ctl");
        let stops = matches!(tool.name, "live_stacks" | "live_trace");
        assert_eq!(
            tool.registered_for(&read_only),
            !(executes || stops),
            "{}",
            tool.name
        );
        if stops {
            assert!(
                tool.registered_by_default(),
                "{} executes no change: the static label holds",
                tool.name
            );
            assert!(tool.registered_for(&tracer), "{} with Trace", tool.name);
        }
    }
    let write_apply = tools()
        .into_iter()
        .find(|t| t.name == "write_apply")
        .unwrap();
    assert!(!write_apply.registered_for(&read_only));
    assert!(write_apply.registered_for(&writer));
    // Freeze needs its own capability, not write-memory.
    assert!(!tools()
        .iter()
        .find(|t| t.name == "freeze_ctl")
        .unwrap()
        .registered_for(&writer));
    // A hook is written through the host's writer, so write-memory is what the
    // gate asks. Install-hook alone is what the handshake asks the payload; it
    // does not let a session reach hook_ctl.
    assert!(tools()
        .iter()
        .find(|t| t.name == "hook_ctl")
        .unwrap()
        .registered_for(&writer));
    let hook_only = Grant::read_only().with(Capability::InstallHook);
    assert!(!tools()
        .iter()
        .find(|t| t.name == "hook_ctl")
        .unwrap()
        .registered_for(&hook_only));
}

/// No tool gates on a capability that belongs to the payload, not the
/// session. `Inject` is not on this face at all — the ruling keeps it behind
/// the host/CLI switch. `InstallHook` is what a payload declares about itself;
/// the handshake asks that, and gating a tool on it showed a session a tool
/// it could not use — the host writes a hook through the writer, so the gate
/// must ask `WriteMemory`. `StackSnapshot` is a payload declaration the same
/// way. Whatever the grant, no tool requires these.
///
/// mutate: payload-capability-gate (a tool gated on `Inject` puts remote
/// injection one `tools/call` away; one gated on `InstallHook` is shown to a
/// session that cannot write the hook in).
#[test]
fn no_tool_gates_on_a_payload_capability() {
    const PAYLOAD_CAPABILITIES: [Capability; 3] = [
        Capability::Inject,
        Capability::InstallHook,
        Capability::StackSnapshot,
    ];
    for tool in tools() {
        for capability in PAYLOAD_CAPABILITIES {
            assert_ne!(
                tool.capability,
                Some(capability),
                "{}: {} is the payload's to declare, not a session's to be granted",
                tool.name,
                capability.as_str()
            );
        }
        assert!(
            !tool.description.to_lowercase().contains("inject"),
            "{}: the description must not offer injection either",
            tool.name
        );
    }
}

/// The regex gate knows schema from data: a *property named* `pattern` is an
/// argument, `enum`/`const`/`default` hold values, and neither is a regex.
/// `patternProperties` and references are refused outright — a reference makes
/// every ceiling here a ceiling on the shell, with the client resolving the rest.
#[test]
fn the_gate_knows_schema_from_data() {
    // Build the Tool directly: `Tool::new` wraps its argument under `properties`,
    // which would turn every keyword here into an argument name.
    let fine = |schema: serde_json::Value| {
        let mut catalog = tools();
        catalog.pop();
        catalog.push(Tool {
            target: Target::Any,
            name: "probe",
            group: Group::Contract,
            capability: None,
            description: "A probe.",
            changes_target: false,
            schema,
        });
        check_catalog(catalog).is_ok()
    };
    // A property that happens to be called `pattern`: an argument, not a regex.
    assert!(fine(
        serde_json::json!({"properties": {"pattern": {"type": "string"}}})
    ));
    // Data positions may contain the word.
    assert!(fine(serde_json::json!({"enum": ["pattern", "$ref"]})));
    assert!(fine(serde_json::json!({"const": "pattern"})));
    assert!(fine(serde_json::json!({"default": {"pattern": "x"}})));
    // The closed-world guard every tool uses.
    assert!(fine(serde_json::json!({"additionalProperties": false})));
    // A regex map with no key named `pattern`.
    assert!(!fine(
        serde_json::json!({"patternProperties": {"^[a-z]+$": {"type": "string"}}})
    ));
    // References, near or far.
    assert!(!fine(
        serde_json::json!({"$ref": "https://example.invalid/schemas/pat.json"})
    ));
    assert!(!fine(
        serde_json::json!({"$ref": "#/$defs/p", "$defs": {"p": {"type": "string"}}})
    ));
    assert!(!fine(serde_json::json!({"$dynamicRef": "#p"})));
    // A subschema under additionalProperties.
    assert!(!fine(
        serde_json::json!({"additionalProperties": {"pattern": "^x"}})
    ));
}

/// The two byte ceilings bite on their own. A catalog whose heaviest schema is
/// over the per-tool ceiling, or whose whole wire is over the total, is
/// refused — and neither is reachable from the shipped catalog, so each is
/// built here and sent through the gate.
///
/// mutate: byte-ceilings-removed (turning either comparison off lets a schema
/// or a list grow past the ceiling the incident set).
#[test]
fn the_byte_ceilings_bite_on_their_own() {
    // One schema over the per-tool ceiling: a description-length string is
    // cheap to build and weighs exactly what it says.
    let fat = Tool {
        target: Target::Any,
        name: "fat",
        group: Group::Contract,
        capability: None,
        description: "A schema over the per-tool ceiling.",
        changes_target: false,
        schema: serde_json::json!({ "blob": "x".repeat(MAX_SCHEMA_BYTES) }),
    };
    let mut catalog = tools();
    catalog.pop();
    catalog.push(fat);
    assert!(matches!(
        check_catalog(catalog),
        Err(BudgetError::SchemaTooLarge { tool, .. }) if tool == "fat"
    ));

    // The whole wire over the total: the heaviest legal catalog — every tool
    // at the count, schema and description ceilings at once — weighs ~102 KiB.
    // The blob is sized so the *serialised* schema stays under, not the raw
    // string; the wrapper adds bytes, and so do name and description.
    let mut heavy = Vec::new();
    let heavy_description: &'static str =
        Box::leak("d".repeat(MAX_DESCRIPTION_CHARS).into_boxed_str());
    // Find the blob length whose *serialised* schema is exactly at the ceiling:
    // the check is `>`, so a schema of exactly MAX_SCHEMA_BYTES is legal.
    let blob_len = (0..MAX_SCHEMA_BYTES)
        .find(|n| {
            serde_json::json!({ "blob": "y".repeat(*n) })
                .to_string()
                .len()
                == MAX_SCHEMA_BYTES
        })
        .expect("some blob lands exactly on the ceiling");
    for i in 0..(MAX_TOOLS - 1) {
        let candidate = Tool {
            target: Target::Any,
            name: Box::leak(format!("heavy_{i}").into_boxed_str()),
            group: Group::Contract,
            capability: None,
            description: heavy_description,
            changes_target: false,
            schema: serde_json::json!({ "blob": "y".repeat(blob_len) }),
        };
        assert_eq!(
            candidate.schema.to_string().len(),
            MAX_SCHEMA_BYTES,
            "each heavy tool sits exactly at the per-tool ceiling"
        );
        heavy.push(candidate);
    }
    // And the whole is over the total: the heaviest legal catalog weighs ~102 KiB.
    assert!(wire_tools(&heavy, false).unwrap().len() > MAX_TOTAL_BYTES);
    assert!(matches!(
        check_catalog(heavy),
        Err(BudgetError::TooManyBytes { .. })
    ));
}

/// A property whose *name* spells a map keyword is still a property, and its
/// value is still a schema. The first walker conflated "a name → schema map"
/// with "a schema" in one boolean, so a property called `properties` — natural
/// for a contract-shaped tool — had its value read as a map and never checked.
/// Four shapes escaped through that; each is pinned here.
///
/// mutate: name-read-as-map (walking a map's values as maps again lets a
/// property called `properties` hide a regex or a reference behind its name).
#[test]
fn a_name_that_spells_a_keyword_is_still_a_name() {
    for (name, schema) in [
        (
            "prop_named_properties_pattern",
            serde_json::json!({"properties": {"properties": {"pattern": "^a"}}}),
        ),
        (
            "prop_named_properties_ref",
            serde_json::json!({"properties": {"properties": {"$ref": "https://example.invalid/x"}}}),
        ),
        (
            "defs_named_definitions_pattern",
            serde_json::json!({"$defs": {"definitions": {"pattern": "^a"}}}),
        ),
        (
            "prop_named_patternProperties",
            serde_json::json!({"properties": {"patternProperties": {"patternProperties": {"^a": {"type": "string"}}}}}),
        ),
    ] {
        let mut catalog = tools();
        catalog.pop();
        catalog.push(Tool {
            target: Target::Any,
            name,
            group: Group::Contract,
            capability: None,
            description: "A tool whose argument is named like a keyword.",
            changes_target: false,
            schema,
        });
        assert!(
            matches!(check_catalog(catalog), Err(BudgetError::PatternRegex { tool }) if tool == name),
            "{name}: a property named like a keyword must still have its schema walked"
        );
    }
}

/// `additionalProperties` is not a regex and not a reference. `true` is the
/// explicit open world, `false` the closed one every tool uses, and a schema
/// is a subschema — only what is *inside* that subschema can be refused.
///
/// mutate: M18 (treating `additionalProperties` itself as a
/// refusal rejects every open-world schema and lies about why).
#[test]
fn additional_properties_is_not_a_refusal() {
    let fine = |schema: serde_json::Value| {
        let mut catalog = tools();
        catalog.pop();
        catalog.push(Tool {
            target: Target::Any,
            name: "probe",
            group: Group::Contract,
            capability: None,
            description: "A probe.",
            changes_target: false,
            schema,
        });
        check_catalog(catalog).is_ok()
    };
    assert!(fine(serde_json::json!({"additionalProperties": true})));
    assert!(fine(serde_json::json!({"additionalProperties": false})));
    assert!(fine(
        serde_json::json!({"additionalProperties": {"type": "string"}})
    ));
    assert!(!fine(
        serde_json::json!({"additionalProperties": {"pattern": "^x"}})
    ));
}

/// The refusal comes from the key that carries it, not from the schema being
/// non-empty: a schema with siblings — `type`, `properties` with a clean
/// argument, and one argument whose subschema hides a regex — is refused for
/// that argument alone. A walker that demands *every* key refuse (`.all`)
/// passes this; one that checks *any* (`.any`) catches it.
///
/// mutate: all-keys-must-refuse (an `.all` over keys lets every real schema
/// through, since `type` and `description` never carry a regex).
#[test]
fn a_refusal_among_siblings_is_still_a_refusal() {
    let schema = serde_json::json!({
        "type": "object",
        "description": "Looks clean.",
        "properties": {
            "clean": {"type": "string"},
            "guilty": {"type": "string", "pattern": "^x"}
        },
        "required": ["clean"]
    });
    let mut catalog = tools();
    catalog.pop();
    catalog.push(Tool {
        target: Target::Any,
        name: "siblings",
        group: Group::Contract,
        capability: None,
        description: "A tool with one guilty argument among clean siblings.",
        changes_target: false,
        schema,
    });
    assert!(matches!(
        check_catalog(catalog),
        Err(BudgetError::PatternRegex { tool }) if tool == "siblings"
    ));
}

/// The map keywords JSON Schema has, not only the four the first fix named.
/// `dependentSchemas` and draft-07 `dependencies` are name → schema maps too,
/// and a property behind them was escaping; a definition named `pattern` under
/// them was being refused. Both directions are pinned, for each map keyword.
///
/// mutate: map-keywords-narrow (a walker that knows four of the six map
/// keywords lets a regex hide behind the other two, and refuses a definition
/// named `pattern` under them).
#[test]
fn every_map_keyword_is_a_map_in_both_directions() {
    const MAPS: [&str; 6] = [
        "properties",
        "$defs",
        "definitions",
        "patternProperties",
        "dependentSchemas",
        "dependencies",
    ];
    let probe = |schema: serde_json::Value| {
        let mut catalog = tools();
        catalog.pop();
        catalog.push(Tool {
            target: Target::Any,
            name: "probe",
            group: Group::Contract,
            capability: None,
            description: "A probe.",
            changes_target: false,
            schema,
        });
        check_catalog(catalog).is_ok()
    };
    for map in MAPS {
        if map == "patternProperties" {
            // The keyword is a regex map in itself; refused before any name is read.
            assert!(
                !probe(serde_json::json!({ map: { "^a": { "type": "string" } } })),
                "patternProperties is refused as a whole"
            );
            continue;
        }
        // A regex behind a name that spells a map keyword is refused.
        assert!(
            !probe(serde_json::json!({ map: { "properties": { "pattern": "^a" } } })),
            "{map}: a regex behind a keyword-spelled name must be refused"
        );
        // A regex behind an ordinary name is refused.
        assert!(
            !probe(serde_json::json!({ map: { "x": { "$ref": "https://example.invalid" } } })),
            "{map}: a reference behind an ordinary name must be refused"
        );
        // `patternProperties` is itself a regex map — the whole keyword is
        // refused, so nothing under it can be clean. For the other five, a
        // definition named `pattern` is a definition, and a clean value under
        // a keyword-spelled name is clean.
        assert!(
            probe(serde_json::json!({ map: { "pattern": { "type": "string" } } })),
            "{map}: a name that spells `pattern` is a name"
        );
        assert!(
            probe(serde_json::json!({ map: { "definitions": { "type": "string" } } })),
            "{map}: a clean schema under a keyword-spelled name is clean"
        );
    }
    // `dependentRequired` holds names, not schemas: a name that spells a
    // regex keyword is a name.
    assert!(probe(
        serde_json::json!({ "dependentRequired": { "pattern": ["x"] } })
    ));
}

/// `additionalProperties` carrying a reference is refused — the subschema is
/// walked — and a *property named* `additionalProperties` is a property.
///
/// mutate: M20 (not walking the subschema lets a reference in
/// through the open-world keyword).
#[test]
fn additional_properties_is_walked_not_refused() {
    let probe = |schema: serde_json::Value| {
        let mut catalog = tools();
        catalog.pop();
        catalog.push(Tool {
            target: Target::Any,
            name: "probe",
            group: Group::Contract,
            capability: None,
            description: "A probe.",
            changes_target: false,
            schema,
        });
        check_catalog(catalog).is_ok()
    };
    assert!(!probe(
        serde_json::json!({"additionalProperties": {"$ref": "https://example.invalid"}})
    ));
    assert!(probe(
        serde_json::json!({"properties": {"additionalProperties": {"type": "string"}}})
    ));
}

/// The shape gate, leg by leg. Each case is one keyword the catalogue
/// uses; the guard test below pins that this list stays complete.
///
/// mutate: M60 (an integer above i64::MAX is refused) - the u64 case is
/// what catches it; M61 (maximum is not enforced) - the over-maximum
/// case; M62 (the root is not checked to be an object).
#[test]
fn check_arguments_enforces_each_keyword_it_implements() {
    let tool = Tool::new(
        "probe",
        Group::StaticFacts,
        Some(kotama_proto::Capability::ReadMemory),
        "probe",
        serde_json::json!({
            "s": {"type": "string", "enum": ["a", "b"]},
            "n": {"type": "integer", "minimum": 1, "maximum": 65536},
            "arr": {"type": "array", "items": {"type": "integer"}, "minItems": 2, "maxItems": 2},
            "flag": {"type": "boolean"},
            "opt": {"type": "string"},
        }),
        &["s", "n", "arr"],
        false,
    );
    let ok = serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2], "flag": true });
    assert_eq!(check_arguments(&tool, &ok), None);
    let ok_false = serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2], "flag": false });
    assert_eq!(check_arguments(&tool, &ok_false), None);
    // A number above i64::MAX is an integer too (the full u64 range) - both as
    // a bounded property (the maximum must still hold) and as an array item.
    let big = serde_json::json!({ "s": "a", "n": u64::MAX, "arr": [1, u64::MAX] });
    let violation = check_arguments(&tool, &big).expect("u64::MAX is above the maximum of n");
    assert!(violation.contains("n is at most 65536"), "{violation}");
    let bounded = serde_json::json!({ "s": "a", "n": 1, "arr": [1, u64::MAX] });
    assert_eq!(
        check_arguments(&tool, &bounded),
        None,
        "u64::MAX is an integer item"
    );
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({ "s": "c", "n": 1, "arr": [1, 2] }),
            "s is one of",
        ),
        (
            serde_json::json!({ "s": "a", "n": 0, "arr": [1, 2] }),
            "n is at least 1",
        ),
        (
            serde_json::json!({ "s": "a", "n": 65537, "arr": [1, 2] }),
            "n is at most 65536",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1] }),
            "arr has at least 2 items",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2, 3] }),
            "arr has at most 2 items",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1, "x"] }),
            "arr[1] is a integer",
        ),
        (
            serde_json::json!({ "s": "a", "n": "1", "arr": [1, 2] }),
            "n is a integer, not a string",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": 5 }),
            "arr is a array, not a number",
        ),
        (
            serde_json::json!({ "s": 1, "n": 1, "arr": [1, 2] }),
            "s is a string, not a number",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2], "flag": "yes" }),
            "flag is a boolean, not a string",
        ),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2], "flag": 1 }),
            "flag is a boolean, not a number",
        ),
        (serde_json::json!({ "s": "a", "n": 1 }), "needs arr"),
        (
            serde_json::json!({ "s": "a", "n": 1, "arr": [1, 2], "extra": 1 }),
            "is not an argument",
        ),
    ];
    for (arguments, expected) in cases {
        let violation =
            check_arguments(&tool, &arguments).unwrap_or_else(|| panic!("accepted: {arguments}"));
        assert!(violation.contains(expected), "{arguments}: {violation}");
    }
    // The root must be an object.
    for root in [
        serde_json::json!("x"),
        serde_json::json!([]),
        serde_json::json!(1),
        serde_json::json!(null),
    ] {
        let violation = check_arguments(&tool, &root).expect("a non-object root is refused");
        assert!(
            violation.contains("arguments are an object"),
            "{root}: {violation}"
        );
    }
}

/// The catalogue uses no keyword the gate does not implement. A new keyword
/// added to a schema would otherwise be silently unchecked while the gate's
/// documentation still called itself complete.
#[test]
fn the_catalogue_uses_no_keyword_the_gate_does_not_implement() {
    const IMPLEMENTED: &[&str] = &[
        "type", "enum", "minimum", "maximum", "items", "minItems", "maxItems",
    ];
    fn walk_schema(value: &serde_json::Value, offender: &mut Option<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    // `properties` maps names to schemas: the names are not
                    // keywords, the schemas are walked.
                    if key == "properties" {
                        if let serde_json::Value::Object(named) = child {
                            for schema in named.values() {
                                walk_schema(schema, offender);
                            }
                        }
                        continue;
                    }
                    // Structural keywords of the subset: walked into.
                    if matches!(
                        key.as_str(),
                        "required" | "additionalProperties" | "items" | "description" | "type"
                    ) {
                        walk_schema(child, offender);
                        continue;
                    }
                    if !IMPLEMENTED.contains(&key.as_str()) && offender.is_none() {
                        *offender = Some(key.clone());
                    }
                    walk_schema(child, offender);
                }
            }
            serde_json::Value::Array(items) => {
                items.iter().for_each(|item| walk_schema(item, offender))
            }
            _ => {}
        }
    }
    for tool in tools() {
        let mut offender = None;
        walk_schema(&tool.schema, &mut offender);
        assert_eq!(
            offender, None,
            "{}: a keyword the gate does not implement",
            tool.name
        );
    }
    // The type names the gate implements, too: a value it does not know
    // would fall through its `_ => true` arm and go unchecked.
    const TYPES: &[&str] = &["object", "string", "integer", "array", "boolean"];
    fn walk_types(value: &serde_json::Value, offender: &mut Option<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    if key == "type" {
                        if let Some(name) = child.as_str() {
                            if !TYPES.contains(&name) && offender.is_none() {
                                *offender = Some(name.to_string());
                            }
                        }
                    }
                    walk_types(child, offender);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|i| walk_types(i, offender)),
            _ => {}
        }
    }
    for tool in tools() {
        let mut offender = None;
        walk_types(&tool.schema, &mut offender);
        assert_eq!(
            offender, None,
            "{}: a type the gate does not implement",
            tool.name
        );
    }
    // And where each type may sit: the root is an object, a property is a scalar
    // or an array, and array items are the two types the array arm checks.
    // Anything else would reach the gate and fall through without a check.
    for tool in tools() {
        let schema = &tool.schema;
        assert_eq!(
            schema["type"],
            serde_json::json!("object"),
            "{}: root",
            tool.name
        );
        if let Some(properties) = schema["properties"].as_object() {
            for (name, property) in properties {
                let Some(kind) = property["type"].as_str() else {
                    continue;
                };
                assert!(
                    matches!(kind, "string" | "integer" | "array" | "boolean"),
                    "{}: property {name} is a {kind} the gate would not check",
                    tool.name
                );
                if kind == "array" {
                    let item = property["items"]["type"].as_str().unwrap_or("");
                    assert!(
                        matches!(item, "string" | "integer"),
                        "{}: items of {name} are {item}, not checked",
                        tool.name
                    );
                }
            }
        }
    }
}

/// A tool bound to a process serves a process and not a file; a tool of
/// either kind serves both. The catalog's own tools carry the binding: the
/// thirteen that need a process say so, and the rest serve either.
#[test]
fn a_process_tool_serves_a_process_and_not_a_file() {
    let process_tools: Vec<&str> = crate::tools()
        .iter()
        .filter(|tool| tool.target == Target::Process)
        .map(|tool| tool.name)
        .collect();
    let mut sorted = process_tools.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        [
            "freeze_ctl",
            "hook_ctl",
            "hook_plan",
            "live_modules",
            "live_read",
            "live_stacks",
            "live_trace",
            "ptr_scan",
            "scan_next",
            "scan_start",
            "snapshot_diff",
            "write_apply",
            "write_plan",
        ],
        "the process-bound tools, by name",
    );
    for tool in crate::tools() {
        match tool.target {
            Target::Process => {
                assert!(tool.serves_target(Target::Process), "{}", tool.name);
                assert!(!tool.serves_target(Target::File), "{}", tool.name);
                assert!(!tool.serves_target(Target::Any), "{}", tool.name);
            }
            Target::Any => {
                assert!(tool.serves_target(Target::Process), "{}", tool.name);
                assert!(tool.serves_target(Target::File), "{}", tool.name);
                assert!(tool.serves_target(Target::Any), "{}", tool.name);
            }
            Target::File => unreachable!("no tool is bound to the file kind alone"),
        }
    }
}
