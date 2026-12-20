//! The catalog is checked against its budgets as data. These pin that the
//! shipped catalog passes, that each limit bites, and that write tools stay
//! out of the default list.

use super::*;

/// The shipped catalog is under every ceiling, and reports what it weighs.
///
/// mutate: budgets-not-checked (a `check` that always returns `Ok` lets the
/// face creep back toward the ~798 KB that broke a gateway).
#[test]
fn the_catalog_is_within_budget() {
    let report = check().unwrap_or_else(|error| panic!("the catalog broke its budget: {error}"));
    assert!(report.tools <= MAX_TOOLS, "{} tools", report.tools);
    assert_eq!(report.tools, 23, "the design's 23, in six groups");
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

/// Write-class tools are declared but not in the default list: only the
/// read-only set is registered without a grant.
///
/// mutate: writes-registered-by-default (every tool in `tools/list` hands an
/// agent the means to write before any capability was granted).
#[test]
fn write_tools_are_not_registered_by_default() {
    let all = tools();
    for tool in &all {
        // The two *_plan tools carry a write-class capability but only compute;
        // they are registered because they change nothing. The three that
        // execute a change are not.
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
        report.registered_by_default, 20,
        "20 in the default list: every read-only tool plus the two plan precursors (they only compute); the three that execute a change are not"
    );
}

/// Every tool's schema has no `pattern` key at any depth — the incident's
/// exact trigger.
///
/// mutate: pattern-allowed (a `has_pattern` that returns false lets a regex
/// through to the gateway that rated it as an attack).
#[test]
fn no_schema_carries_a_pattern_regex() {
    for tool in tools() {
        let text = tool.schema.to_string();
        assert!(!text.contains("\"pattern\""), "{}: {}", tool.name, text);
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
    while many.len() <= MAX_TOOLS {
        many.push(Tool::new(
            "filler",
            Group::Contract,
            None,
            "A filler tool to exceed the ceiling.",
            serde_json::json!({}),
            &[],
        ));
    }
    assert!(matches!(
        check_catalog(many),
        Err(BudgetError::TooManyTools { count: 25, max: 24 })
    ));

    // A description over the limit.
    let mut long = tools();
    let long_text: &'static str = Box::leak("x".repeat(MAX_DESCRIPTION_CHARS + 1).into_boxed_str());
    long.push(Tool::new(
        "long_desc",
        Group::Contract,
        None,
        long_text,
        serde_json::json!({}),
        &[],
    ));
    assert!(matches!(
        check_catalog(long),
        Err(BudgetError::DescriptionTooLong { .. })
    ));

    // A pattern in a schema.
    let mut with_pattern = tools();
    with_pattern.push(Tool::new(
        "bad_pattern",
        Group::Contract,
        None,
        "A tool with a regex.",
        serde_json::json!({"x": {"type": "string", "pattern": "^a+$"}}),
        &[],
    ));
    assert!(matches!(
        check_catalog(with_pattern),
        Err(BudgetError::PatternRegex { tool }) if tool == "bad_pattern"
    ));

    // A duplicate name.
    let mut duplicate = tools();
    duplicate.push(Tool::new(
        "session_open",
        Group::Contract,
        None,
        "A second tool with a taken name.",
        serde_json::json!({}),
        &[],
    ));
    assert!(matches!(
        check_catalog(duplicate),
        Err(BudgetError::DuplicateName { name }) if name == "session_open"
    ));

    // An empty description.
    let mut empty = tools();
    empty.push(Tool::new(
        "empty_desc",
        Group::Contract,
        None,
        "",
        serde_json::json!({}),
        &[],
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
    assert!(MAX_TOOLS == 24);
    assert!(MAX_TOTAL_BYTES < 100 * 1024);
    assert!(
        MAX_TOTAL_BYTES * 8 < 798 * 1024,
        "at least eight times under the incident"
    );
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
