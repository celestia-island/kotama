//! The committed `.ts` is a build artefact of the `kotama.cfg/1` DTOs in [`crate::cfg`].
//! These pin that it is current, that the wire shape matches `docs/kotama.cfg.md`
//! (addresses as `0x%x` strings, short-name open enums), and that the optional
//! fields are optional on both sides of the line.

// Imported from the crate root on purpose: these `pub use`s are the public
// surface, and a dropped re-export has to fail the build. That is the check:
// it needs no mutant, and the spec's note says so.
use crate::{
    default_out_dir, export_bindings, BoundsJson, CfgJson, EdgeJson, FunctionMetaJson, HoleJson,
    LayoutJson, ModuleJson, NodeJson, PageJson, SymbolJson, TableSlotJson, TerminatorJson,
};
use crate::{schema_of, CONTRACT_NAMES};
use crate::{FunctionRowJson, FunctionsJson, HexJson, PseudoJson, ScanJson, SegmentJson};
use std::collections::BTreeMap;
use std::path::Path;
use ts_rs::TS;

fn fresh_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kotama-contract-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn read_dir(dir: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with(".ts") {
            // Line endings normalised to LF: a Windows checkout with
            // `core.autocrlf=true` hands the committed bindings back with CRLF,
            // and the drift test compares content, not checkout configuration
            // (`export_bindings` always writes LF; a genuine drift differs in
            // more than the line endings).
            let text = std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n");
            files.insert(name, text);
        }
    }
    files
}

fn committed() -> BTreeMap<String, String> {
    read_dir(&default_out_dir())
}

/// The bindings as the Rust emits them right now, not as they were last
/// committed. Every test that pins a declared shape reads these: a `#[ts]` or
/// serde attribute changes what is emitted, and a committed file cannot show
/// that. Only the drift test and the header test read `committed()`: the first
/// needs both copies to compare, the second is about the committed directory.
fn exported(tag: &str) -> BTreeMap<String, String> {
    // The tag keeps parallel tests apart: two callers sharing one directory
    // would race between one reading and the other deleting it. A caller may
    // pass a module path, and `:` is not a legal path component on Windows - it
    // is the drive and alternate-stream separator - so it is replaced.
    let tag = tag.replace(':', "-");
    let tmp = fresh_dir(&format!("exported-{tag}"));
    export_bindings(&tmp).unwrap();
    let live = read_dir(&tmp);
    std::fs::remove_dir_all(&tmp).ok();
    live
}

/// The committed bindings are what `export_bindings` writes today, byte for byte.
/// A DTO that moved and left its `.ts` behind — or a `.ts` edited by hand — fails
/// here, and `cargo run -p kotama-contract --example regen` is the fix.
///
/// A drift test that skipped the comparison would let the frontend compile
/// against a contract that no longer exists.
#[test]
fn the_bindings_are_current() {
    let fresh = exported(concat!(module_path!(), "::", line!()));
    let committed = committed();
    assert_eq!(
        fresh.keys().collect::<Vec<_>>(),
        committed.keys().collect::<Vec<_>>(),
        "the set of exported types moved; run the regen example"
    );
    for (name, fresh_text) in &fresh {
        assert_eq!(
            fresh_text, &committed[name],
            "{name} drifted from the DTOs; run the regen example"
        );
    }
}

/// Two exports in a row are identical, so `regen` is idempotent and the drift
/// test has a stable baseline.
#[test]
fn export_bindings_is_deterministic() {
    let a = fresh_dir("det-a");
    let b = fresh_dir("det-b");
    export_bindings(&a).unwrap();
    export_bindings(&b).unwrap();
    let left = read_dir(&a);
    let right = read_dir(&b);
    std::fs::remove_dir_all(&a).ok();
    std::fs::remove_dir_all(&b).ok();
    assert_eq!(left, right);
}

/// Every DTO is imported from the crate root here, so dropping a `pub use`
/// fails the build; no mutant is needed for that. They are the closures of `CfgJson`,
/// `FunctionsJson` and `PseudoJson`;
/// `every_field_has_the_documented_type` is what pins their field types.
#[test]
fn the_crate_root_names_every_type() {
    let names = [
        std::any::type_name::<CfgJson>(),
        std::any::type_name::<ModuleJson>(),
        std::any::type_name::<FunctionMetaJson>(),
        std::any::type_name::<BoundsJson>(),
        std::any::type_name::<PageJson>(),
        std::any::type_name::<NodeJson>(),
        std::any::type_name::<TerminatorJson>(),
        std::any::type_name::<EdgeJson>(),
        std::any::type_name::<TableSlotJson>(),
        std::any::type_name::<SymbolJson>(),
        std::any::type_name::<LayoutJson>(),
        std::any::type_name::<HoleJson>(),
        std::any::type_name::<FunctionsJson>(),
        std::any::type_name::<FunctionRowJson>(),
        std::any::type_name::<PseudoJson>(),
        std::any::type_name::<HexJson>(),
        std::any::type_name::<SegmentJson>(),
        std::any::type_name::<ScanJson>(),
    ];
    for name in names {
        assert!(
            name.starts_with("kotama_contract::cfg::")
                || name.starts_with("kotama_contract::functions::")
                || name.starts_with("kotama_contract::pseudo::")
                || name.starts_with("kotama_contract::hex::")
                || name.starts_with("kotama_contract::scan::"),
            "{name}: the DTOs live in this crate's cfg / functions / pseudo / hex / scan module"
        );
    }
}

/// `docs/kotama.cfg.md` says addresses are lower-case `0x%x` **strings** — a
/// 64-bit address does not fit a JavaScript number, and `JSON.parse` never
/// yields a `bigint`. No binding may promise `bigint` or a numeric address.
///
/// mutate: M1 (an address typed as a number) / M2 (a bounds limit as a number).
#[test]
fn addresses_are_strings_and_never_bigint() {
    // Exported now, not read from the committed copy: this pins what the Rust
    // emits today, so a `#[ts]` attribute that turns an address into a number
    // fails here, in the test that is about addresses, rather than only in
    // the drift test that is about staleness.
    let fresh = exported(concat!(module_path!(), "::", line!()));
    let get = |name: &str| {
        fresh
            .get(name)
            .unwrap_or_else(|| panic!("missing binding {name}"))
    };
    let node = get("NodeJson.ts");
    assert!(
        node.contains("start: string,"),
        "node start is an address string"
    );
    assert!(
        node.contains("end: string,"),
        "node end is an address string"
    );
    assert!(node.contains("id: string,"), "node id is an address string");
    let edge = get("EdgeJson.ts");
    assert!(edge.contains("from: string,"));
    assert!(edge.contains("to: string,"));
    assert!(edge.contains("insn: string,"));
    let bounds = get("BoundsJson.ts");
    assert!(
        bounds.contains("limit: string,"),
        "bounds limit is an address string"
    );
    for (name, text) in &fresh {
        assert!(
            !text.contains("bigint"),
            "{name}: JSON never carries a bigint"
        );
    }
}

/// The top-level shape is the `kotama.cfg/1` document from the doc, not the
/// in-memory CFG: `nodes[]` not `blocks[]`, `symbols`/`layout`/`incomplete` at
/// the top, `bounds{trust, limit}`, and a nested `table` on the edge.
///
/// mutate: M4 (the top-level `nodes` renamed).
#[test]
fn the_wire_shape_is_the_cfg_document() {
    let live = exported(concat!(module_path!(), "::", line!()));
    let binding = |name: &str| {
        live.get(name)
            .unwrap_or_else(|| panic!("missing binding {name}"))
    };
    let cfg = binding("CfgJson.ts");
    for field in [
        "schema: string,",
        "module: ModuleJson,",
        "function: FunctionMetaJson,",
        "page: PageJson,",
        "nodes: Array<NodeJson>,",
        "edges: Array<EdgeJson>,",
        "symbols: Array<SymbolJson>,",
        "layout: LayoutJson,",
        "incomplete: Array<HoleJson>,",
    ] {
        assert!(cfg.contains(field), "CfgJson.ts is missing {field}");
    }
    assert!(!cfg.contains("blocks:"), "the wire calls them nodes");
    let bounds = binding("BoundsJson.ts");
    assert!(bounds.contains("trust: string,"));
    assert!(bounds.contains("limit: string,"));
    let edge = binding("EdgeJson.ts");
    assert!(
        edge.contains("table?: TableSlotJson,"),
        "table is nested and optional"
    );
    assert!(
        edge.contains("external?: boolean,"),
        "external is omitted when false"
    );
    assert!(
        edge.contains("confidence?: number,"),
        "confidence is optional"
    );
}

/// The enums on the wire are open: `docs/kotama.cfg.md` says a consumer must
/// render an unknown short name rather than reject the document, so the TS type
/// is `string` and not a closed union.
#[test]
fn enums_are_open_strings_not_closed_unions() {
    let live = exported(concat!(module_path!(), "::", line!()));
    let binding = |name: &str| {
        live.get(name)
            .unwrap_or_else(|| panic!("missing binding {name}"))
    };
    let edge = binding("EdgeJson.ts");
    assert!(
        edge.contains("kind: string,"),
        "edge.kind is an open short name"
    );
    assert!(
        edge.contains("via: string,"),
        "edge.via is an open short name"
    );
    let terminator = binding("TerminatorJson.ts");
    assert!(terminator.contains("kind: string,"));
    let hole = binding("HoleJson.ts");
    assert!(hole.contains("reason: string,"));
    let symbol = binding("SymbolJson.ts");
    assert!(symbol.contains("kind: string,"));
    for (name, text) in &live {
        assert!(
            !text.contains("\"fallthrough\"") && !text.contains("\"cond-true\""),
            "{name}: an enum was closed into a union"
        );
    }
}

/// Fields that serde omits (`skip_serializing_if`) are optional (`?:`) in TS,
/// not `T | null`: an absent property is `undefined` at runtime.
///
/// mutate: M3 (an omitted field rendered as required).
#[test]
fn omitted_fields_are_optional_properties() {
    let live = exported(concat!(module_path!(), "::", line!()));
    let binding = |name: &str| {
        live.get(name)
            .unwrap_or_else(|| panic!("missing binding {name}"))
    };
    assert!(binding("NodeJson.ts").contains("branch_cond?: string,"));
    assert!(binding("TerminatorJson.ts").contains("mnemonic?: string,"));
    assert!(binding("TerminatorJson.ts").contains("target?: string,"));
    assert!(binding("HoleJson.ts").contains("insn?: string,"));
    // Fields that are always present but nullable stay `T | null`: `name` and `next`.
    assert!(binding("FunctionMetaJson.ts").contains("name: string | null,"));
    assert!(binding("PageJson.ts").contains("next: string | null,"));
    for (name, text) in &live {
        let nullable = text.matches("| null").count();
        assert!(
            nullable <= 2,
            "{name}: only name/next may be nullable, found {nullable} nullable fields"
        );
    }
}

/// Every binding carries the generator header, so a reader can see it is
/// generated and not hand-written.
#[test]
fn every_binding_says_it_is_generated() {
    for (name, text) in committed() {
        assert!(
            text.starts_with("// This file was generated by [ts-rs]"),
            "{name} does not carry the generator header"
        );
    }
}

/// The committed directory *is* the crate's `bindings/` (so `regen` — which
/// writes [`default_out_dir`] — is the one path that restores it).
#[test]
fn the_committed_dir_is_the_default_out_dir() {
    let dir = default_out_dir();
    assert!(dir.ends_with("bindings"), "{}", dir.display());
    assert!(dir.is_dir());
}
/// Every field of every DTO has the TypeScript type `docs/kotama.cfg.md` gives it.
///
/// The table is a transcription of `docs/kotama.cfg.md` — change the doc and this
/// table in the same commit. A field that changes type (an address becoming
/// `number`, a byte count becoming `bigint`, an open enum closing into a union)
/// fails by name, and a field that is added without a row here fails the count.
/// Like the drift test this reads a live export; what it adds is the per-field
/// table, so a regenerated binding with the wrong type fails here by name.
///
/// mutate: M1 / M2 / M3 / M4 (each changes one of these declarations).
#[test]
fn every_field_has_the_documented_type() {
    let expected: [(&str, &[&str]); 18] = [
        (
            "CfgJson.ts",
            &[
                "schema: string,",
                "module: ModuleJson,",
                "function: FunctionMetaJson,",
                "page: PageJson,",
                "nodes: Array<NodeJson>,",
                "edges: Array<EdgeJson>,",
                "symbols: Array<SymbolJson>,",
                "layout: LayoutJson,",
                "incomplete: Array<HoleJson>,",
            ],
        ),
        (
            "ModuleJson.ts",
            &[
                "id: string,",
                "container: string,",
                "arch: string,",
                "bitness: number,",
                // Optional: a live projection leaves it out (#258).
                "base?: string,",
            ],
        ),
        (
            "FunctionMetaJson.ts",
            &[
                "uri: string,",
                "rva: string,",
                "name: string | null,",
                "size: number,",
                "covered: number,",
                "size_inferred: boolean,",
                "truncated: boolean,",
                "evidence: Array<string>,",
                "bounds: BoundsJson,",
            ],
        ),
        ("BoundsJson.ts", &["trust: string,", "limit: string,"]),
        (
            "PageJson.ts",
            &[
                "cursor: string,",
                "blocks_total: number,",
                "blocks_returned: number,",
                "complete: boolean,",
                "next: string | null,",
            ],
        ),
        (
            "NodeJson.ts",
            &[
                "id: string,",
                "start: string,",
                "end: string,",
                "insn_count: number,",
                "terminator: TerminatorJson,",
                "branch_cond?: string,",
            ],
        ),
        (
            "TerminatorJson.ts",
            &[
                "kind: string,",
                "insn: string,",
                "mnemonic?: string,",
                "target?: string,",
            ],
        ),
        (
            "EdgeJson.ts",
            &[
                "from: string,",
                "to: string,",
                "kind: string,",
                "insn: string,",
                "via: string,",
                "external?: boolean,",
                "table?: TableSlotJson,",
                "confidence?: number,",
            ],
        ),
        (
            "TableSlotJson.ts",
            &["base: string,", "index: number,", "arms_dropped: number,"],
        ),
        (
            "SymbolJson.ts",
            &[
                "addr: string,",
                "name: string,",
                "kind: string,",
                "source: string,",
            ],
        ),
        (
            "LayoutJson.ts",
            &[
                "rank: { [key in string]: number },",
                "order: Array<string>,",
            ],
        ),
        (
            "HoleJson.ts",
            &["at: string,", "reason: string,", "insn?: string,"],
        ),
        (
            "FunctionsJson.ts",
            &[
                "schema: string,",
                "module: ModuleJson,",
                "count: number,",
                "functions: Array<FunctionRowJson>,",
            ],
        ),
        (
            "FunctionRowJson.ts",
            &[
                "rva: string,",
                "name: string | null,",
                "size: number,",
                "size_inferred: boolean,",
                "evidence: Array<string>,",
            ],
        ),
        (
            "PseudoJson.ts",
            &[
                "schema: string,",
                "module: ModuleJson,",
                "function: FunctionRowJson,",
                "uri: string,",
                "text: string,",
            ],
        ),
        (
            "HexJson.ts",
            &[
                "schema: string,",
                "module: ModuleJson,",
                "rva: string,",
                "len: number,",
                "bytes: string,",
                "segment: SegmentJson | null,",
            ],
        ),
        (
            "SegmentJson.ts",
            &[
                "rva: string,",
                "size: number,",
                "read: boolean,",
                "write: boolean,",
                "execute: boolean,",
            ],
        ),
        (
            "ScanJson.ts",
            &[
                "schema: string,",
                "scan_id: string,",
                "hits: Array<string>,",
                "count: number,",
                "truncated: boolean,",
                "unreadable_pages: number,",
            ],
        ),
    ];
    // A live export, for the same reason as the address test: this must see
    // what the Rust emits now, or a `#[ts]` attribute that changes a field's
    // declared type passes it untouched.
    let files = exported(concat!(module_path!(), "::", line!()));
    assert_eq!(
        files.len(),
        expected.len(),
        "a DTO file appeared or vanished"
    );
    for (file, declarations) in expected {
        let text = files
            .get(file)
            .unwrap_or_else(|| panic!("missing binding {file}"));
        for declaration in declarations {
            assert!(
                text.contains(declaration),
                "{file} is missing `{declaration}`"
            );
        }
        // `contains` catches a field that changed; counting declarations catches
        // one that was added without a row here. ts-rs separates fields with
        // `", "` and lets the last one share its line with ` };`, so count
        // segments, not lines. A declaration is an identifier, an optional `?`,
        // then `: `.
        let declared = text
            .lines()
            .flat_map(|line| line.split(", "))
            .filter(|segment| {
                let name = segment.split(": ").next().unwrap_or("");
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c == '_' || c == '?')
                    && name.chars().any(|c| c.is_ascii_lowercase())
            })
            .count();
        assert_eq!(
            declared,
            declarations.len(),
            "{file} has {declared} fields but the table lists {}",
            declarations.len()
        );
    }
}
/// The serde side of the optional fields: what `skip_serializing_if` omits is
/// absent from the JSON, and what is always present but nullable is `null`.
/// The TypeScript `?:` is only true if serde really omits the key.
///
/// mutate: M6 (the serde attribute dropped while the TS one stayed: the
/// bindings still say `?:`, but the JSON now carries a `null`).
#[test]
fn the_json_omits_what_serde_omits() {
    let node = NodeJson {
        id: "0x10".to_string(),
        start: "0x10".to_string(),
        end: "0x20".to_string(),
        insn_count: 1,
        terminator: TerminatorJson {
            kind: "return",
            insn: "0x1f".to_string(),
            mnemonic: None,
            target: None,
        },
        branch_cond: None,
    };
    let json = serde_json::to_string(&node).unwrap();
    // Addresses on the wire are strings, not numbers: a 64-bit address does
    // not fit a JavaScript number and `JSON.parse` never yields a bigint. The
    // Rust field is a `String`, but serde can still write it as a number - that
    // is the gap this assertion closes, and no TS binding can see it.
    // mutate: M7 (an address written to the wire as a number)
    assert!(
        json.contains(r#""start":"0x10""#),
        "start must be an address string on the wire: {json}"
    );
    assert!(json.contains(r#""end":"0x20""#), "end: {json}");
    assert!(json.contains(r#""id":"0x10""#), "id: {json}");
    assert!(!json.contains("branch_cond"), "omitted: {json}");
    assert!(!json.contains("mnemonic"));
    assert!(!json.contains("target"));

    let edge = EdgeJson {
        from: "0x10".to_string(),
        to: "0x20".to_string(),
        kind: "jump",
        insn: "0x1f".to_string(),
        via: "direct",
        external: false,
        table: None,
        confidence: None,
    };
    let json = serde_json::to_string(&edge).unwrap();
    // Same shape on every address-bearing DTO, so a serializer swapped onto
    // any one of them is caught here rather than only on the node.
    assert!(json.contains(r#""from":"0x10""#), "from: {json}");
    assert!(json.contains(r#""to":"0x20""#), "to: {json}");
    assert!(json.contains(r#""insn":"0x1f""#), "insn: {json}");
    assert!(!json.contains("external"), "false is omitted: {json}");
    assert!(!json.contains("table"));

    // Every `skip_serializing_if` field, not only the ones a sample happened to
    // carry: `confidence` and HoleJson's `insn` are omitted too.
    assert!(!json.contains("confidence"));
    let hole = HoleJson {
        at: "0x30".to_string(),
        reason: "decode-stop-invalid",
        insn: None,
    };
    let json = serde_json::to_string(&hole).unwrap();
    assert!(json.contains(r#""at":"0x30""#), "at: {json}");
    assert!(!json.contains("insn"), "{json}");

    // Always present, nullable: the key is there with `null`.
    let page = PageJson {
        cursor: "0x10".to_string(),
        blocks_total: 0,
        blocks_returned: 0,
        complete: true,
        next: None,
    };
    let json = serde_json::to_string(&page).unwrap();
    assert!(json.contains(r#""cursor":"0x10""#), "cursor: {json}");
    assert!(json.contains("\"next\":null"), "{json}");
}

/// The JSON the Rust actually writes has the types the bindings promise:
/// `count` and `size` are numbers, `name` is present (null when unknown), and
/// `evidence` is an array of strings. The TS table cannot see serde's output,
/// so this pins the wire side of the same structs.
///
/// mutate: M5 (count as a string), M6 (name skipped when null).
#[test]
fn functions_json_serialises_with_the_documented_types() {
    let document = FunctionsJson {
        schema: "kotama.functions/1",
        module: ModuleJson {
            id: "ab".repeat(32),
            container: "elf64",
            arch: "x86_64",
            bitness: 64,
            base: Some("0x0".to_string()),
        },
        count: 1,
        functions: vec![FunctionRowJson {
            rva: "0x1130".to_string(),
            name: None,
            size: 16,
            size_inferred: false,
            evidence: vec!["sym".to_string(), "eh_frame".to_string()],
        }],
    };
    let json: serde_json::Value = serde_json::to_value(&document).expect("serialises");
    assert_eq!(json["schema"], "kotama.functions/1");
    assert!(json["count"].is_number(), "count is a JSON number: {json}");
    assert_eq!(json["count"], 1);
    assert!(json["module"]["bitness"].is_number());
    let row = &json["functions"][0];
    assert!(
        row.as_object().expect("a row").contains_key("name"),
        "name is present even when null: {row}"
    );
    assert!(row["name"].is_null());
    assert_eq!(row["rva"], "0x1130");
    assert!(row["size"].is_number(), "size is a JSON number: {row}");
    assert!(row["size_inferred"].is_boolean());
    assert!(
        row["evidence"]
            .as_array()
            .expect("evidence array")
            .iter()
            .all(|name| name.is_string()),
        "evidence is an array of strings: {row}"
    );
}

/// `schema_of` answers each contract with a schema whose property order is the
/// DTO's declaration order - the hand-listed `fields` is held to the derived
/// schema, so a field added to a DTO without the list (or vice versa) is red.
///
/// mutate: M8 (two contracts answer with each other's schema) and
/// mutate: M9 (the list stops following the schema) - both are caught.
#[test]
fn schema_of_answers_each_contract_from_its_dto() {
    for name in CONTRACT_NAMES {
        let got = schema_of(name)
            .expect("derived at compile time")
            .unwrap_or_else(|| panic!("{name} is a contract"));
        assert_eq!(got.name, *name);
        assert_eq!(got.version, *name);
        let props = got.schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{name}: an object schema: {}", got.schema));
        // serde_json::Value maps are sorted by key by default; order is checked
        // through the declared `fields`, which must equal the key SET.
        let mut keys: Vec<&str> = props.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut listed = got.fields.clone();
        listed.sort_unstable();
        assert_eq!(keys, listed, "{name}: fields match the schema's properties");
        assert_eq!(
            got.schema["type"], "object",
            "{name}: the top level is an object"
        );
        // mutate: M11 (the schema closes the object: additionalProperties false)
        // Forward compatibility is the contract's rule (docs: a consumer MUST
        // ignore members it does not know), so the schema must NOT close the
        // object: `additionalProperties: false` would be the schema contradicting
        // the document it describes.
        assert_ne!(
            got.schema["additionalProperties"], false,
            "{name}: the schema leaves unknown members open"
        );
    }
    assert!(
        schema_of("kotama.cfg/2").expect("derives").is_none(),
        "an unknown version is not a contract"
    );
}

#[test]
fn the_contract_names_are_the_known_set() {
    assert_eq!(
        CONTRACT_NAMES,
        &[
            "kotama.cfg/1",
            "kotama.functions/1",
            "kotama.pseudo/1",
            "kotama.hex/1",
            "kotama.scan/1",
        ]
    );
}

/// The wire schemas have different shapes: a swap of any two is caught by
/// the property sets above, and this pins that they are not all one schema.
#[test]
fn the_four_schemas_are_distinct() {
    let sets: Vec<Vec<&str>> = CONTRACT_NAMES
        .iter()
        .map(|name| {
            let mut f = schema_of(name)
                .expect("derives")
                .expect("a contract")
                .fields;
            f.sort_unstable();
            f
        })
        .collect();
    for (i, a) in sets.iter().enumerate() {
        for b in &sets[i + 1..] {
            assert_ne!(a, b, "two contracts with the same field set");
        }
    }
}

/// The schema is where the wire says so: the address is a string (never a
/// number), and `segment` is any-of object-or-null - read off the derived
/// schema, not the rustdoc.
///
/// mutate: M13 (an address declared as a number: JSON.parse has no bigint) -
/// the first assertion is what catches it.
#[test]
fn the_schema_says_what_the_wire_says() {
    let hex = schema_of("kotama.hex/1").expect("derives").expect("hex");
    // An address is a string on the wire: JSON.parse has no bigint.
    assert_eq!(hex.schema["properties"]["rva"]["type"], "string");
    assert_eq!(hex.schema["properties"]["len"]["type"], "integer");
    let seg = &hex.schema["properties"]["segment"];
    assert!(
        seg.get("anyOf").is_some() || seg.get("oneOf").is_some(),
        "segment is object-or-null: {seg}"
    );
}

/// Each contract's schema carries a field only that contract has - pinned by
/// name, so two contracts answering with each other's schema is red (the
/// set-consistency checks above cannot see a swap: both sides move together).
///
/// mutate: M8 (two contracts answer with each other's schema) - this catches it.
#[test]
fn each_schema_carries_a_field_only_it_has() {
    let only = [
        ("kotama.cfg/1", "nodes"),
        ("kotama.functions/1", "functions"),
        ("kotama.pseudo/1", "text"),
        ("kotama.hex/1", "bytes"),
        ("kotama.scan/1", "hits"),
    ];
    for (name, field) in only {
        let got = schema_of(name).expect("derives").expect("a contract");
        assert!(
            got.schema["properties"].get(field).is_some(),
            "{name} carries {field}: {}",
            got.schema["properties"]
        );
        // ...and the others do not.
        for (other, _) in only.iter().filter(|(n, _)| *n != name) {
            let theirs = schema_of(other).expect("derives").expect("a contract");
            assert!(
                theirs.schema["properties"].get(field).is_none(),
                "{other} must not carry {field}: the schemas are not swapped"
            );
        }
    }
}

/// The schema's optional set equals the TypeScript's - at the top level and
/// in every nested definition: a field the TS binding marks `?:` is exactly a
/// field the schema leaves out of `required`. Both are derived from the same
/// DTO, and this pins that the generator describes the serializer (the wire) -
/// under schemars' default deserializer contract the two come out the wrong
/// way round (a field omitted when false is called required; one always
/// present is called optional). The first review's wrong `required`s sat
/// four to one in the nested definitions, so a top-level-only check would
/// have missed most of them.
///
/// mutate: M10 (the schema generated under the deserializer contract) - the
/// required set flips and this is the first to say so.
#[test]
fn the_schema_optional_set_matches_the_typescript_one() {
    let config = ts_rs::Config::default();
    // Every definition a schema may name in `$defs`, by its key (the Rust type
    // name) -> the TypeScript declaration of the same type.
    let decls: &[(&str, String)] = &[
        ("ModuleJson", ModuleJson::decl(&config)),
        ("FunctionMetaJson", FunctionMetaJson::decl(&config)),
        ("PageJson", PageJson::decl(&config)),
        ("NodeJson", NodeJson::decl(&config)),
        ("EdgeJson", EdgeJson::decl(&config)),
        ("HoleJson", HoleJson::decl(&config)),
        ("SymbolJson", SymbolJson::decl(&config)),
        ("BoundsJson", BoundsJson::decl(&config)),
        ("LayoutJson", LayoutJson::decl(&config)),
        ("TerminatorJson", TerminatorJson::decl(&config)),
        ("TableSlotJson", TableSlotJson::decl(&config)),
        ("FunctionRowJson", FunctionRowJson::decl(&config)),
        ("SegmentJson", SegmentJson::decl(&config)),
    ];
    for (name, top) in [
        ("kotama.cfg/1", CfgJson::decl(&config)),
        ("kotama.functions/1", FunctionsJson::decl(&config)),
        ("kotama.pseudo/1", PseudoJson::decl(&config)),
        ("kotama.hex/1", HexJson::decl(&config)),
        ("kotama.scan/1", ScanJson::decl(&config)),
    ] {
        let got = schema_of(name).expect("derives").expect("a contract");
        assert_optional_sets_agree(name, &got.schema, &top);
        let defs = got.schema["$defs"].as_object().cloned().unwrap_or_default();
        for (key, def) in &defs {
            let (_, decl) = decls
                .iter()
                .find(|(k, _)| k == key)
                .unwrap_or_else(|| panic!("{name}: `{key}` has no entry in the parity table"));
            assert_optional_sets_agree(&format!("{name} ${key}"), def, decl);
        }
    }
}

/// One schema node against one TypeScript declaration: `properties - required`
/// is exactly the set of `field?:` lines. The declaration's last field shares
/// its line with the closing `};`, so the line is trimmed of that too.
fn assert_optional_sets_agree(where_: &str, schema: &serde_json::Value, decl: &str) {
    let ts_optional: std::collections::BTreeSet<String> = decl
        .lines()
        .map(|line| line.trim().trim_end_matches("};").trim())
        .filter_map(|line| line.strip_suffix(','))
        .filter_map(|line| line.split_once("?:"))
        .map(|(field, _)| field.trim().to_string())
        .collect();
    let props: std::collections::BTreeSet<&str> = schema["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{where_}: an object schema: {schema}"))
        .keys()
        .map(String::as_str)
        .collect();
    let required: std::collections::BTreeSet<&str> = schema["required"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let schema_optional: std::collections::BTreeSet<String> =
        props.difference(&required).map(|f| f.to_string()).collect();
    assert_eq!(
        schema_optional, ts_optional,
        "{where_}: the schema's optional fields are the TypeScript's `?:` fields"
    );
}
