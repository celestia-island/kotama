//! The store's contract over the lacrymira command surface — against an
//! in-memory executor and against the real redb driver, so a bug in the key or
//! value encoding shows up whichever one is underneath.

use super::*;
use kotama::ModuleId;
use std::collections::BTreeMap;

fn module(byte: u8) -> ModuleId {
    ModuleId::from_bytes([byte; 32])
}

fn key(module_byte: u8, rva: u64) -> FuncKey {
    FuncKey::new(module(module_byte), rva)
}

/// A key whose module part is exactly 64 bytes but contains a multi-byte
/// character. This is the input the pre-fix length check let through before
/// slicing into the character, so it is the one case that pins the panic.
///
/// Shared by the refusal test and the length guard: two copies would drift,
/// and a 65-byte variant is refused by length alone and pins nothing.
const MULTI_BYTE_KEY: &str =
    "kotama://€aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1000";

fn named(name: &str) -> Annotation {
    Annotation {
        name: Some(name.to_string()),
        ..Annotation::default()
    }
}

/// An in-memory `Command::Kv` executor with redb's shape: `&self`, interior
/// mutability, the same namespace handling a driver applies.
///
/// `Scan` returns rows in **reverse key order, deterministically**. A driver
/// gives no ordering guarantee, so a test that only ever saw sorted rows could
/// not tell whether the store's sort was doing anything. The order must also not
/// be *random*: a `HashMap` here let a mutant with the sort deleted pass a
/// quarter of the time, which is a coin flip wearing a test's clothes.
#[derive(Default)]
struct MemoryExecutor {
    entries: std::sync::Mutex<BTreeMap<String, Value>>,
}

impl KvExecutor for MemoryExecutor {
    fn execute(&self, command: &Command) -> Result<Reply, LacrymiraError> {
        let Command::Kv { namespace, op } = command else {
            return Err(LacrymiraError::Config("only Command::Kv".to_string()));
        };
        assert_eq!(
            namespace, "kotama.annotations",
            "annotations stay in their namespace (a literal, so the store cannot
             drift and drag the assertion along)"
        );
        let mut entries = self.entries.lock().expect("not poisoned");
        match op {
            KvOp::Get { key } => Ok(Reply::Value(entries.get(&text(key)?).cloned())),
            KvOp::Set { key, value } => {
                entries.insert(text(key)?, value.clone());
                Ok(Reply::Unit)
            }
            KvOp::Delete { key } => {
                let removed = entries.remove(&text(key)?).is_some();
                Ok(Reply::Affected(u64::from(removed)))
            }
            KvOp::Scan { .. } => Ok(Reply::Entries(
                entries
                    .iter()
                    .rev()
                    .map(|(k, v)| (Value::Text(k.clone()), v.clone()))
                    .collect(),
            )),
            KvOp::Count { .. } => Ok(Reply::Affected(entries.len() as u64)),
        }
    }
}

impl MemoryExecutor {
    /// Write a raw row, bypassing the store, to plant a corrupt one.
    fn plant(&self, key: &str, value: Value) {
        self.entries
            .lock()
            .expect("not poisoned")
            .insert(key.to_string(), value);
    }
}

fn text(value: &Value) -> Result<String, LacrymiraError> {
    match value {
        Value::Text(text) => Ok(text.clone()),
        other => Err(LacrymiraError::Config(format!(
            "key is not text: {other:?}"
        ))),
    }
}

fn memory() -> LacrymiraStore<MemoryExecutor> {
    LacrymiraStore::new(MemoryExecutor::default())
}

/// A key round-trips: what was put is what comes back, and nothing else does.
///
/// MUT: key-ignored (a store that returns the only entry regardless of key
/// passes every test that writes just one).
#[test]
fn a_key_round_trips() {
    let mut store = memory();
    store.put(key(1, 0x1000), named("alpha")).unwrap();
    store.put(key(2, 0x2000), named("beta")).unwrap();

    assert_eq!(
        store.get(&key(1, 0x1000)).unwrap().unwrap().name.as_deref(),
        Some("alpha")
    );
    assert_eq!(
        store.get(&key(2, 0x2000)).unwrap().unwrap().name.as_deref(),
        Some("beta")
    );
    assert!(
        store.get(&key(3, 0x3000)).unwrap().is_none(),
        "an unwritten key is absent"
    );
}

/// An empty annotation removes the entry.
///
/// MUT: empty-kept (keeping empty entries makes `len` report rows that hold no
/// fact).
#[test]
fn an_empty_annotation_removes_the_entry() {
    let mut store = memory();
    store.put(key(1, 0x1000), named("alpha")).unwrap();
    assert_eq!(store.len().unwrap(), 1);

    store.put(key(1, 0x1000), Annotation::default()).unwrap();
    assert_eq!(store.len().unwrap(), 0, "an emptied entry is gone");
    assert!(store.get(&key(1, 0x1000)).unwrap().is_none());
    assert!(store.is_empty().unwrap());
}

/// Entries come back in `FuncKey` order whatever the driver's scan order.
///
/// `FuncKey` orders by module first, then RVA. The keys are chosen so the two
/// orders disagree: module 1 has the *largest* RVA and module 9 the smallest.
/// A sort on RVA alone — or no sort at all against an ordered fixture — fails.
///
/// MUT: sort-by-rva (ordering on RVA instead of the key puts module 9 first);
/// MUT: unordered-read (the driver's order leaks to callers who render a list).
#[test]
fn entries_come_back_in_key_order() {
    let mut store = memory();
    store.put(key(9, 0x1000), named("nine")).unwrap();
    store.put(key(1, 0x9000), named("one")).unwrap();
    store.put(key(5, 0x5000), named("five")).unwrap();

    let order: Vec<u8> = store
        .entries()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k.module.as_bytes()[0])
        .collect();
    assert_eq!(
        order,
        vec![1, 5, 9],
        "ordered by the whole FuncKey, module first"
    );
}

/// A key that is not in the canonical form is refused rather than parsed into a
/// key that cannot be found again. Uppercase hex and a signed RVA would both
/// decode; the key they produce would not print back as the row it came from,
/// so `entries()` would list a key `get()` cannot fetch.
///
/// MUT: non-canonical-accepted (accepting uppercase or `+` makes a row that is
/// listed but never found).
#[test]
fn a_non_canonical_key_is_refused() {
    for text in [
        "kotama://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/1000",
        "kotama://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/+1000",
        "kotama://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/01000",
        "kotama://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
        MULTI_BYTE_KEY,
    ] {
        assert!(
            parse_key(text).is_err(),
            "{text} must be refused, got {:?}",
            parse_key(text)
        );
    }
}

/// The key stored is the `kotama://` URI `FuncKey` already prints, so anything
/// reading the database can tell what it is looking at.
///
/// MUT: key-is-not-uri (an opaque key makes the rows unreadable outside kotama).
#[test]
fn the_stored_key_is_the_func_key_uri() {
    let executor = MemoryExecutor::default();
    let mut store = LacrymiraStore::new(executor);
    store.put(key(7, 0x4000), named("seven")).unwrap();

    let keys: Vec<String> = store
        .entries()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k.to_string())
        .collect();
    assert_eq!(keys, vec![key(7, 0x4000).to_string()]);
    assert!(keys[0].starts_with("kotama://"), "the key is a kotama URI");
}

/// A value that is not an annotation is reported, not returned as one.
///
/// MUT: decode-error-as-none (a corrupt row reads as "no annotation" and the
/// fact someone recorded is silently dropped).
#[test]
fn a_corrupt_row_is_an_error_not_an_absent_annotation() {
    let mut store = memory();
    store.put(key(1, 0x1000), named("alpha")).unwrap();
    store.executor.plant(
        &key(1, 0x1000).to_string(),
        Value::Text("not json".to_string()),
    );

    let error = store
        .get(&key(1, 0x1000))
        .expect_err("a corrupt row is an error");
    assert!(matches!(error, StoreError::Decode(_)), "{error}");
}

/// A key that is not a `kotama://` URI is reported when it is read back, not
/// silently skipped.
///
/// MUT: bad-key-skipped (a foreign row vanishes from `entries` and nobody is
/// told the namespace was shared with something else).
#[test]
fn a_foreign_key_is_reported() {
    let store = memory();
    store
        .executor
        .plant("not-a-kotama-key", encode(&named("x")).unwrap());

    let error = store.entries().expect_err("a foreign key is an error");
    assert!(matches!(error, StoreError::Decode(_)), "{error}");
}

/// The stored value is a JSON object whose fields keep the struct's order, so
/// two saves of one fact are byte-identical and a knowledge diff is readable.
///
/// MUT: field-order-drift (re-ordering the fields in the encoder changes the
/// bytes; the assertion compares against the literal encoding).
#[test]
fn the_stored_value_is_the_annotation_in_a_fixed_field_order() {
    let annotation = Annotation {
        name: Some("f".to_string()),
        comment: Some("c".to_string()),
        prototype: Some("p".to_string()),
    };
    assert_eq!(
        encode(&annotation).unwrap(),
        Value::Json(r#"{"name":"f","comment":"c","prototype":"p"}"#.to_string())
    );
}

/// The real driver round-trips through a file: close the database, open it
/// again, and the annotation is still there. This is the only test that proves
/// the store works on something other than an in-memory map.
#[test]
fn the_redb_driver_round_trips_through_a_file() {
    let dir = std::env::temp_dir().join(format!("kotama-knowledge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("annotations.redb");
    let _ = std::fs::remove_file(&path);

    {
        let driver = lacrymira_redb::RedbStore::open(&path).expect("open redb");
        let mut store = LacrymiraStore::new(driver);
        store.put(key(1, 0x1000), named("alpha")).unwrap();
    }

    let driver = lacrymira_redb::RedbStore::open(&path).expect("reopen redb");
    let store = LacrymiraStore::new(driver);
    assert_eq!(
        store.get(&key(1, 0x1000)).unwrap().unwrap().name.as_deref(),
        Some("alpha"),
        "the annotation survived closing the database"
    );
    assert_eq!(store.len().unwrap(), 1);

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}

/// `RedbStore` is a `KvExecutor` — the impl the durable path relies on.
#[test]
fn the_redb_store_is_an_executor() {
    fn assert_executor<T: KvExecutor>() {}
    assert_executor::<lacrymira_redb::RedbStore>();
}

/// A foreign namespace in the same annotation database breaks lacrymira-redb's
/// scan: it has no upper bound and strips a fixed prefix from every row, so the
/// foreign row is sliced past its end. This is an upstream defect, not something
/// this crate can bound its way out of — a start bound does not help, because
/// the slicing happens per row regardless of the range.
///
/// The test is `#[ignore]`d and kept as the reproduction: it must start passing
/// the day the upstream scan is fixed. Until then the rule is one database per
/// namespace, which `LacrymiraStore`'s doc says out loud.
#[test]
#[ignore = "upstream lacrymira-redb scan cannot share a database across namespaces"]
fn a_foreign_namespace_in_the_same_database_does_not_break_the_store() {
    let dir = std::env::temp_dir().join(format!("kotama-knowledge-ns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("shared.redb");
    let _ = std::fs::remove_file(&path);

    {
        let driver = lacrymira_redb::RedbStore::open(&path).expect("open redb");
        driver
            .execute(&Command::Kv {
                namespace: "other".to_string(),
                op: KvOp::Set {
                    key: Value::Text("their-key".to_string()),
                    value: Value::Text("their-value".to_string()),
                },
            })
            .expect("write a foreign row");

        let mut store = LacrymiraStore::new(driver);
        store.put(key(1, 0x1000), named("alpha")).expect("put");

        let entries = store
            .entries()
            .expect("a foreign row must not break the scan");
        assert_eq!(entries.len(), 1, "only our row is seen");
        assert_eq!(entries[0].1.name.as_deref(), Some("alpha"));
        assert_eq!(store.len().expect("count"), 1);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}

/// A driver failure keeps its classification. Flattening it to a string would
/// leave a caller unable to tell a transient error (retry) from a real one.
///
/// The error is produced by an executor that fails, so it goes through the
/// store's own conversion — a test that built `StoreError::Driver` by hand would
/// never notice the conversion being changed.
///
/// MUT: driver-error-flattened (turning the error into a string in the store's
/// conversion loses the `kind`, and this test can no longer find it).
#[test]
fn a_driver_failure_keeps_its_kind() {
    let failing = |_command: &Command| -> Result<Reply, LacrymiraError> {
        Err(LacrymiraError::Db {
            kind: "connection".to_string(),
            message: "gone".to_string(),
            sqlstate: None,
        })
    };
    let mut store = LacrymiraStore::new(failing);

    let error = store
        .put(key(1, 0x1000), named("alpha"))
        .expect_err("the executor fails");
    let StoreError::Driver(inner) = &error else {
        panic!("expected a driver error, got {error:?}");
    };
    let LacrymiraError::Db { kind, .. } = inner else {
        panic!("expected a database error, got {inner:?}");
    };
    assert_eq!(kind, "connection");
}
/// A row whose every field is null decodes to an empty annotation, which `put`
/// never writes. Reading it as a present-but-empty fact would contradict the
/// store's one invariant, so it is reported as corrupt instead.
///
/// MUT: empty-annotation-read (returning `Some(Annotation::default())` for an
/// all-null row makes a key that holds no fact look like one that does).
#[test]
fn an_all_null_row_is_corrupt_not_an_empty_annotation() {
    let store = memory();
    store.executor.plant(
        &key(1, 0x1000).to_string(),
        Value::Json(r#"{"name":null,"comment":null,"prototype":null}"#.to_string()),
    );

    let error = store
        .get(&key(1, 0x1000))
        .expect_err("an all-null row is corrupt");
    assert!(matches!(error, StoreError::Decode(_)), "{error}");
}

/// `StoreError` chains its cause, so a caller walking `source()` reaches the
/// driver's own error.
#[test]
fn a_driver_error_is_reachable_through_source() {
    let failing = |_command: &Command| -> Result<Reply, LacrymiraError> {
        Err(LacrymiraError::Config("boom".to_string()))
    };
    let mut store = LacrymiraStore::new(failing);
    let error = store
        .put(key(1, 0x1000), named("alpha"))
        .expect_err("the executor fails");
    assert!(
        std::error::Error::source(&error).is_some(),
        "the cause is chained"
    );
}

/// The `€` case in `a_non_canonical_key_is_refused` is exactly 64 bytes, the
/// length the pre-fix byte-count check let through before slicing into the
/// character. A 65-byte variant would be refused by the length check alone and
/// pin nothing.
#[test]
fn the_multi_byte_key_case_is_sixty_four_bytes() {
    let module = MULTI_BYTE_KEY
        .split_at(9)
        .1
        .split('/')
        .next()
        .expect("a module part");
    assert_eq!(module.len(), 64, "the module part is 64 bytes");
}
