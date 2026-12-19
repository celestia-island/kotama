//! The store's contract over the lacrymira command surface — against an
//! in-memory executor and against the real redb driver, so a bug in the key or
//! value encoding shows up whichever one is underneath.

use super::*;
use kotama::ModuleId;

fn module(byte: u8) -> ModuleId {
    ModuleId::from_bytes([byte; 32])
}

fn key(module_byte: u8, rva: u64) -> FuncKey {
    FuncKey::new(module(module_byte), rva)
}

fn named(name: &str) -> Annotation {
    Annotation {
        name: Some(name.to_string()),
        ..Annotation::default()
    }
}

/// An in-memory `Command::Kv` executor with redb's shape: `&self`, interior
/// mutability, the same namespace handling a driver applies.
///
/// The map is a `HashMap` on purpose: a driver gives no ordering guarantee, so
/// a test that only ever saw sorted rows could not tell whether the store's
/// sort was doing anything.
#[derive(Default)]
struct MemoryExecutor {
    entries: std::sync::Mutex<std::collections::HashMap<String, Value>>,
}

impl KvExecutor for MemoryExecutor {
    fn execute(&self, command: &Command) -> Result<Reply, LacrymiraError> {
        let Command::Kv { namespace, op } = command else {
            return Err(LacrymiraError::Config("only Command::Kv".to_string()));
        };
        assert_eq!(namespace, NAMESPACE, "annotations stay in their namespace");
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

/// Entries come back in key order whatever the driver's scan order.
///
/// MUT: unordered-read (the driver's order leaks to callers who render a list).
#[test]
fn entries_come_back_in_key_order() {
    let mut store = memory();
    store.put(key(9, 0x9000), named("nine")).unwrap();
    store.put(key(1, 0x1000), named("one")).unwrap();
    store.put(key(5, 0x5000), named("five")).unwrap();

    let order: Vec<u64> = store
        .entries()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k.rva)
        .collect();
    assert_eq!(order, vec![0x1000, 0x5000, 0x9000]);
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
