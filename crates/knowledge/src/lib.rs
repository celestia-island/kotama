//! Durable annotations keyed by [`kotama::FuncKey`], stored through the
//! family data-access layer ([`lacrymira`]) rather than a format of our own.
//!
//! Static analysis is deterministic and stateless: the same bytes always give
//! the same function list. What does **not** survive a run is what a person
//! learned about those functions — a better name, a comment, the type of a
//! field. Before this crate there was nowhere to put that. [`FuncKey`] was
//! already computed from the module fingerprint + RVA (so it survives ASLR,
//! a restart and another machine), but it was only printed; nothing keyed on
//! it.
//!
//! This crate is that store. It holds [Annotation]s keyed by `FuncKey` and
//! speaks [`lacrymira`]'s `Command::Kv` surface, so the storage choice is a
//! driver and not a file format kotama owns:
//!
//! - [`LacrymiraStore`] wraps any executor of `Command::Kv` —
//!   [`lacrymira_redb::RedbStore`] for a project on disk today, and the same
//!   annotation code against another driver later;
//! - [AnnotationStore] is the trait consumers see, so the CLI, the MCP face and
//!   a desktop shell all speak one interface.
//!
//! # Determinism
//!
//! Annotation values are JSON objects with their fields written in a fixed
//! order, so the same [Annotation] always encodes to the same [`Value::Json`]
//! string. Whether the bytes on disk are stable is then the driver's business,
//! which is exactly where it belongs.
//!
//! # Key shape
//!
//! `FuncKey` carries no serde derives — the root crate is identity data with no
//! serialization contract — so the key is spelled out as the `kotama://` URI
//! that `FuncKey` already prints, and parsed back on read.

#![forbid(unsafe_code)]

use kotama::FuncKey;
use lacrymira::{Command, Error as LacrymiraError, KvOp, Reply, Value};
use serde::{Deserialize, Serialize};

/// What someone learned about a function, keyed by [`FuncKey`].
///
/// Every field is optional: an annotation exists because at least one fact did,
/// and a field left empty is a fact that was never recorded — not a claim
/// that it is unknown to the program.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    /// A name a person chose for the function, if they chose one.
    pub name: Option<String>,
    /// Free-form notes about the function.
    pub comment: Option<String>,
    /// A prototype or signature a person typed, if they typed one.
    pub prototype: Option<String>,
}

impl Annotation {
    /// True when nothing was recorded.
    ///
    /// `put` drops an empty annotation, so a key this store wrote never maps to
    /// a value that says nothing. A row that nevertheless decodes to an empty
    /// one did not come from here, and reading it is reported as corrupt rather
    /// than as an absent annotation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.comment.is_none() && self.prototype.is_none()
    }
}

/// A failure from an [AnnotationStore].
#[derive(Debug, Clone, PartialEq)]
pub enum StoreError {
    /// The driver refused the command. The original error is kept whole, not
    /// flattened to a string: its `kind` and `sqlstate` are what a caller needs
    /// to tell a transient failure (retry) from a real one (report).
    Driver(LacrymiraError),
    /// A stored value is not a valid annotation.
    Decode(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Driver(error) => write!(f, "annotation store driver: {error}"),
            Self::Decode(message) => write!(f, "annotation store decode: {message}"),
        }
    }
}

// mutate: M11 (store error stops chaining its cause)
impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Driver(error) => Some(error),
            Self::Decode(_) => None,
        }
    }
}

/// Where annotations live.
///
/// The trait is synchronous on purpose: an annotation read is a key lookup and
/// a write is one command, neither of which earns `async` at this layer. A
/// service that needs it on a runtime can hold one behind its own lock.
pub trait AnnotationStore {
    /// The annotation for `key`, if one was recorded.
    fn get(&self, key: &FuncKey) -> Result<Option<Annotation>, StoreError>;

    /// Record `annotation` under `key`. An empty annotation removes the entry,
    /// so that an emptied row is indistinguishable from one never written.
    fn put(&mut self, key: FuncKey, annotation: Annotation) -> Result<(), StoreError>;

    /// Every annotation, ordered by [`FuncKey`].
    fn entries(&self) -> Result<Vec<(FuncKey, Annotation)>, StoreError>;

    /// How many annotations are recorded.
    fn len(&self) -> Result<usize, StoreError>;

    /// True when nothing is recorded.
    fn is_empty(&self) -> Result<bool, StoreError> {
        Ok(self.len()? == 0)
    }
}

/// The `kotama://` URI a [`FuncKey`] already prints, as the KV key.
fn key_value(key: &FuncKey) -> Value {
    Value::Text(key.to_string())
}

/// Rebuild a [`FuncKey`] from its `kotama://<module-hex>/<rva-hex>` form.
fn parse_key(text: &str) -> Result<FuncKey, StoreError> {
    let rest = text
        .strip_prefix("kotama://")
        .ok_or_else(|| StoreError::Decode(format!("not a kotama key: {text}")))?;
    let (module, rva) = rest
        .split_once('/')
        .ok_or_else(|| StoreError::Decode(format!("key has no RVA: {text}")))?;
    // Only the canonical form is accepted: lowercase hex, no sign, no leading
    // zero. Anything else would decode into a key whose own `to_string()`
    // differs from the row it came from, so `entries()` would list a key that
    // `get()` can never find. The checks are on bytes, so a multi-byte
    // character can never be sliced into.
    // mutate: M8 (non-canonical key accepted)
    if !is_canonical_hex(module, 64) {
        return Err(StoreError::Decode(format!(
            "module fingerprint must be 64 lowercase hex digits, got {module:?} in {text}"
        )));
    }
    if rva.is_empty()
        || rva.len() > 16
        || !is_canonical_hex(rva, rva.len())
        || (rva.len() > 1 && rva.starts_with('0'))
    {
        return Err(StoreError::Decode(format!(
            "RVA must be lowercase hex with no leading zero, got {rva:?} in {text}"
        )));
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&module[index * 2..index * 2 + 2], 16).map_err(|error| {
            StoreError::Decode(format!("module fingerprint in {text}: {error}"))
        })?;
    }
    let rva = u64::from_str_radix(rva, 16)
        .map_err(|error| StoreError::Decode(format!("RVA in {text}: {error}")))?;
    Ok(FuncKey::new(kotama::ModuleId::from_bytes(bytes), rva))
}

/// True when `text` is exactly `len` lowercase hex digits. Byte-wise, so the
/// caller can slice `text` at even offsets without hitting a char boundary.
fn is_canonical_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Encode an annotation as the JSON string the KV row holds.
fn encode(annotation: &Annotation) -> Result<Value, StoreError> {
    // mutate: M7 (field order drift in the encoded value)
    let json = serde_json::to_string(annotation)
        .map_err(|error| StoreError::Decode(format!("encode annotation: {error}")))?;
    Ok(Value::Json(json))
}

/// Decode an annotation from the JSON string the KV row holds.
fn decode(value: &Value) -> Result<Annotation, StoreError> {
    let Value::Json(json) = value else {
        return Err(StoreError::Decode(format!(
            "expected a JSON annotation, got {value:?}"
        )));
    };
    let annotation: Annotation = serde_json::from_str(json)
        .map_err(|error| StoreError::Decode(format!("annotation is not valid: {error}")))?;
    // `put` never writes an empty annotation, so a row that decodes to one did
    // not come from this store. Reading it as a present-but-empty fact would
    // contradict the one invariant the store keeps.
    // mutate: M10 (all-null row read as an empty annotation)
    if annotation.is_empty() {
        return Err(StoreError::Decode(format!(
            "a stored annotation must record at least one fact, got {json}"
        )));
    }
    Ok(annotation)
}

fn driver(error: LacrymiraError) -> StoreError {
    // mutate: M9 (driver error flattened)
    StoreError::Driver(error)
}

/// Anything that can run a [`lacrymira`] command and hand back its reply.
///
/// This is the seam between annotations and storage: a driver (redb today,
/// another one later) implements it, and so does an in-memory executor in a
/// test. A closure does too, through the blanket impl.
pub trait KvExecutor {
    /// Run one command.
    ///
    /// Takes `&self` because a driver's write is its own transaction: redb
    /// commits inside the call, and an in-memory executor uses interior
    /// mutability. That keeps the store's read methods on `&self`, which is what
    /// a caller sharing one store across threads needs.
    fn execute(&self, command: &Command) -> Result<Reply, LacrymiraError>;
}

impl<F> KvExecutor for F
where
    F: Fn(&Command) -> Result<Reply, LacrymiraError>,
{
    fn execute(&self, command: &Command) -> Result<Reply, LacrymiraError> {
        self(command)
    }
}

/// The durable driver: a redb file on disk. This is the executor a project
/// uses; it is spelled out here rather than left to the blanket closure impl so
/// that `LacrymiraStore<RedbStore>` has the `AnnotationStore` impl wherever the
/// crate is used, not only in tests.
impl KvExecutor for lacrymira_redb::RedbStore {
    fn execute(&self, command: &Command) -> Result<Reply, LacrymiraError> {
        lacrymira_redb::RedbStore::execute(self, command)
    }
}

/// An annotation store over any [`KvExecutor`].
///
/// The executor is what decides durability: [`lacrymira_redb::RedbStore`] is a
/// single file for a project; an in-memory executor is one map in a test. Keys
/// live under [NAMESPACE].
///
/// # Known upstream limit
///
/// `lacrymira-redb`'s scan has no upper bound and strips a fixed prefix from
/// every row it walks, so **a database that also holds rows under another
/// namespace cannot be scanned**: a shorter foreign key is sliced past its end
/// and a longer one is decoded from the wrong offset. Keep
/// an annotation database to annotations until that is fixed upstream; the
/// in-memory executor in the tests does not share the defect and so cannot
/// stand in for it.
pub struct LacrymiraStore<E> {
    executor: E,
}

/// The KV namespace annotations are kept in.
// mutate: M12 (namespace literal drifts)
pub const NAMESPACE: &str = "kotama.annotations";

impl<E: KvExecutor> LacrymiraStore<E> {
    /// Wrap `executor`.
    #[must_use]
    pub fn new(executor: E) -> Self {
        Self { executor }
    }
}

impl<E: KvExecutor> AnnotationStore for LacrymiraStore<E> {
    fn get(&self, key: &FuncKey) -> Result<Option<Annotation>, StoreError> {
        let reply = self.run(Command::Kv {
            namespace: NAMESPACE.to_string(),
            op: KvOp::Get {
                key: key_value(key),
            },
        })?;
        match reply {
            // mutate: M1 (key ignored) / M3 (decode error read as absent)
            Reply::Value(Some(value)) => decode(&value).map(Some),
            Reply::Value(None) => Ok(None),
            other => Err(StoreError::Decode(format!("get returned {other:?}"))),
        }
    }

    fn put(&mut self, key: FuncKey, annotation: Annotation) -> Result<(), StoreError> {
        // mutate: M2 (empty annotation kept)
        let op = if annotation.is_empty() {
            KvOp::Delete {
                key: key_value(&key),
            }
        } else {
            KvOp::Set {
                key: key_value(&key),
                value: encode(&annotation)?,
            }
        };
        self.run(Command::Kv {
            namespace: NAMESPACE.to_string(),
            op,
        })?;
        Ok(())
    }

    fn entries(&self) -> Result<Vec<(FuncKey, Annotation)>, StoreError> {
        let rows = match self.run(Command::Kv {
            namespace: NAMESPACE.to_string(),
            op: KvOp::Scan {
                start: None,
                end: None,
                limit: None,
            },
        })? {
            Reply::Entries(rows) => rows,
            other => return Err(StoreError::Decode(format!("scan returned {other:?}"))),
        };
        let mut entries: Vec<(FuncKey, Annotation)> = rows
            .into_iter()
            .map(|(key, value)| {
                let Value::Text(text) = key else {
                    return Err(StoreError::Decode(format!("key is not text: {key:?}")));
                };
                Ok((parse_key(&text)?, decode(&value)?))
            })
            // mutate: M4 (foreign key skipped)
            .collect::<Result<_, _>>()?;
        // mutate: M5 (unordered read) / M6 (sort by RVA instead of the whole key)
        entries.sort_by_key(|(key, _)| *key);
        Ok(entries)
    }

    fn len(&self) -> Result<usize, StoreError> {
        match self.run(Command::Kv {
            namespace: NAMESPACE.to_string(),
            op: KvOp::Count {
                start: None,
                end: None,
            },
        })? {
            Reply::Affected(count) => Ok(count as usize),
            other => Err(StoreError::Decode(format!("count returned {other:?}"))),
        }
    }
}

impl<E: KvExecutor> LacrymiraStore<E> {
    /// Run one command and hand back its reply.
    fn run(&self, command: Command) -> Result<Reply, StoreError> {
        self.executor.execute(&command).map_err(driver)
    }
}

#[cfg(test)]
mod tests;
