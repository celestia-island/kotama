//! The session registry: who may do what, and what was decided.
//!
//! `kotama-host` opens a target and hands back a `Session` that holds the
//! process handle. `kotama-proto` describes a session as a `SessionRef` that
//! can cross a process boundary. Between them there has to be one place that
//! says **this id is allowed to do that** — and it cannot be the `SessionRef`:
//! a reference read from a wire is a claim, not a grant (#224/#226). This crate
//! is that place.
//!
//! Three things live here and nowhere else:
//!
//! - the **handles** — `Arc<Session>`, kept so a later call can act on them;
//! - the **grants** — what each session was given when it was registered;
//! - the **audit** — every decision, allowed or refused, with what was asked.
//!
//! The grant is fixed at registration. Changing it is a new registration, which
//! is deliberate: a grant that could be edited in place would make the audit
//! unable to say what a session was allowed at the moment it acted.
//!
//! Nothing here touches the network. The JSON-RPC face and the HTTP face go on
//! top; they hand ids and capabilities in, and get decisions and handles out.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kotama_host::control::Session;
use kotama_proto::{Capability, Grant, SessionRef, TargetRef};
use serde::{Deserialize, Serialize};

/// A registered session: the handle to act with, and the reference to hand out.
#[derive(Clone)]
pub struct Registered {
    /// The live session. Every operation on it takes `&self`, so it is shared
    /// rather than split; no caller needs `&mut` to write or freeze.
    ///
    /// **The registry does not serialise writes to the target.** `Session`'s
    /// write path is not re-entrant (on Windows it flips page protection,
    /// writes, and restores — two writers on one page can leave it RWX). A
    /// caller that shares this handle across tasks serialises those calls
    /// itself; the registry's lock covers its own bookkeeping only.
    pub session: Arc<Session>,
    /// What may be said about it outside the registry — no handle inside.
    pub reference: SessionRef,
}

/// What a decision was.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Verdict {
    /// The session's grant names the capability.
    Allowed,
    /// The session exists but its grant does not name the capability.
    Refused,
    /// No session by that id.
    Unknown,
}

/// One line of the audit: who asked for what, and what was said.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Decision {
    /// The session the caller named.
    pub session: String,
    /// The capability the caller wanted.
    pub capability: Capability,
    /// What the registry said.
    pub verdict: Verdict,
}

/// Why a session could not be opened from a pid.
#[derive(Debug)]
pub enum OpenError {
    /// The process could not be opened.
    Host(kotama_host::HostError),
    /// The id is already registered.
    Register(RegisterError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host(error) => write!(f, "open process: {error}"),
            Self::Register(error) => write!(f, "register: {error}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            Self::Register(error) => Some(error),
        }
    }
}

/// Why a session could not be registered.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RegisterError {
    /// The id is already in use. Ids are minted by the caller; a collision is
    /// the caller's bug, and silently replacing would orphan the old handle.
    DuplicateId(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateId(id) => write!(f, "session id {id:?} is already registered"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// Why a module table could not be produced.
#[derive(Debug)]
pub enum TableError {
    /// The grant does not name `ListModules`, or no session by that id exists.
    ///
    /// The first half is unreachable today: every `Grant` is built from
    /// `read_only()`, which always names `ListModules`, and a payload cannot
    /// remove it. `Denied(Verdict::Refused)` is kept because the decision
    /// being asked for already answers it - dropping the arm would make this
    /// the one place in the registry that assumes a capability is always
    /// present.
    Denied(Verdict),
    /// The session's handle could not read the target's maps.
    Host(kotama_host::HostError),
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(Verdict::Unknown) => write!(f, "no session by that id"),
            Self::Denied(_) => write!(f, "the session's grant does not name ListModules"),
            Self::Host(error) => write!(f, "read the module table: {error}"),
        }
    }
}

impl std::error::Error for TableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Denied(_) => None,
            Self::Host(error) => Some(error),
        }
    }
}

/// [`Registry::read_memory`] 的失败。
#[derive(Debug)]
pub enum ReadError {
    /// 会话未知，或它的 grant 没有 `ReadMemory`。
    Denied(Verdict),
    /// `module_id` 不是这个目标映射的任何一个。
    UnknownModule,
    /// `rva + len` 越过模块边界。
    OutOfRange,
    /// 读本身失败（OS 的话）。
    Host(kotama_host::HostError),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(verdict) => write!(f, "denied ({verdict:?})"),
            Self::UnknownModule => f.write_str("no module has that id"),
            Self::OutOfRange => f.write_str("rva + len leaves the module"),
            Self::Host(error) => write!(f, "read failed: {error}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            _ => None,
        }
    }
}

/// [`Registry::scan_start`] 的失败。
#[derive(Debug)]
pub enum ScanError {
    /// 会话未知，或它的 grant 没有 `ReadMemory`。
    Denied(Verdict),
    /// 区域枚举失败。
    Host(kotama_host::HostError),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(verdict) => write!(f, "denied ({verdict:?})"),
            Self::Host(error) => write!(f, "scan failed: {error}"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            Self::Denied(_) => None,
        }
    }
}

/// 一次首扫的结果（不含会话本体：会话留在注册表里）。
#[derive(Clone, Debug)]
pub struct ScanOutcome {
    /// 命中集（升序）。
    pub hits: Vec<kotama_host::scanner::ScanHit>,
    /// 首扫撞上命中上限——候选集不完整。
    pub truncated: bool,
}

/// 扫描值的类型别名（host 的 `scanner::Value`）。
pub type ScanValue = kotama_host::scanner::Value;

/// The registry.
///
/// One lock for sessions and audit together: a decision is made and recorded
/// in the same critical section, so the audit's order is the order decisions
/// happened in. Two locks had no ordering between them — a thread could have
/// its decision recorded after a later one's.
pub struct Registry {
    state: Mutex<State>,
}

struct State {
    sessions: HashMap<String, Registered>,
    audit: Vec<Decision>,
    /// 扫描会话（按 session id）：续扫要它。
    scans: HashMap<String, kotama_host::scanner::ScanSession>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                sessions: HashMap::new(),
                audit: Vec::new(),
                scans: HashMap::new(),
            }),
        }
    }

    /// Open a live process by pid as a read-only session, registered under `id`.
    ///
    /// This is the one way a face opens a target: the registry owns the
    /// session's lifetime from the first moment, and the grant is built here
    /// rather than taken from the caller - a face cannot hand in a wider one.
    /// Opening the process is `kotama-host`'s to do, and the registry is the
    /// crate that depends on it; the faces do not.
    ///
    /// # Errors
    /// `HostError` if the process cannot be opened; `RegisterError` if `id`
    /// is taken.
    pub fn open_read_only(&self, id: impl Into<String>, pid: i32) -> Result<SessionRef, OpenError> {
        let process = kotama_host::TargetProcess::open(pid).map_err(OpenError::Host)?;
        let session = crate::Session::read_only(process);
        self.register(id, session, Grant::read_only())
            .map_err(OpenError::Register)
    }

    /// Register a live session under `id` with the grant it is given.
    ///
    /// The `SessionRef` it hands back is minted here, from the handle's own
    /// pid and boot token — the caller does not get to describe the target.
    ///
    /// # Errors
    /// [`RegisterError::DuplicateId`] if `id` is already registered.
    pub fn register(
        &self,
        id: impl Into<String>,
        session: Session,
        grant: Grant,
    ) -> Result<SessionRef, RegisterError> {
        let id = id.into();
        let session = Arc::new(session);
        // mutate: M5 (reference built from the caller's description)
        let target = TargetRef::new(
            session.process().pid(),
            session.process().boot_token().to_string(),
        )
        .expect("a live process always yields a non-empty boot token");
        let reference = SessionRef {
            id: id.clone(),
            target,
            grant,
        };
        let mut state = self.lock();
        // mutate: M3 (a duplicate id replaces)
        if state.sessions.contains_key(&id) {
            return Err(RegisterError::DuplicateId(id));
        }
        state.sessions.insert(
            id,
            Registered {
                session,
                reference: reference.clone(),
            },
        );
        Ok(reference)
    }

    /// Is this session allowed that capability?
    ///
    /// Every call is audited, allowed or not — a refused request is exactly
    /// what an audit is for. The answer is this call's own verdict, taken
    /// from the same critical section that recorded it; it is never looked up
    /// afterwards, where another call's decision could be mistaken for it.
    pub fn authorize(&self, id: &str, capability: Capability) -> Verdict {
        self.authorize_handle(id, capability).0
    }

    /// Decide, record, and — if allowed — hand back the handle to act with,
    /// all in one critical section.
    ///
    /// The verdict is always this call's own, and the handle comes only with
    /// an allowed one. There is no gap between "allowed" and "act" in which
    /// the session could be closed or re-registered, and no other way to get
    /// a handle out of this registry.
    pub fn authorize_handle(
        &self,
        id: &str,
        capability: Capability,
    ) -> (Verdict, Option<Arc<Session>>) {
        let mut state = self.lock();
        let verdict = match state.sessions.get(id) {
            // mutate: M1 (authorize answers from anything but the registered grant)
            Some(registered) if registered.reference.grant.has(capability) => Verdict::Allowed,
            Some(_) => Verdict::Refused,
            // mutate: M4 (unknown session reported as refused)
            None => Verdict::Unknown,
        };
        // mutate: M2 (audit skips refusals)
        state.audit.push(Decision {
            session: id.to_string(),
            capability,
            verdict,
        });
        let handle = if verdict == Verdict::Allowed {
            state
                .sessions
                .get(id)
                .map(|registered| Arc::clone(&registered.session))
        } else {
            // mutate: M7 (handle handed out without an allowed decision)
            None
        };
        (verdict, handle)
    }

    /// The target's module table, for a session whose grant names \`ListModules\`.
    ///
    /// This is the registry's own \`authorize_handle\` doing the deciding, so the
    /// call leaves an audit entry like every other decision, and the handle is
    /// only ever in scope on an allowed one. The face does not link the host;
    /// this is why the operation lives here rather than there.
    ///
    /// # Errors
    /// \`TableError::Denied\` when the session is unknown or its grant does not
    /// name \`ListModules\`; \`TableError::Host\` when the maps cannot be read.
    pub fn module_table(&self, id: &str) -> Result<Vec<kotama_proto::ModuleInfo>, TableError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ListModules);
        let handle = handle.ok_or(TableError::Denied(verdict))?;
        handle.modules().map_err(TableError::Host)
    }

    /// 每个模块的活体内容指纹：`(path, module_id)`。
    ///
    /// 门是 `ReadMemory`，不是 `ListModules`：算一个指纹要读模块内存（段的字节），
    /// 所以它比列模块强。`live_modules` 只在这个门开着的会话上才带 id。
    ///
    /// # Errors
    /// `TableError::Denied` when the session is unknown or its grant does not
    /// name `ReadMemory`; `TableError::Host` when the module table cannot be read.
    pub fn module_fingerprints(&self, id: &str) -> Result<Vec<(String, String)>, TableError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(TableError::Denied(verdict))?;
        handle.module_fingerprints().map_err(TableError::Host)
    }
    /// 读一段目标内存，以 `module_id` + RVA 定位。
    ///
    /// 门是 `ReadMemory`。地址由 host 解（base 不出门）：`module_id` 反查到映像，
    /// `rva` 从 ELF 头起算。
    ///
    /// # Errors
    /// `ReadError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ReadError::UnknownModule` when `module_id` is not one this target maps;
    /// `ReadError::OutOfRange` when `rva + len` leaves the module; `ReadError::Host`
    /// when the read itself fails.
    pub fn read_memory(
        &self,
        id: &str,
        module_id: &str,
        rva: u64,
        len: usize,
    ) -> Result<Vec<u8>, ReadError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle
            .read_module(module_id, rva, len)
            .map_err(|error| match error {
                kotama_host::ReadModuleError::UnknownModule => ReadError::UnknownModule,
                kotama_host::ReadModuleError::OutOfRange => ReadError::OutOfRange,
                kotama_host::ReadModuleError::Host(error) => ReadError::Host(error),
            })
    }
    /// A module's PT_LOAD span, for a session whose grant names `ReadMemory`.
    ///
    /// Same door and same ruler as [`read_memory`](Self::read_memory).
    ///
    /// # Errors
    /// `ReadError::Denied`, `ReadError::Host`.
    pub fn image_span(&self, id: &str, path: &str) -> Result<u64, ReadError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle.image_span(path).map_err(ReadError::Host)
    }

    /// 首扫：在可写区域里找精确值，命中留在会话里。
    ///
    /// 门是 `ReadMemory`。扫描会话按 `session_id` 存在注册表里——续扫（`scan_next`）
    /// 要它，而扫描可能要几秒，不能返回后丢掉。一次新首扫替换该会话之前那次。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Host` when the regions cannot be enumerated.
    pub fn scan_start(&self, id: &str, value: &ScanValue) -> Result<ScanOutcome, ScanError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let session = handle.first_scan(value).map_err(ScanError::Host)?;
        let outcome = ScanOutcome {
            hits: session.hits.clone(),
            truncated: session.truncated,
        };
        // Replacing a previous scan is deliberate: one scan per session, the
        // latest first-scan wins, and a stale one is not silently kept beside it.
        self.lock().scans.insert(id.to_string(), session);
        Ok(outcome)
    }
    /// The reference for a session, if it is registered.
    #[must_use]
    pub fn reference(&self, id: &str) -> Option<SessionRef> {
        self.lock().sessions.get(id).map(|r| r.reference.clone())
    }

    /// How many sessions are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().sessions.len()
    }

    /// True when nothing is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The audit, in the order decisions were made.
    #[must_use]
    pub fn audit(&self) -> Vec<Decision> {
        self.lock().audit.clone()
    }

    /// Drop a session. Its handle goes with it; the audit stays — a closed
    /// session's history is still history.
    pub fn close(&self, id: &str) -> bool {
        // mutate: M6 (close keeps the handle)
        self.lock().sessions.remove(id).is_some()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests;
