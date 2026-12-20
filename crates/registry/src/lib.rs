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

/// The registry.
pub struct Registry {
    sessions: Mutex<HashMap<String, Registered>>,
    audit: Mutex<Vec<Decision>>,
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
            sessions: Mutex::new(HashMap::new()),
            audit: Mutex::new(Vec::new()),
        }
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
        let mut sessions = self.lock(&self.sessions);
        // mutate: M3 (a duplicate id replaces)
        if sessions.contains_key(&id) {
            return Err(RegisterError::DuplicateId(id));
        }
        sessions.insert(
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
    /// what an audit is for.
    pub fn authorize(&self, id: &str, capability: Capability) -> Verdict {
        let verdict = {
            let sessions = self.lock(&self.sessions);
            match sessions.get(id) {
                // mutate: M1 (authorize answers from anything but the registered grant)
                Some(registered) if registered.reference.grant.has(capability) => Verdict::Allowed,
                Some(_) => Verdict::Refused,
                // mutate: M4 (unknown reported as refused)
                None => Verdict::Unknown,
            }
        };
        // mutate: M2 (audit skips refusals)
        self.lock(&self.audit).push(Decision {
            session: id.to_string(),
            capability,
            verdict,
        });
        verdict
    }

    /// The handle for a session, if it is registered.
    #[must_use]
    pub fn session(&self, id: &str) -> Option<Arc<Session>> {
        self.lock(&self.sessions)
            .get(id)
            .map(|r| Arc::clone(&r.session))
    }

    /// The reference for a session, if it is registered.
    #[must_use]
    pub fn reference(&self, id: &str) -> Option<SessionRef> {
        self.lock(&self.sessions)
            .get(id)
            .map(|r| r.reference.clone())
    }

    /// How many sessions are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock(&self.sessions).len()
    }

    /// True when nothing is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The audit, in the order decisions were made.
    #[must_use]
    pub fn audit(&self) -> Vec<Decision> {
        self.lock(&self.audit).clone()
    }

    /// Drop a session. Its handle goes with it; the audit stays — a closed
    /// session's history is still history.
    pub fn close(&self, id: &str) -> bool {
        // mutate: M6 (close keeps the handle)
        self.lock(&self.sessions).remove(id).is_some()
    }

    fn lock<'a, T>(&'a self, mutex: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests;
