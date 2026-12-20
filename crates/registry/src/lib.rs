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
            }),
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
    /// what an audit is for. To act on an allowed answer, use
    /// [`Registry::authorize_handle`], which hands back the handle in the same
    /// critical section as the decision; this method is for asking alone.
    pub fn authorize(&self, id: &str, capability: Capability) -> Verdict {
        self.authorize_handle(id, capability)
            .map_or_else(|| self.verdict_of_last(id), |(_, verdict)| verdict)
    }

    /// Decide, record, and — if allowed — hand back the handle to act with,
    /// all in one critical section.
    ///
    /// The handle is only ever handed out next to the decision that permits
    /// it. There is no gap between "allowed" and "act" in which the session
    /// could be closed or re-registered, and no way to get a handle from this
    /// registry without a grant that names the capability.
    pub fn authorize_handle(
        &self,
        id: &str,
        capability: Capability,
    ) -> Option<(Arc<Session>, Verdict)> {
        let mut state = self.lock();
        let verdict = match state.sessions.get(id) {
            // mutate: M1 (authorize answers from anything but the registered grant)
            Some(registered) if registered.reference.grant.has(capability) => Verdict::Allowed,
            Some(_) => Verdict::Refused,
            // mutate: M4 (unknown reported as refused)
            None => Verdict::Unknown,
        };
        // mutate: M2 (audit skips refusals)
        state.audit.push(Decision {
            session: id.to_string(),
            capability,
            verdict,
        });
        // mutate: M7 (handle handed out without an allowed decision)
        if verdict != Verdict::Allowed {
            return None;
        }
        state
            .sessions
            .get(id)
            .map(|registered| (Arc::clone(&registered.session), verdict))
    }

    fn verdict_of_last(&self, id: &str) -> Verdict {
        self.lock()
            .audit
            .iter()
            .rev()
            .find(|decision| decision.session == id)
            .map_or(Verdict::Unknown, |decision| decision.verdict)
    }

    /// The handle for a session, if it is registered — **without** a capability
    /// check. For acting on a session use [`Registry::authorize_handle`], which
    /// decides and hands out together; this is for callers that already hold a
    /// decision, or for read-only inspection.
    #[must_use]
    pub fn session(&self, id: &str) -> Option<Arc<Session>> {
        self.lock().sessions.get(id).map(|r| Arc::clone(&r.session))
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
