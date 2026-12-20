//! The registry is the one place that says who may do what. These pin that
//! the decision comes from the grant registered here — never from a reference
//! the caller hands back — and that every decision leaves a trace.

use super::*;

fn live_session() -> Session {
    // Opening the test's own process: readable, and it is a real target.
    let process = kotama_host::TargetProcess::open(i32::try_from(std::process::id()).unwrap())
        .expect("open self");
    Session::read_only(process)
}

/// A registered session is allowed exactly what it was granted, and a fresh
/// one is read-only: writing, freezing and injecting are all refused.
///
/// mutate: grant-from-reference (answering from the caller's `SessionRef`
/// instead of the registered grant lets a hand-edited reference write).
#[test]
fn a_fresh_session_is_refused_every_write() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();

    assert_eq!(
        registry.authorize("s1", Capability::ListModules),
        Verdict::Allowed
    );
    assert_eq!(
        registry.authorize("s1", Capability::ReadMemory),
        Verdict::Allowed
    );
    assert_eq!(
        registry.authorize("s1", Capability::WriteMemory),
        Verdict::Refused
    );
    assert_eq!(
        registry.authorize("s1", Capability::Freeze),
        Verdict::Refused
    );
    assert_eq!(
        registry.authorize("s1", Capability::Inject),
        Verdict::Refused
    );
}

/// The grant is what was registered, not what a caller says it is. A
/// `SessionRef` edited to claim `Inject` changes nothing.
///
/// mutate: grant-from-reference (reading the capability off the reference the
/// caller presents makes this test's forged reference inject).
#[test]
fn a_forged_reference_does_not_grant_anything() {
    let registry = Registry::new();
    let issued = registry
        .register("s2", live_session(), Grant::read_only())
        .unwrap();
    assert_eq!(
        registry.authorize("s2", Capability::Inject),
        Verdict::Refused
    );

    // A caller hands back a reference that claims more than it was given.
    let forged = issued.with_grant(Grant::read_only().with(Capability::Inject));
    assert!(
        forged.grant.has(Capability::Inject),
        "the forgery is well-formed"
    );

    // The registry answers from its own record; the forgery is not consulted.
    assert_eq!(
        registry.authorize("s2", Capability::Inject),
        Verdict::Refused
    );
}

/// A capability granted at registration is allowed, and nothing else is.
#[test]
fn a_granted_capability_is_allowed() {
    let registry = Registry::new();
    registry
        .register(
            "s3",
            live_session(),
            Grant::read_only().with(Capability::Freeze),
        )
        .unwrap();
    assert_eq!(
        registry.authorize("s3", Capability::Freeze),
        Verdict::Allowed
    );
    assert_eq!(
        registry.authorize("s3", Capability::WriteMemory),
        Verdict::Refused
    );
}

/// An unknown id is neither allowed nor refused — it is unknown, and that is
/// a third verdict so the audit can tell "not registered" from "not allowed".
#[test]
fn an_unknown_session_is_unknown() {
    let registry = Registry::new();
    assert_eq!(
        registry.authorize("nope", Capability::ListModules),
        Verdict::Unknown
    );
}

/// Every decision is audited, refusals included, in order, with what was asked.
///
/// mutate: audit-skips-refusals (recording only allowed decisions leaves the
/// audit unable to show that a session tried to inject).
#[test]
fn every_decision_is_audited_in_order() {
    let registry = Registry::new();
    registry
        .register("s4", live_session(), Grant::read_only())
        .unwrap();
    registry.authorize("s4", Capability::ListModules);
    registry.authorize("s4", Capability::Inject);
    registry.authorize("ghost", Capability::ListModules);

    let audit = registry.audit();
    assert_eq!(
        audit,
        vec![
            Decision {
                session: "s4".into(),
                capability: Capability::ListModules,
                verdict: Verdict::Allowed
            },
            Decision {
                session: "s4".into(),
                capability: Capability::Inject,
                verdict: Verdict::Refused
            },
            Decision {
                session: "ghost".into(),
                capability: Capability::ListModules,
                verdict: Verdict::Unknown
            },
        ]
    );
}

/// Registering the same id twice is refused rather than replacing: a silent
/// replace would orphan the first handle.
#[test]
fn a_duplicate_id_is_refused() {
    let registry = Registry::new();
    registry
        .register("s5", live_session(), Grant::read_only())
        .unwrap();
    assert_eq!(
        registry.register("s5", live_session(), Grant::read_only()),
        Err(RegisterError::DuplicateId("s5".into()))
    );
    assert_eq!(registry.len(), 1);
}

/// The reference the registry issues is built from the handle's own target —
/// its pid and boot token — not from anything the caller described.
#[test]
fn the_issued_reference_carries_the_handle_s_own_target() {
    let registry = Registry::new();
    let issued = registry
        .register("s6", live_session(), Grant::read_only())
        .unwrap();
    let handle = registry.session("s6").unwrap();
    assert_eq!(issued.target.pid(), handle.process().pid());
    assert_eq!(issued.target.boot_token(), handle.process().boot_token());
    assert_eq!(issued.id, "s6");
}

/// Closing a session drops its handle but keeps its history: the audit says
/// what it did while it existed.
#[test]
fn closing_drops_the_handle_and_keeps_the_history() {
    let registry = Registry::new();
    registry
        .register("s7", live_session(), Grant::read_only())
        .unwrap();
    registry.authorize("s7", Capability::ListModules);
    assert!(registry.close("s7"));
    assert!(!registry.close("s7"), "a second close finds nothing");
    assert!(registry.session("s7").is_none());
    assert_eq!(
        registry.authorize("s7", Capability::ListModules),
        Verdict::Unknown
    );
    assert_eq!(
        registry.audit().len(),
        2,
        "the earlier decision is still there"
    );
}

/// The registry is `Send + Sync`: a server face shares one across tasks.
#[test]
fn the_registry_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Registry>();
}
