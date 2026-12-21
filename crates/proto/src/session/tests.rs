//! The session model's contract: read-only by default, writes only when
//! granted, and a reference that survives a round trip through msgpack.

use super::*;

fn target() -> TargetRef {
    TargetRef::new(4242, "starttime-1234".to_string()).expect("a non-empty boot token")
}

/// A fresh session is read-only: it can list modules and read memory, and it
/// cannot write, freeze or install a hook.
///
/// MUT: write-granted-by-default (starting a session with a write capability
/// makes this fail on the first `!has`).
#[test]
fn a_fresh_session_is_read_only() {
    let session = SessionRef::read_only("s-1", target());
    assert!(session.grant.has(Capability::ListModules));
    assert!(session.grant.has(Capability::ReadMemory));
    assert!(!session.grant.has(Capability::WriteMemory));
    assert!(!session.grant.has(Capability::Freeze));
    assert!(!session.grant.has(Capability::InstallHook));
    assert!(!session.grant.has(Capability::StackSnapshot));
    assert_eq!(
        session.grant.capabilities(),
        crate::READ_ONLY_CAPABILITIES,
        "read-only is exactly the read-only set, nothing more"
    );
}

/// A write capability is present only after it is added explicitly.
///
/// MUT: grant-ignored (`with` dropping its argument leaves the grant
/// read-only however it is called).
#[test]
fn a_write_capability_needs_an_explicit_grant() {
    let session = SessionRef::read_only("s-2", target())
        .with_grant(Grant::read_only().with(Capability::WriteMemory));
    assert!(session.grant.has(Capability::WriteMemory));
    assert!(
        session.grant.has(Capability::ReadMemory),
        "the read set stays"
    );
    assert!(
        !session.grant.has(Capability::Freeze),
        "other writes stay out"
    );
}

/// Granting the same capability twice does not duplicate it.
///
/// MUT: grant-duplicated (`with` pushing without the containment check).
#[test]
fn granting_twice_grants_once() {
    let grant = Grant::read_only()
        .with(Capability::Freeze)
        .with(Capability::Freeze);
    assert_eq!(
        grant
            .capabilities()
            .iter()
            .filter(|capability| **capability == Capability::Freeze)
            .count(),
        1
    );
}

/// Whatever order capabilities are granted in, they are kept in declaration
/// order, so two grants of the same set are equal and serialise identically.
///
/// MUT: grant-order-unsorted (keeping insertion order makes `a.with(Freeze)`
/// differ from `a.with(WriteMemory).with(Freeze)` reordered).
#[test]
fn grants_keep_declaration_order_whatever_the_insertion_order() {
    let forward = Grant::read_only()
        .with(Capability::WriteMemory)
        .with(Capability::Freeze);
    let backward = Grant::read_only()
        .with(Capability::Freeze)
        .with(Capability::WriteMemory);
    assert_eq!(
        forward, backward,
        "insertion order must not reach the grant"
    );
    assert_eq!(
        forward.capabilities(),
        &[
            Capability::ListModules,
            Capability::ReadMemory,
            Capability::WriteMemory,
            Capability::Freeze,
        ],
    );
}

/// `Inject` ranks after `InstallHook` — the two are different capabilities and
/// must not collapse into one slot in a grant's order. The existing order test
/// only uses the first four, so it never told them apart.
///
/// MUT: inject-ranked-with-install-hook (giving `Inject` `InstallHook`'s rank
/// puts the two in the wrong order in a grant holding both; `sort_by_key` is
/// stable, so neither is dropped — the order assertion is what catches it).
#[test]
fn inject_ranks_after_install_hook_in_a_grant() {
    let grant = Grant::read_only()
        .with(Capability::Inject)
        .with(Capability::InstallHook);
    assert_eq!(
        grant.capabilities(),
        &[
            Capability::ListModules,
            Capability::ReadMemory,
            Capability::InstallHook,
            Capability::Inject,
        ],
        "read-only base first, then InstallHook, then Inject — in declaration order"
    );
}

/// A session reference survives msgpack: what comes back is what went,
/// target and grant included. This is what lets a UI or an MCP peer hold a
/// session without holding the process.
///
/// MUT: grant-not-serialised (skipping the grant leaves it empty after a
/// round trip and the write capability disappears).
#[test]
fn a_session_ref_survives_msgpack() {
    let session = SessionRef::read_only("s-3", target())
        .with_grant(Grant::read_only().with(Capability::Freeze));
    let bytes = rmp_serde::to_vec(&session).expect("encode");
    let back: SessionRef = rmp_serde::from_slice(&bytes).expect("decode");
    assert_eq!(back, session);
    assert_eq!(back.target.pid(), 4242);
    assert_eq!(back.target.boot_token(), "starttime-1234");
    assert!(back.grant.has(Capability::Freeze));
}

/// The same session encodes to the same bytes twice, so a stored reference is
/// diffable.
///
/// MUT: grant-order-unsorted (an order that depends on insertion makes the
/// bytes differ between two equal grants).
#[test]
fn the_same_session_encodes_to_the_same_bytes() {
    let first = SessionRef::read_only("s-4", target()).with_grant(
        Grant::read_only()
            .with(Capability::Freeze)
            .with(Capability::WriteMemory),
    );
    let second = SessionRef::read_only("s-4", target()).with_grant(
        Grant::read_only()
            .with(Capability::WriteMemory)
            .with(Capability::Freeze),
    );
    assert_eq!(
        rmp_serde::to_vec(&first).unwrap(),
        rmp_serde::to_vec(&second).unwrap()
    );
}

/// Two sessions on the same PID but different boot tokens are different
/// targets: a PID is reused, the token is not.
///
/// MUT: boot-token-ignored (comparing targets on PID alone makes a recycled
/// PID look like the same target).
#[test]
fn a_recycled_pid_is_a_different_target() {
    let first = TargetRef::new(4242, "starttime-1234".to_string()).unwrap();
    let second = TargetRef::new(4242, "starttime-9999".to_string()).unwrap();
    assert_eq!(first.pid(), second.pid());
    assert_ne!(first, second);
}

/// A grant read back from the wire is rebuilt through `with`, so it carries
/// the read-only base and declaration order whatever the payload looked like.
///
/// The payload below names a write capability and nothing else. Decoding it
/// must still yield a grant with the read-only set underneath — read-only is
/// the default state, not an option a payload can leave out.
///
/// MUT: grant-taken-as-stored (a derived `Deserialize` would hand back exactly
/// `[WriteMemory]`, with no read-only base).
#[test]
fn a_grant_from_the_wire_keeps_the_read_only_base() {
    let raw = rmp_serde::to_vec(&vec![Capability::WriteMemory]).expect("encode");
    let mut bytes: Vec<u8> = vec![129, 172]; // fixmap(1), fixstr(len 12)
    bytes.extend_from_slice(b"capabilities");
    bytes.extend_from_slice(&raw);

    let grant: Grant = rmp_serde::from_slice(&bytes).expect("decode");
    assert_eq!(
        grant.capabilities(),
        &[
            Capability::ListModules,
            Capability::ReadMemory,
            Capability::WriteMemory,
        ],
        "the read-only base is restored and the order is the declared one"
    );
}
/// An empty boot token is refused rather than accepted: two references with
/// the same PID and no token would compare equal, and the PID-reuse
/// protection would silently be gone. A caller that cannot get the token
/// must fail, not fall back to an empty one.
///
/// MUT: empty-boot-token-accepted (`new` returning `Ok` for `""` makes two
/// different processes with one PID look like the same target).
#[test]
fn an_empty_boot_token_is_refused() {
    assert_eq!(
        TargetRef::new(4242, String::new()),
        Err(TargetError::EmptyBootToken)
    );
}
/// An empty boot token is refused on the wire too, not only by the
/// constructor: a `TargetRef` read back goes through `new`, so a payload
/// cannot produce a target that compares equal to another with the same PID.
///
/// MUT: target-taken-as-stored (a derived `Deserialize` would hand back the
/// empty token as encoded).
#[test]
fn an_empty_boot_token_is_refused_on_the_wire() {
    // Hand-built: a two-field map whose boot_token is the empty fixstr.
    let mut wire: Vec<u8> = vec![130, 163]; // fixmap(2), fixstr(3)
    wire.extend_from_slice(b"pid");
    wire.extend_from_slice(&rmp_serde::to_vec(&4242i32).unwrap());
    wire.extend_from_slice(&[170]); // fixstr(10)
    wire.extend_from_slice(b"boot_token");
    wire.extend_from_slice(&[160]); // fixstr(0) = ""

    let outcome: Result<TargetRef, _> = rmp_serde::from_slice(&wire);
    assert!(
        outcome.is_err(),
        "an empty boot token must not decode: {outcome:?}"
    );
}

/// `AllocExec` 排在 `InstallHook` 与 `Inject` 之间，与枚举声明序一致。`Grant` 的
/// 序列化、短名表都按这个次序读；两处不一致会让「先声明先出现」不再成立。
///
/// MUT: alloc-exec-ranked-with-inject (giving it `Inject`'s slot collapses the two
/// in a grant holding both).
#[test]
fn alloc_exec_ranks_between_install_hook_and_inject() {
    let grant = Grant::read_only()
        .with(Capability::Inject)
        .with(Capability::AllocExec)
        .with(Capability::InstallHook);
    assert_eq!(
        grant.capabilities(),
        &[
            Capability::ListModules,
            Capability::ReadMemory,
            Capability::InstallHook,
            Capability::Inject,
            Capability::AllocExec,
        ],
        "declaration order: InstallHook, Inject, AllocExec"
    );
}
