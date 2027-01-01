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

#[cfg(target_os = "linux")]
/// A read-only session on some other process, opened by pid - the shape
/// `open_read_only` builds, for tests that need a chosen target.
fn live_session_of(pid: i32) -> Session {
    let process = kotama_host::TargetProcess::open(pid).expect("open the target");
    Session::read_only(process)
}

/// 这些测试读写**本进程**的内存（`scan_start` 的基线是全进程快照；pointer scan 的
/// 夹具靠「窗口里没有别的槽」）。快照会把夹具里的字复制进堆，若两者并行，
/// pointer scan 会看见重复指针、耗尽访问预算而漏掉夹具链——所以它们互相串行。
#[cfg(target_os = "linux")]
static SELF_MEMORY: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "linux")]
fn self_memory() -> std::sync::MutexGuard<'static, ()> {
    SELF_MEMORY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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
    let handle = registry
        .authorize_handle("s6", Capability::ListModules)
        .1
        .expect("allowed yields a handle");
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
    assert!(registry
        .authorize_handle("s7", Capability::ListModules)
        .1
        .is_none());
    assert_eq!(
        registry.authorize("s7", Capability::ListModules),
        Verdict::Unknown
    );
    assert_eq!(
        registry.audit().len(),
        3,
        "the earlier decisions are still there: allowed, then unknown after close, then the handle lookup"
    );
}

/// The registry is `Send + Sync`: a server face shares one across tasks.
#[test]
fn the_registry_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Registry>();
}
/// `reference()` returns what was issued, `None` for an unknown id, and
/// `None` once the session is closed.
///
/// mutate: reference-always-none (a `reference()` that forgets its sessions
/// leaves callers unable to show what a session is).
#[test]
fn reference_tracks_the_registry() {
    let registry = Registry::new();
    assert!(registry.reference("s8").is_none());
    let issued = registry
        .register("s8", live_session(), Grant::read_only())
        .unwrap();
    assert_eq!(registry.reference("s8"), Some(issued));
    registry.close("s8");
    assert!(registry.reference("s8").is_none());
}

/// `is_empty()` follows the registry, including after the last close.
///
/// mutate: never-empty (an `is_empty` that is always false makes an empty
/// registry look occupied).
#[test]
fn empty_follows_the_last_close() {
    let registry = Registry::new();
    assert!(registry.is_empty());
    registry
        .register("s9", live_session(), Grant::read_only())
        .unwrap();
    assert!(!registry.is_empty());
    assert_eq!(registry.len(), 1);
    registry.close("s9");
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
}

/// The handle is handed out only next to an allowed decision. A refused or
/// unknown id yields no handle at all — there is no `authorize` then `session`
/// gap for a close or a re-registration to slip into.
///
/// mutate: handle-without-decision (handing back the handle for a refused
/// request is the bypass the single critical section exists to close).
#[test]
fn a_handle_comes_only_with_an_allowed_decision() {
    let registry = Registry::new();
    registry
        .register("s10", live_session(), Grant::read_only())
        .unwrap();

    let (verdict, handle) = registry.authorize_handle("s10", Capability::ListModules);
    let handle = handle.expect("allowed yields a handle");
    assert_eq!(verdict, Verdict::Allowed);
    assert_eq!(handle.process().pid(), std::process::id() as i32);

    assert!(registry
        .authorize_handle("s10", Capability::WriteMemory)
        .1
        .is_none());
    assert!(registry
        .authorize_handle("ghost", Capability::ListModules)
        .1
        .is_none());
}

/// A `Session` built with write access but registered with a read-only grant
/// is refused by the registry — and the registry never hands out its handle.
/// The host layer would let that handle write; the registry's answer is about
/// the grant, and it does not leak the means to bypass it.
///
/// mutate: grant-from-handle (answering from the handle's own `write_allowed()`
/// instead of the registered grant lets a mis-registered session write).
#[test]
fn a_writable_session_registered_read_only_is_still_refused() {
    let registry = Registry::new();
    let process = kotama_host::TargetProcess::open(i32::try_from(std::process::id()).unwrap())
        .expect("open self");
    let writable = Session::with_write(process).expect("open self writable");
    assert!(writable.write_allowed(), "the handle itself can write");

    registry
        .register("s11", writable, Grant::read_only())
        .unwrap();
    assert_eq!(
        registry.authorize("s11", Capability::WriteMemory),
        Verdict::Refused
    );
    assert!(registry
        .authorize_handle("s11", Capability::WriteMemory)
        .1
        .is_none());
}

/// Under concurrency the audit's order is the order decisions happened in.
///
/// A round registers `probe` read-only, refuses a write, closes, re-registers
/// with write, allows. The refusal strictly precedes the allowance — it can
/// only happen before the re-registration, the allowance only after — so any
/// audit where the allowance lands first is out of order.
///
/// The refusal's `join` here pins the cause: it has finished, record and all,
/// before the re-registration. That is what makes the order a fact rather
/// than a likelihood — and also why a two-lock mutant passes this test (the
/// join, not the lock, holds the order). The one-lock shape is by construction;
/// the S0 below is what a wrong lookup looks like from the outside.
#[test]
fn the_audit_keeps_decision_order_under_concurrency() {
    let registry = std::sync::Arc::new(Registry::new());
    let rounds = 200u32;

    let writer = {
        let registry = std::sync::Arc::clone(&registry);
        std::thread::spawn(move || {
            for i in 0..rounds {
                let id = format!("probe-{i}");
                registry
                    .register(&id, live_session(), Grant::read_only())
                    .unwrap();
                let (registry2, id2) = (std::sync::Arc::clone(&registry), id.clone());
                let refuser =
                    std::thread::spawn(move || registry2.authorize(&id2, Capability::WriteMemory));
                let refused = refuser.join().unwrap();
                assert_eq!(refused, Verdict::Refused);
                registry.close(&id);
                registry
                    .register(
                        &id,
                        live_session(),
                        Grant::read_only().with(Capability::WriteMemory),
                    )
                    .unwrap();
                let allowed = registry.authorize(&id, Capability::WriteMemory);
                assert_eq!(allowed, Verdict::Allowed);
            }
        })
    };

    // Contention on the audit lock from the side, to widen any gap.
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let registry = std::sync::Arc::clone(&registry);
            std::thread::spawn(move || {
                for _ in 0..2_000 {
                    std::hint::black_box(registry.audit().len());
                }
            })
        })
        .collect();

    writer.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }

    let audit = registry.audit();
    for i in 0..rounds {
        let id = format!("probe-{i}");
        let refused_at = audit
            .iter()
            .position(|d| d.session == id && d.verdict == Verdict::Refused)
            .expect("the refusal was recorded");
        let allowed_at = audit
            .iter()
            .position(|d| d.session == id && d.verdict == Verdict::Allowed)
            .expect("the allowance was recorded");
        assert!(
            refused_at < allowed_at,
            "probe-{i}: the refusal happened first but the allowance was recorded first"
        );
    }
}
/// `authorize` returns this call's own verdict — never another caller's.
///
/// A refused write and an allowed read race on the same id from eight threads.
/// An implementation that looks the verdict up afterwards, by id, would hand
/// one thread's `Allowed` to a thread that asked to write.
///
/// mutate: verdict-looked-up-afterwards (recovering the verdict from the
/// shared audit by id reports the other call's decision).
#[test]
fn authorize_returns_its_own_verdict_under_concurrency() {
    let registry = Registry::new();
    registry
        .register("x", live_session(), Grant::read_only())
        .unwrap();
    let registry = std::sync::Arc::new(registry);
    let mut wrong_threads = 0usize;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let registry = std::sync::Arc::clone(&registry);
            handles.push(scope.spawn(move || {
                let mut wrong = 0;
                for _ in 0..20_000 {
                    if registry.authorize("x", Capability::WriteMemory) != Verdict::Refused {
                        wrong += 1;
                    }
                }
                wrong
            }));
        }
        for _ in 0..4 {
            let registry = std::sync::Arc::clone(&registry);
            handles.push(scope.spawn(move || {
                for _ in 0..20_000 {
                    std::hint::black_box(registry.authorize("x", Capability::ListModules));
                }
                0
            }));
        }
        for handle in handles {
            if handle.join().unwrap() > 0 {
                wrong_threads += 1;
            }
        }
    });
    assert_eq!(wrong_threads, 0, "a refused write was reported as allowed");
}

/// Opening by pid registers a read-only session in one step: the grant is
/// built here, not passed in, and the reference carries the target's own boot
/// token.
#[test]
fn open_read_only_registers_a_read_only_session() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    let reference = registry.open_read_only("live", pid).expect("opens");
    assert_eq!(reference.id, "live");
    assert_eq!(reference.target.pid(), pid);
    assert!(!reference.target.boot_token().is_empty());
    assert_eq!(reference.grant, Grant::read_only(), "read-only, exactly");
    assert_eq!(registry.len(), 1);
}

/// A pid that is not there is the host's error, with its Display form and the
/// host error as its source; a second open under the same id is the registry's.
#[test]
fn the_two_ways_an_open_fails_are_told_apart() {
    let registry = Registry::new();
    let dead = registry
        .open_read_only("dead", 2_147_483_646)
        .expect_err("no such pid");
    assert!(matches!(dead, OpenError::Host(_)), "{dead:?}");
    assert!(
        dead.to_string().starts_with("open process: "),
        "the Display names the step: {dead}"
    );
    assert!(
        std::error::Error::source(&dead).is_some(),
        "the host error is reachable as the source"
    );

    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("dup", pid).expect("first opens");
    let again = registry
        .open_read_only("dup", pid)
        .expect_err("already registered");
    assert!(
        matches!(again, OpenError::Register(RegisterError::DuplicateId(ref id)) if id == "dup"),
        "{again:?}"
    );
    assert!(
        again.to_string().starts_with("register: "),
        "the Display names the step: {again}"
    );
    assert!(
        again.to_string().contains("already registered"),
        "and the cause is in it: {again}"
    );
    assert!(
        std::error::Error::source(&again).is_some(),
        "the register error is reachable as the source"
    );
    assert_eq!(registry.len(), 1, "the first session is untouched");
}

/// A live session's module table: the registry decides, the handle reads, and
/// the decision is in the audit like every other one.
///
/// mutate: table-not-audited (reading the table without going through
/// `authorize_handle` leaves no entry).
#[test]
fn the_module_table_comes_with_an_audit_entry() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("live", pid).expect("opens");
    let before = registry.audit().len();
    let table = registry.module_table("live").expect("reads the table");
    assert!(!table.is_empty(), "a live process has modules");
    assert!(
        table.iter().any(|module| !module.path.is_empty()),
        "at least one module has a path: {table:?}"
    );
    let after = registry.audit();
    assert_eq!(after.len(), before + 1, "one decision, one entry");
    let last = after.last().expect("an entry");
    assert_eq!(last.session, "live");
    assert_eq!(last.capability, Capability::ListModules);
    assert_eq!(last.verdict, Verdict::Allowed);
}

/// A session nobody opened has no table, and the answer says which kind of no.
///
/// mutate: table-unknown-as-refused (reporting an unknown id as a refused one
/// hides a typo as a permission problem).
#[test]
fn a_table_for_an_unknown_session_is_unknown_not_refused() {
    let registry = Registry::new();
    let error = registry.module_table("ghost").expect_err("no such session");
    assert!(
        matches!(error, TableError::Denied(Verdict::Unknown)),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("no session by that id"),
        "{error}"
    );
    assert_eq!(
        registry.audit().last().map(|d| d.verdict),
        Some(Verdict::Unknown),
        "the refusal is audited too"
    );
}

/// The fingerprint door is ReadMemory and it opens for a read-only session:
/// the ids name every image the process maps, in the same 64-hex shape a
/// kotama:// URI carries.
#[cfg(target_os = "linux")]
#[test]
fn fingerprints_name_the_images_a_session_maps() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry
        .module_fingerprints("s1")
        .expect("read-only reaches it");
    assert!(!rows.is_empty(), "a live process maps images");
    assert!(
        rows.iter()
            .any(|(path, id)| !path.is_empty() && id.len() == 64),
        "each image gets a 64-hex id: {rows:?}"
    );
    // And the door does not open for a session that is not registered.
    assert!(matches!(
        registry.module_fingerprints("nope"),
        Err(TableError::Denied(Verdict::Unknown))
    ));
}

/// 越过映像的读被拒，且拒的理由是「越界」不是「读失败」——两者在面上
/// 折叠成同一句，但在 registry 这里分得开，否则一条越界会伪装成 OS 错误。
#[cfg(target_os = "linux")]
#[test]
fn a_read_past_the_image_is_out_of_range() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry.module_fingerprints("s1").expect("fingerprints");
    let (_path, id) = rows
        .iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    // Far past any PT_LOAD span: the test binary is megabytes, not terabytes.
    let size = 1_u64 << 40;
    let error = registry
        .read_memory("s1", id, size, 1)
        .expect_err("one past the end");
    assert!(matches!(error, ReadError::OutOfRange), "{error:?}");
}

/// 边界是**整个** PT_LOAD 跨度，不是首段：读映像尾部（`.data`/`.bss` 所在）
/// 必须成功。rva 要用 `image_span` 的口径（从 ELF 头起算）——`ModuleInfo.size`
/// 从可执行段起点量，直接拿它当 rva 落在代码段里，什么也守不住。
#[cfg(target_os = "linux")]
#[test]
fn a_read_at_the_tail_of_the_image_succeeds() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry.module_fingerprints("s1").expect("fingerprints");
    let (path, id) = rows
        .iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    let span = registry.image_span("s1", path).expect("the image spans");
    // An independent anchor: the image spans past the executable mappings the
    // module table reports. If both the span and the reader were cut the same
    // way, this is what would still notice.
    let table_size = registry
        .module_table("s1")
        .expect("table")
        .into_iter()
        .find(|m| &m.path == path)
        .expect("row")
        .size;
    assert!(
        span > table_size,
        "the PT_LOAD span is wider than the executable span: {span} vs {table_size}"
    );
    // The last byte is inside; the read must succeed. One past is not.
    let tail = registry
        .read_memory("s1", id, span - 1, 1)
        .expect("the last byte of the image is readable");
    assert_eq!(tail.len(), 1);
    assert!(matches!(
        registry.read_memory("s1", id, span, 1),
        Err(ReadError::OutOfRange)
    ));
}

/// 两扇新门对不存在的会话都拒。平台无关：Windows 也该钉住这半。
#[test]
fn the_read_doors_refuse_a_ghost() {
    let registry = Registry::new();
    assert!(matches!(
        registry.read_memory("ghost", &"0".repeat(64), 0, 4),
        Err(ReadError::Denied(Verdict::Unknown))
    ));
    assert!(matches!(
        registry.image_span("ghost", "/x"),
        Err(ReadError::Denied(Verdict::Unknown))
    ));
    let audit = registry.audit();
    let ghosts: Vec<_> = audit
        .iter()
        .filter(|d| d.session == "ghost")
        .map(|d| (d.capability, d.verdict))
        .collect();
    assert_eq!(
        ghosts,
        vec![
            (Capability::ReadMemory, Verdict::Unknown),
            (Capability::ReadMemory, Verdict::Unknown),
        ],
        "a refusal is a decision and leaves its row"
    );
}

/// 允许的读也留一行：fingerprints、span、read 各一条。
///
/// mutate: allowed-not-audited (pushing no row on an allowed read).
#[cfg(target_os = "linux")]
#[test]
fn an_allowed_read_leaves_its_row() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let before = registry.audit().len();
    let (path, id) = registry
        .module_fingerprints("s1")
        .expect("fingerprints")
        .into_iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    let span = registry.image_span("s1", &path).expect("span");
    let _ = registry.read_memory("s1", &id, span - 1, 1).expect("read");
    let audit = registry.audit();
    let tail: Vec<_> = audit[before..]
        .iter()
        .map(|d| (d.session.as_str(), d.capability, d.verdict))
        .collect();
    assert_eq!(
        tail,
        vec![
            ("s1", Capability::ReadMemory, Verdict::Allowed),
            ("s1", Capability::ReadMemory, Verdict::Allowed),
            ("s1", Capability::ReadMemory, Verdict::Allowed),
        ],
        "one allowed row per door: fingerprints, span, read"
    );
}

/// `scan_start` 找到我们刚放进自己内存的哨兵值。
#[cfg(target_os = "linux")]
#[test]
fn scan_start_finds_a_value_we_put_in_memory() {
    let _serial = self_memory();
    let sentinel = Box::new(0x0123_4567_89ab_cdef_u64);
    let address = std::ptr::from_ref(&*sentinel) as u64;
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x0123_4567_89ab_cdef),
        )
        .expect("the scan runs");
    assert!(
        out.hits.iter().any(|hit| hit.address == address),
        "the sentinel at {address:#x} is a hit ({} hits)",
        out.hits.len()
    );
    // A ghost session is refused by the same door.
    assert!(matches!(
        registry.scan_start("ghost", &kotama_host::scanner::Value::U64(1)),
        Err(ScanError::Denied(Verdict::Unknown))
    ));
    drop(sentinel);
}

/// 续扫：值变了 → Changed 保留；Unchanged 丢；未知 scan_id 报 UnknownScan。
#[cfg(target_os = "linux")]
#[test]
fn scan_next_narrows_by_predicate() {
    let _serial = self_memory();
    let mut sentinel = Box::new(0x1111_2222_3333_4444_u64);
    let address = std::ptr::from_ref(&*sentinel) as u64;
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x1111_2222_3333_4444),
        )
        .expect("first scan");
    assert!(!out.scan_id.is_empty(), "a scan has an id");
    assert!(out.hits.iter().any(|h| h.address == address));
    *sentinel = 0x5555_6666_7777_8888;
    let changed = registry
        .scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Changed, 1)
        .expect("changed");
    assert!(
        changed.hits.iter().any(|h| h.address == address),
        "the value changed, Changed keeps the address"
    );
    // next_scan refreshes the history, so change the value again before asking
    // for Unchanged - the refreshed one becomes the old one.
    *sentinel = 0x9999_aaaa_bbbb_cccc;
    let unchanged = registry
        .scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Unchanged, 1)
        .expect("unchanged");
    assert!(
        !unchanged.hits.iter().any(|h| h.address == address),
        "its value is no longer its old one, Unchanged drops it"
    );
    assert!(matches!(
        registry.scan_next("scan-999", &kotama_host::scanner::Predicate::Unchanged, 1),
        Err(ScanError::UnknownScan)
    ));
    drop(sentinel);
}

/// 关闭会话把它的扫描一起清掉：scan_next 报 UnknownScan，不留孤儿。
#[cfg(target_os = "linux")]
#[test]
fn close_drops_the_scans_of_a_session() {
    let _serial = self_memory();
    let sentinel = Box::new(0x0bad_cafe_dead_beef_u64);
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x0bad_cafe_dead_beef),
        )
        .expect("first scan");
    assert!(registry.close("s1"));
    assert!(
        matches!(
            registry.scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Unchanged, 1),
            Err(ScanError::UnknownScan)
        ),
        "a closed session leaves no scan behind"
    );
    drop(sentinel);
}

/// `scan_id` 绑会话身份：close 后同 id 重注册，旧扫描无效。
#[cfg(target_os = "linux")]
#[test]
fn a_reregistered_session_does_not_revive_an_old_scan() {
    let _serial = self_memory();
    let sentinel = Box::new(0x0bad_cafe_dead_beef_u64);
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x0bad_cafe_dead_beef),
        )
        .expect("first scan");
    registry.close("s1");
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    assert!(matches!(
        registry.scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Unchanged, 1),
        Err(ScanError::UnknownScan)
    ));
    drop(sentinel);
}

/// 扫描会话有上限：最旧的被挤掉。
#[cfg(target_os = "linux")]
#[test]
fn the_oldest_scan_is_evicted_at_the_cap() {
    let _serial = self_memory();
    let sentinel = Box::new(0x1111_2222_3333_4444_u64);
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let mut first = String::new();
    for round in 0..8 {
        let out = registry
            .scan_start(
                "s1",
                &kotama_host::scanner::Value::U64(0x1111_2222_3333_4444),
            )
            .expect("scan");
        if round == 0 {
            first = out.scan_id.clone();
        }
    }
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x1111_2222_3333_4444),
        )
        .expect("the ninth scan");
    assert!(matches!(
        registry.scan_next(&first, &kotama_host::scanner::Predicate::Unchanged, 1),
        Err(ScanError::UnknownScan)
    ));
    assert!(registry
        .scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Unchanged, 1)
        .is_ok());
    drop(sentinel);
}

/// 写回：Changed 之后的那一轮就是新的「上一轮」——同值再 Unchanged 仍保留。
#[cfg(target_os = "linux")]
#[test]
fn a_changed_scan_writes_its_history_back() {
    let _serial = self_memory();
    let mut sentinel = Box::new(0x1111_2222_3333_4444_u64);
    let address = std::ptr::from_ref(&*sentinel) as u64;
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x1111_2222_3333_4444),
        )
        .expect("first scan");
    *sentinel = 0x5555_6666_7777_8888;
    let changed = registry
        .scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Changed, 1)
        .expect("changed");
    assert!(changed.hits.iter().any(|h| h.address == address));
    // No further change: if Changed wrote back, Unchanged now keeps it (it did
    // not move since); without the write-back the old value is still the
    // history and Unchanged would drop it.
    let kept = registry
        .scan_next(&out.scan_id, &kotama_host::scanner::Predicate::Unchanged, 1)
        .expect("unchanged");
    assert!(
        kept.hits.iter().any(|h| h.address == address),
        "the value did not move since Changed, so Unchanged keeps it"
    );
    drop(sentinel);
}

/// 16 路并发 scan_next 全都要答（串行化后不烧重试预算）。
#[cfg(target_os = "linux")]
#[test]
fn many_concurrent_scan_next_calls_all_answer() {
    let _serial = self_memory();
    let sentinel = Box::new(0x1111_2222_3333_4444_u64);
    let registry = std::sync::Arc::new(Registry::new());
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let out = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x1111_2222_3333_4444),
        )
        .expect("first scan");
    let scan_id = out.scan_id.clone();
    let mut handles = Vec::new();
    for _ in 0..16 {
        let registry = std::sync::Arc::clone(&registry);
        let scan_id = scan_id.clone();
        handles.push(std::thread::spawn(move || {
            registry.scan_next(&scan_id, &kotama_host::scanner::Predicate::Unchanged, 1)
        }));
    }
    for handle in handles {
        let result = handle.join().expect("no panic");
        assert!(
            result.is_ok(),
            "a live scan never answers UnknownScan: {result:?}"
        );
    }
    drop(sentinel);
}

/// 指针扫描：一个 static 槽持有目标地址 → 链的锚在模块里、uri 是稳定身份。
#[cfg(target_os = "linux")]
#[test]
fn ptr_scan_finds_a_chain_to_a_static_slot() {
    let _serial = self_memory();
    use std::sync::atomic::{AtomicU64, Ordering};
    static SLOT: AtomicU64 = AtomicU64::new(0);
    let target = Box::new(0x1111_2222_3333_4444_u64);
    let address = std::ptr::from_ref(&*target) as u64;
    SLOT.store(address, Ordering::SeqCst);
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    // Same budget as the depth test: the default `max_slots` truncates in a full-suite run.
    let options = kotama_host::pointer::PointerScanOptions {
        max_slots: usize::MAX,
        max_visits: usize::MAX,
        ..kotama_host::pointer::PointerScanOptions::default()
    };
    let out = registry
        .ptr_scan_with("s1", address, 2, &options)
        .expect("pointer scan");
    assert!(
        !out.chains.is_empty(),
        "the static slot holds the address, and a chain must reach it"
    );
    let with_uri = out.chains.iter().find(|c| c.uri.is_some());
    assert!(
        with_uri.is_some(),
        "the anchor is in the test binary, which has a fingerprint: {:?}",
        out.chains
    );
    let uri = with_uri.unwrap().uri.as_ref().unwrap();
    assert!(uri.starts_with("kotama://"), "{uri}");
    // Every uri in the answer must resolve: same live module id, rva inside
    // the image - exactly what live_read will accept.
    for chain in out.chains.iter().filter(|chain| chain.uri.is_some()) {
        let uri = chain.uri.as_ref().unwrap();
        let rest = uri.strip_prefix("kotama://").expect("prefix");
        let (id, rva) = rest.split_once('/').expect("id/rva");
        let rva = u64::from_str_radix(rva, 16).expect("hex rva");
        let byte = registry
            .read_memory("s1", id, rva, 1)
            .unwrap_or_else(|error| panic!("{uri} does not resolve: {error:?}"));
        assert_eq!(byte.len(), 1);
    }
    // A ghost session is refused by the door.
    assert!(matches!(
        registry.ptr_scan("ghost", address, 2),
        Err(ScanError::Denied(Verdict::Unknown))
    ));
    drop(target);
    SLOT.store(0, Ordering::SeqCst);
}

/// page-tail 门：rva 落在跨度内才有 uri，越过就没有；边界在 `span - 1` / `span`。
#[test]
fn a_uri_is_given_only_inside_the_span() {
    let id = "ab".repeat(32);
    assert_eq!(
        chain_uri(Some(&id), Some(0x1000), 0x0),
        Some(format!("kotama://{id}/0"))
    );
    assert_eq!(
        chain_uri(Some(&id), Some(0x1000), 0xfff),
        Some(format!("kotama://{id}/fff"))
    );
    // The page tail: rva == span is past the last byte, so no uri.
    assert_eq!(chain_uri(Some(&id), Some(0x1000), 0x1000), None);
    assert_eq!(chain_uri(Some(&id), Some(0x1000), 0x3470), None);
    // No fingerprint or no span: no uri either way.
    assert_eq!(chain_uri(None, Some(0x1000), 0), None);
    assert_eq!(chain_uri(Some(&id), None, 0), None);
}

/// depth 原样转发：造一条真实两跳的链（模块静态槽 → 堆上的槽 → 目标），
/// depth=1 看不到它、depth=2 才看到。depth 被改小或改 0 都会露馅。
///
/// 目标与中间槽放在一块私有的 1 MiB `Vec` 里，只写两字、其余保持零：`address`
/// 取区域偏下处（1/8），`middle` 在它上方 8 KiB。这样几何上构造保证两件事：
/// `middle` 不在 host `max_offset`（目标之前 4 KiB）的单侧窗口里，所以 SLOT
/// 的值不是一条合法一跳链；窗口内只有夹具自己的槽（其余全零不进索引），整个
/// 进程也只有一个静态槽指向这块区域，所以窗口里没有竞争者、夹具链是唯一成链的，
/// 不会在链表撞 `max_chains` 或访问预算时被挤掉。
///
/// 中间槽在堆上而不是另一个静态量，因为 host 把模块内的槽当锚、不放进
/// frontier——两个静态量串不成两跳。夹具链按「模块是测试二进制 + 锚槽读出
/// 来是 middle_addr」认，不按 rva 猜（rva 从 ELF 头算，模块表的 base 不是它）。
#[cfg(target_os = "linux")]
#[test]
fn ptr_scan_forwards_the_depth_it_was_given() {
    let _serial = self_memory();
    use std::sync::atomic::{AtomicU64, Ordering};
    static SLOT: AtomicU64 = AtomicU64::new(0);
    // One sparse region; two words are written, the rest stays zero.
    const REGION: usize = 1024 * 1024;
    const TARGET_AT: usize = 0x20_000;
    const MIDDLE_AT: usize = TARGET_AT + 0x2000;
    let mut region: Vec<u64> = vec![0; REGION / 8];
    let base = std::ptr::from_ref(&region[0]) as u64;
    let address = base + TARGET_AT as u64;
    let middle_addr = base + MIDDLE_AT as u64;
    region[TARGET_AT / 8] = 0x1111_2222_3333_4444;
    region[MIDDLE_AT / 8] = address;
    // SLOT -> middle -> target: two hops from a static anchor.
    SLOT.store(middle_addr, Ordering::SeqCst);
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let (exe_path, exe) = registry
        .module_fingerprints("s1")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .expect("the test binary is mapped");
    let mine = |chains: &[PtrChain]| -> Vec<Vec<u64>> {
        chains
            .iter()
            .filter(|chain| chain.uri.is_some())
            .filter(|chain| chain.module == exe_path)
            .filter(|chain| {
                registry
                    .read_memory("s1", &exe, chain.rva, 8)
                    .map(|bytes| {
                        bytes.len() == 8
                            && u64::from_le_bytes(bytes.try_into().unwrap()) == middle_addr
                    })
                    .unwrap_or(false)
            })
            .map(|chain| chain.offsets.clone())
            .collect()
    };
    // A live process holds more slots than the default `max_slots` allows in a full-suite run, so
    // the default budget truncates there - which used to read as a rare "0 chains" (L14712). The
    // test asks with a budget that cannot cut the fixture out; `truncated` itself cannot be asserted
    // false here, because unreadable kernel pages set it too (see below) - the cause bits can:
    // `slots_truncated` / `visits_truncated` are false on the widened budgets.
    let options = kotama_host::pointer::PointerScanOptions {
        max_slots: usize::MAX,
        max_visits: usize::MAX,
        ..kotama_host::pointer::PointerScanOptions::default()
    };
    // With no slots allowed the answer comes back empty and `slots_truncated` names that cause
    // (the aggregate `truncated` alone cannot: unreadable kernel pages set it too); below,
    // `max_chains: 0` / `max_visits: 0` do the same job for their budgets.
    // mutate: M160 (ptr_scan_with ignores the options it was given).
    let starved = registry
        .ptr_scan_with(
            "s1",
            address,
            2,
            &kotama_host::pointer::PointerScanOptions {
                max_slots: 0,
                ..kotama_host::pointer::PointerScanOptions::default()
            },
        )
        .expect("starved scan");
    assert!(starved.truncated, "no slots allowed is a truncated answer");
    assert!(starved.slots_truncated, "the slot budget is the cause");
    assert!(!starved.visits_truncated, "no visit budget was hit");
    assert!(starved.chains.is_empty(), "and it found nothing");
    // `max_chains` is a clean discriminator for "the options reach the scan": with zero
    // allowed chains the answer is empty, while a scan that ignored the options would
    // answer from its default budget.
    // mutate: M160 (ptr_scan_with ignores the options it was given).
    let none = registry
        .ptr_scan_with(
            "s1",
            address,
            2,
            &kotama_host::pointer::PointerScanOptions {
                max_chains: 0,
                ..options.clone()
            },
        )
        .expect("limited scan");
    assert!(none.chains.is_empty(), "max_chains 0 is honoured");
    assert!(!none.slots_truncated, "max_chains is not one of the causes");
    assert!(
        !none.visits_truncated,
        "max_chains is not one of the causes"
    );
    // And the visit budget is forwarded too: with no visits allowed the walk stops before any chain.
    let no_visits = registry
        .ptr_scan_with(
            "s1",
            address,
            2,
            &kotama_host::pointer::PointerScanOptions {
                max_visits: 0,
                ..options.clone()
            },
        )
        .expect("no-visit scan");
    assert!(no_visits.chains.is_empty(), "max_visits 0 is honoured");
    assert!(
        no_visits.visits_truncated,
        "the visit budget names its own cause"
    );
    assert!(!no_visits.slots_truncated, "no slot budget was hit");
    let shallow = registry
        .ptr_scan_with("s1", address, 1, &options)
        .expect("depth 1");
    // Note: `truncated` is also true when a kernel page cannot be read, so a live scan
    // cannot assert it false - the widened budgets are what make the chain answer reliable (L14712).
    assert!(
        shallow.chains.iter().all(|chain| chain.offsets.len() <= 1),
        "at depth 1 every chain is the slot plus the field offset only: {:?}",
        shallow.chains
    );
    assert!(
        mine(&shallow.chains).is_empty(),
        "one hop cannot reach the target through the heap slot: {:?}",
        shallow.chains
    );
    let deep = registry
        .ptr_scan_with("s1", address, 2, &options)
        .expect("depth 2");
    let mine_deep = mine(&deep.chains);
    // A cut list can only make a positive assertion red, never green, so the
    // cap is read only when the positive fails - to say why.
    if !mine_deep.iter().any(|offsets| offsets.len() == 2) {
        let cap = kotama_host::pointer::PointerScanOptions::default().max_chains;
        panic!(
            "depth 2 does not reach the target from SLOT through the heap slot \
             ({} chains of a cap of {cap}): {:?}",
            deep.chains.len(),
            deep.chains
        );
    }
    SLOT.store(0, Ordering::SeqCst);
    drop(region);
}

/// `Registry::stack`：外部靶（本进程不能 attach 自己的线程组）→ 每帧带 `uri`
/// （与 `ptr_scan` 同一把尺），uri 里的 rva 能经 `read_memory` 读到——「followed
/// up without an address」在 registry 层就通。ghost 按 registry 原话拒。
///
/// mutate: uri-rule-ignored (chain_uri hands a uri for any module).
#[cfg(target_os = "linux")]
#[test]
fn stack_hands_uris_that_read_back() {
    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleep");
    std::thread::sleep(std::time::Duration::from_millis(150));
    let registry = Registry::new();
    let pid = i32::try_from(child.id()).expect("pid fits");
    registry
        .open_read_only("s1", pid)
        .expect("open the sleeper read-only");
    // Stacking needs `Trace`: a read-only session may not stop the target.
    registry.close("s1");
    registry
        .register(
            "s1",
            live_session_of(pid),
            Grant::read_only().with(Capability::Trace),
        )
        .expect("register the traced session");
    let fingerprints: HashMap<String, String> = registry
        .module_fingerprints("s1")
        .expect("fingerprints")
        .into_iter()
        .collect();
    let out = registry.stack("s1").expect("stacks");
    assert!(!out.threads.is_empty(), "at least one thread: {out:?}");
    let mut seen_uri = false;
    for thread in &out.threads {
        for frame in &thread.frames {
            let Some(uri) = frame.uri.as_deref() else {
                // A frame outside any fingerprinted module has no uri; its
                // module is empty too - it is not a module with a failed uri.
                assert!(
                    frame.module.is_empty() || !frame.module.starts_with('/'),
                    "a module path without a uri: {frame:?}"
                );
                continue;
            };
            seen_uri = true;
            assert!(uri.starts_with("kotama://"), "{uri}");
            let (id, rva) = uri
                .strip_prefix("kotama://")
                .and_then(|rest| rest.split_once('/'))
                .expect("uri shape");
            let rva = u64::from_str_radix(rva, 16).expect("hex rva");
            assert_eq!(rva, frame.rva, "the uri carries the frame's rva");
            // The id in the uri is the frame's own module's fingerprint, not
            // some other module's that happens to read back.
            assert_eq!(
                fingerprints.get(&frame.module).map(String::as_str),
                Some(id),
                "the uri names the frame's module: {frame:?}"
            );
            // The uri resolves through the same session: one byte at that rva.
            let byte = registry
                .read_memory("s1", id, rva, 1)
                .unwrap_or_else(|error| panic!("{uri} does not read back: {error:?}"));
            assert_eq!(byte.len(), 1);
        }
    }
    assert!(seen_uri, "sleep's own frames carry uris: {out:?}");
    // Unknown id: refused in the registry's words, and the refusal is audited.
    match registry.stack("ghost") {
        Err(ScanError::Denied(Verdict::Unknown)) => {}
        other => panic!("ghost is refused by name: {other:?}"),
    }
    assert!(
        registry
            .audit()
            .iter()
            .any(|decision| decision.session == "ghost"),
        "the refusal is on the audit"
    );
    let _ = child.kill();
    let _ = child.wait();
}

/// 本进程不能 attach 自己的线程组：`stack` 报 host 错，不是空报告。
/// 会话持有 `Trace`，才能穿过门、到达被测的 host 错。
#[cfg(target_os = "linux")]
#[test]
fn stack_on_self_is_a_host_error_not_an_empty_report() {
    let registry = Registry::new();
    // Holding Trace, so the gate lets it through to the host error under test.
    registry
        .register(
            "self",
            live_session(),
            Grant::read_only().with(Capability::Trace),
        )
        .unwrap();
    match registry.stack("self") {
        Err(ScanError::Host(kotama_host::HostError::Stack(_))) => {}
        other => panic!("attaching self is a stack error: {other:?}"),
    }
}
/// 停目标线程是自己的能力：只读会话调 `stack` 被拒（按名、留审计行），显式授予
/// `Trace` 后放行。门改回 `ReadMemory` 时第一条断言会红。
///
/// mutate: trace-gate-dropped (stack gated on ReadMemory again).
#[cfg(target_os = "linux")]
#[test]
fn a_read_only_session_may_not_stop_the_target() {
    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleep");
    std::thread::sleep(std::time::Duration::from_millis(150));
    let pid = i32::try_from(child.id()).expect("pid fits");
    let registry = Registry::new();
    registry
        .open_read_only("s1", pid)
        .expect("open the sleeper read-only");
    // Reading is what a read-only session holds: one byte comes back.
    assert!(registry.module_table("s1").is_ok());
    // Stopping is not: refused, and the refusal names Trace.
    match registry.stack("s1") {
        Err(ScanError::Denied(Verdict::Refused)) => {}
        other => panic!("a read-only session cannot stack: {other:?}"),
    }
    assert!(
        registry.audit().iter().any(|d| d.session == "s1"
            && d.capability == Capability::Trace
            && d.verdict == Verdict::Refused),
        "the refusal is on the audit, naming Trace: {:?}",
        registry.audit()
    );
    // Granted by name, the same session may stack.
    registry
        .register(
            "s2",
            live_session_of(pid),
            Grant::read_only().with(Capability::Trace),
        )
        .expect("register the traced session");
    registry
        .stack("s2")
        .expect("a session holding Trace may stack");
    let _ = child.kill();
    let _ = child.wait();
}

/// `Trace` 与写类能力一样，不在只读集里——两条断言各自成立，不靠对方。
#[test]
fn trace_is_not_a_read_only_capability() {
    assert!(!kotama_proto::READ_ONLY_CAPABILITIES.contains(&Capability::Trace));
    assert!(Grant::read_only().has(Capability::ReadMemory));
    assert!(!Grant::read_only().has(Capability::Trace));
}

/// `snapshot_diff`：没有 `scan_start` 就没有基线（按名拒）；跑了之后对现在比，
/// 改过的 8 字节字被报出来、`capped` 是事实；关闭会话连同基线一起消失。
///
/// mutate: M9 (the diff compares the baseline with itself) - the changed word is
/// not reported; this test catches it.
#[cfg(target_os = "linux")]
#[test]
fn snapshot_diff_needs_a_scan_baseline_and_reports_changes() {
    let _serial = self_memory();
    let mut sentinel = Box::new(0x1122_3344_5566_7788_u64);
    let address = std::ptr::from_ref(&*sentinel) as u64;
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    // No scan yet: there is no baseline to diff against, and that is its own
    // answer, not an empty change list.
    assert!(matches!(
        registry.snapshot_diff("s1"),
        Err(ScanError::NoBaseline)
    ));
    let _ = registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x1122_3344_5566_7788),
        )
        .expect("the scan runs and leaves its baseline");
    *sentinel = 0x8899_aabb_ccdd_eeff;
    let out = registry.snapshot_diff("s1").expect("diff");
    let found = out.changes.iter().any(|change| {
        change.address == address
            && change.old == 0x1122_3344_5566_7788
            && change.new == 0x8899_aabb_ccdd_eeff
    });
    // A running process can change more words than the report holds, and a
    // cut list can only drop our word. Under the mutation the diff is empty
    // and capped is false - so this still bites. `capped` alone is not the
    // escape hatch: it also means "a region was too big to snapshot", which is
    // true on a real target - the list has to actually be at the report limit.
    assert!(
        found || out.changes.len() >= 10_000,
        "the word at {address:#x} changed and is reported ({} changes, capped {})",
        out.changes.len(),
        out.capped
    );
    // A second `scan_start` re-takes the baseline at that moment: a word
    // changed before it is no longer a change against the baseline.
    registry
        .scan_start(
            "s1",
            &kotama_host::scanner::Value::U64(0x8899_aabb_ccdd_eeff),
        )
        .expect("the rescan re-takes the baseline");
    let again = registry.snapshot_diff("s1").expect("diff after rescan");
    assert!(
        again.changes.iter().all(|change| change.address != address),
        "the rescan re-took the baseline: our changed word is not a change any more"
    );
    // The gate is the registry's: a ghost session is refused, not answered.
    assert!(matches!(
        registry.snapshot_diff("ghost"),
        Err(ScanError::Denied(Verdict::Unknown))
    ));
    // Closing the session drops its baseline too: a fresh session under the
    // same id starts with none.
    assert!(registry.close("s1"));
    assert!(
        registry.lock().baselines.is_empty(),
        "close drops the baseline too: a kept one leaks a whole snapshot"
    );
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    assert!(matches!(
        registry.snapshot_diff("s1"),
        Err(ScanError::NoBaseline)
    ));
    drop(sentinel);
}
/// 一个模块的事实经 registry 的门读出：容器 / 架构 / 入口 / 段来自活体映像，
/// 库名来自动态段——不经节头表。门是 `ReadMemory`。
///
/// mutate: M-facts-door (the facts door answers on ListModules) - the ghost
/// test's audit row is what catches it.
#[cfg(target_os = "linux")]
#[test]
fn a_modules_facts_come_through_the_read_memory_door() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry.module_fingerprints("s1").expect("fingerprints");
    let (_path, id) = rows
        .iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    let facts = registry.module_facts("s1", id).expect("the facts");
    assert_eq!(facts.container.short(), "elf64");
    assert!(facts.sections.iter().any(|section| section.executable));
    assert!(
        !facts.needed.is_empty(),
        "a dynamically linked test binary names its libraries"
    );
    assert!(!facts.imports.is_empty(), "and the symbols it imports");
}

/// The facts door is the `ReadMemory` door: an unknown session is refused and
/// the refusal is audited, like every other decision.
#[test]
fn the_facts_door_refuses_a_ghost_and_leaves_a_trace() {
    let registry = Registry::new();
    assert!(matches!(
        registry.module_facts("ghost", &"0".repeat(64)),
        Err(ReadError::Denied(Verdict::Unknown))
    ));
    assert!(registry
        .audit()
        .iter()
        .any(|d| d.session == "ghost" && d.capability == Capability::ReadMemory));
}
/// 函数表经 registry 的门读出：发现跑在活体映像上，门是 `ReadMemory`。
///
/// mutate: M53 (the function-table door answers on ListModules) - the ghost
/// test's audit row is what catches it.
#[cfg(target_os = "linux")]
#[test]
fn a_modules_function_table_comes_through_the_read_memory_door() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry.module_fingerprints("s1").expect("fingerprints");
    let (_path, id) = rows
        .iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    let functions = registry.module_functions("s1", id).expect("the table");
    assert!(!functions.is_empty(), "the test binary has functions");
}

/// The function-table door is the `ReadMemory` door: an unknown session is
/// refused and the refusal is audited, like every other decision.
#[test]
fn the_function_table_door_refuses_a_ghost_and_leaves_a_trace() {
    let registry = Registry::new();
    assert!(matches!(
        registry.module_functions("ghost", &"0".repeat(64)),
        Err(ReadError::Denied(Verdict::Unknown))
    ));
    assert!(registry
        .audit()
        .iter()
        .any(|d| d.session == "ghost" && d.capability == Capability::ReadMemory));
}
/// The live-image door hands out a snapshot: the same fingerprint the table
/// reports, the loads as sections, bytes readable through the address space -
/// and no handle, so it can be taken across threads. Gated on `ReadMemory`.
///
/// mutate: M70 (the live-image door answers on ListModules) - the ghost test's
/// audit row is what catches it.
#[cfg(target_os = "linux")]
#[test]
fn the_live_image_door_hands_out_a_snapshot() {
    let registry = Registry::new();
    registry
        .register("s1", live_session(), Grant::read_only())
        .unwrap();
    let rows = registry.module_fingerprints("s1").expect("fingerprints");
    let (_path, id) = rows
        .iter()
        .find(|(p, _)| p.contains("kotama_registry"))
        .expect("self");
    let image = registry.live_image("s1", id).expect("the snapshot");
    assert_eq!(
        image.module_id().to_hex(),
        *id,
        "the same id the table gave"
    );
    assert!(image.sections().iter().any(|section| section.executable));
    use kotama_host::AddressSpace as _;
    let entry = image.entry_rva.expect("the test binary has an entry");
    assert!(
        image.read(entry, 1).is_some(),
        "the snapshot reads where the entry point is"
    );
}

/// The live-image door is the `ReadMemory` door: an unknown session is refused
/// and the refusal is audited, like every other decision.
#[test]
fn the_live_image_door_refuses_a_ghost_and_leaves_a_trace() {
    let registry = Registry::new();
    assert!(matches!(
        registry.live_image("ghost", &"0".repeat(64)),
        Err(ReadError::Denied(Verdict::Unknown))
    ));
    assert!(registry
        .audit()
        .iter()
        .any(|d| d.session == "ghost" && d.capability == Capability::ReadMemory));
}

/// 写计划 → 应用：计划只读旧字节、不写目标；`write_apply` 才落笔、回读核对，
/// 一份计划用一次就作废。
///
/// 写到本进程的一个 static 上（我们自己的一块内存：地址减模块基址就是 rva）。
#[cfg(target_os = "linux")]
#[test]
fn a_write_plan_is_what_write_apply_writes() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SCRATCH: AtomicU64 = AtomicU64::new(0x1122_3344_5566_7788);
    let _guard = self_memory();
    let registry = Registry::new();
    let process = kotama_host::TargetProcess::open(i32::try_from(std::process::id()).unwrap())
        .expect("open self");
    let writable = Session::with_write(process).expect("open self writable");
    registry
        .register(
            "w1",
            writable,
            Grant::read_only().with(Capability::WriteMemory),
        )
        .expect("registers");
    let address = (&SCRATCH as *const AtomicU64) as u64;
    // The static is in the data segment, past the executable span ModuleInfo.size
    // measures - so the module is matched by its path, not by the address.
    let exe = std::env::current_exe().expect("exe");
    let exe = exe.to_str().expect("utf8");
    let modules = registry.module_table("w1").expect("table");
    let module = modules
        .iter()
        .find(|m| m.path == exe)
        .expect("the test binary is in the module table");
    let module_id = registry
        .module_fingerprints("w1")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path == &module.path)
        .map(|(_, id)| id)
        .expect("a fingerprint for the module");
    // ModuleInfo.base is the executable segment's start, not the image bias
    // `read_module` measures from: the live image's own base is the bias.
    let image_base = registry.live_image("w1", &module_id).expect("image").base;
    let rva = address - image_base;
    let old = registry
        .read_memory("w1", &module_id, rva, 8)
        .expect("read old");
    assert_eq!(old, 0x1122_3344_5566_7788u64.to_le_bytes());
    let new = 0xdead_beef_cafe_1234u64.to_le_bytes().to_vec();
    // mutate: M90 (the plan is made on nothing: the old bytes are read as empty)
    let plan = registry
        .write_plan("w1", &module_id, rva, &new)
        .expect("plan");
    assert_eq!(plan.old, old, "the plan reads the bytes it would replace");
    assert_eq!(plan.new, new);
    assert_eq!(plan.length, 8);
    assert_eq!(plan.rva, rva);
    assert!(plan.plan_id.starts_with("plan-"));
    assert!(
        !plan.risks.contains(&"executable-load"),
        "a data static is not in an executable load: {:?}",
        plan.risks
    );
    assert!(!plan.risks.contains(&"unchanged"));
    // Nothing is written by planning: the target still holds the old value.
    assert_eq!(SCRATCH.load(Ordering::SeqCst), 0x1122_3344_5566_7788);
    let applied = registry.write_apply("w1", &plan.plan_id).expect("applies");
    assert_eq!(applied.length, 8);
    assert_eq!(applied.rva, rva);
    assert_eq!(SCRATCH.load(Ordering::SeqCst), 0xdead_beef_cafe_1234);
    let back = registry
        .read_memory("w1", &module_id, rva, 8)
        .expect("read back");
    assert_eq!(back, new);
    // A plan is used up by applying it.
    assert!(matches!(
        registry.write_apply("w1", &plan.plan_id),
        Err(PlanError::UnknownPlan)
    ));
    // A plan naming the current bytes says so - and still does not write.
    let same = registry
        .write_plan("w1", &module_id, rva, &new)
        .expect("plan again");
    assert!(same.risks.contains(&"unchanged"), "{:?}", same.risks);
    // And a plan over executable bytes flags that risk (it is never applied here).
    let facts = registry.module_facts("w1", &module_id).expect("facts");
    let entry = facts.entry_rva.expect("the test binary has an entry");
    let code_plan = registry
        .write_plan("w1", &module_id, entry, &[0x90, 0x90])
        .expect("a code plan");
    assert!(
        code_plan.risks.contains(&"executable-load"),
        "{:?}",
        code_plan.risks
    );
    // Restore the static for whatever runs next.
    SCRATCH.store(0x1122_3344_5566_7788, Ordering::SeqCst);
}

/// 计划在目标变化之后就不对了（`Stale`）；只读会话能算计划、不能应用；未知计划按名拒。
#[cfg(target_os = "linux")]
#[test]
fn a_stale_plan_is_refused_and_a_read_only_session_cannot_apply() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SCRATCH: AtomicU64 = AtomicU64::new(0x0102_0304_0506_0708);
    let _guard = self_memory();
    let registry = Registry::new();
    let process = kotama_host::TargetProcess::open(i32::try_from(std::process::id()).unwrap())
        .expect("open self");
    let writable = Session::with_write(process).expect("open self writable");
    registry
        .register(
            "w2",
            writable,
            Grant::read_only().with(Capability::WriteMemory),
        )
        .expect("registers");
    let address = (&SCRATCH as *const AtomicU64) as u64;
    let exe = std::env::current_exe().expect("exe");
    let exe = exe.to_str().expect("utf8");
    let modules = registry.module_table("w2").expect("table");
    let module = modules
        .iter()
        .find(|m| m.path == exe)
        .expect("the test binary is in the module table");
    let module_id = registry
        .module_fingerprints("w2")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path == &module.path)
        .map(|(_, id)| id)
        .expect("a fingerprint for the module");
    // ModuleInfo.base is the executable segment's start, not the image bias
    // `read_module` measures from: the live image's own base is the bias.
    let image_base = registry.live_image("w2", &module_id).expect("image").base;
    let rva = address - image_base;
    let plan_a = registry
        .write_plan("w2", &module_id, rva, &[0xaa; 8])
        .expect("plan A");
    // Another plan changes the bytes under it.
    let plan_b = registry
        .write_plan("w2", &module_id, rva, &[0xbb; 8])
        .expect("plan B");
    registry
        .write_apply("w2", &plan_b.plan_id)
        .expect("B applies");
    assert_eq!(
        SCRATCH.load(Ordering::SeqCst),
        u64::from_le_bytes([0xbb; 8])
    );
    assert!(matches!(
        registry.write_apply("w2", &plan_a.plan_id),
        Err(PlanError::Stale)
    ));
    // The plan is bound to the session that made it: another session asking for
    // it by id is answered as unknown - not applied, not refused-by-grant (which
    // would say the plan exists). This is not authentication (the session id is
    // caller-supplied); it only keeps a plan from being spent under another name.
    assert!(matches!(
        registry.write_apply("ro", &plan_a.plan_id),
        Err(PlanError::UnknownPlan)
    ));
    // A read-only session may plan (ReadMemory) but not apply (WriteMemory).
    registry
        .register("ro", live_session(), Grant::read_only())
        .expect("registers");
    let plan_ro = registry
        .write_plan("ro", &module_id, rva, &[0xcc; 8])
        .expect("a read-only session can plan");
    assert!(matches!(
        registry.write_apply("ro", &plan_ro.plan_id),
        Err(PlanError::Denied(_))
    ));
    assert!(matches!(
        registry.write_apply("w2", "plan-does-not-exist"),
        Err(PlanError::UnknownPlan)
    ));
    assert!(matches!(
        registry.write_plan("ghost", &module_id, rva, &[0xaa]),
        Err(PlanError::Denied(Verdict::Unknown))
    ));
    // An empty write is refused before anything is read.
    assert!(matches!(
        registry.write_plan("w2", &module_id, rva, &[]),
        Err(PlanError::Empty)
    ));
    // Closing a session drops the plans it made: the plan A that went Stale is
    // still on the table, and after the close it is gone with the session.
    assert!(registry.close("w2"));
    assert!(matches!(
        registry.write_apply("w2", &plan_a.plan_id),
        Err(PlanError::UnknownPlan)
    ));
    SCRATCH.store(0x0102_0304_0506_0708, Ordering::SeqCst);
}

/// `trace` 门是 `Trace`（只读会话拒）；自进程是多线程目标——按名拒，且**不**把它答成
/// 零命中。停目标线程是自己的能力，不是读它。
///
/// mutate: M100 (trace gated on ReadMemory: a read-only session may stop the target)
#[cfg(target_os = "linux")]
#[test]
fn trace_is_gated_on_trace_and_refuses_a_multi_threaded_target_by_name() {
    let registry = Registry::new();
    registry
        .register("ro", live_session(), Grant::read_only())
        .expect("registers");
    let module_id = registry
        .module_fingerprints("ro")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .map(|(_, id)| id)
        .expect("the test binary is mapped");
    // A read-only session is refused, and the refusal is audited.
    let before = registry.audit().len();
    assert!(matches!(
        registry.trace("ro", &module_id, 0, std::time::Duration::from_millis(10)),
        Err(ScanError::Denied(_))
    ));
    let audit = registry.audit();
    let decision = audit[before..]
        .iter()
        .find(|d| d.capability == Capability::Trace)
        .expect("the trace decision is on the audit");
    assert_eq!(decision.verdict, Verdict::Refused);
    // A session with Trace, on this multi-threaded test process: refused by
    // name with the thread count, not answered as zero hits.
    let process = kotama_host::TargetProcess::open(i32::try_from(std::process::id()).unwrap())
        .expect("open self");
    registry
        .register(
            "tr",
            Session::read_only(process),
            Grant::read_only().with(Capability::Trace),
        )
        .expect("registers");
    // The refusal is the address-free `Refused` variant - the face passes it
    // through by name - and carries the thread count.
    let Err(ScanError::Refused { reason }) =
        registry.trace("tr", &module_id, 0, std::time::Duration::from_millis(10))
    else {
        panic!("a multi-threaded target is refused, not traced");
    };
    assert!(
        reason.contains("main thread only") && reason.contains("threads"),
        "{reason}"
    );
}

/// 按名拒的每一条都**不带绝对地址**（`Refused.reason` 会原样上线）。`Detach` 的恢复
/// 失败文案曾经带 `restore 0x7f…` 原样进 `reason`（#296 adv S1）；`Attach` 内的线程
/// 守卫现在是类型化拒（`Refused`），不再被折成 `Host`。
#[cfg(target_os = "linux")]
#[test]
fn every_trace_refusal_is_address_free() {
    use kotama_host::DetachError;
    use kotama_host::{HitReport, TraceError};
    let refused = |error: TraceError| match trace_error(error) {
        ScanError::Refused { reason } => reason,
        other => panic!("expected Refused, got {other:?}"),
    };
    // Detach: two reports of one breakpoint add up (2 + 3); the detach shape is
    // address-free (the host's restore wording is dropped, never on the wire).
    let reason = refused(TraceError::Detach {
        hits: vec![
            HitReport {
                address: 0x7f5c_2a00_1234,
                hits: 2,
            },
            HitReport {
                address: 0x7f5c_2a00_1240,
                hits: 3,
            },
        ]
        .into_boxed_slice(),
        error: DetachError {
            restore_failed: true,
            detach_refused: false,
            os: None,
        },
    });
    assert!(reason.contains("after 5 hit(s)"), "{reason}");
    // The other refusals travel by name too.
    let others = [
        refused(TraceError::Refused(2)),
        refused(TraceError::NotCode),
        refused(TraceError::Stuck(
            "could not put the target into a stop".into(),
        )),
        refused(TraceError::Resolve(
            kotama_host::ReadModuleError::UnknownModule,
        )),
        refused(TraceError::Resolve(
            kotama_host::ReadModuleError::OutOfRange,
        )),
    ];
    assert!(others[0].contains("2 threads"), "{}", others[0]);
    assert!(others[1].contains("executable code only"), "{}", others[1]);
    assert!(
        others[2].contains("could not put the target into a stop"),
        "{}",
        others[2]
    );
    assert!(others[3].contains("no module"), "{}", others[3]);
    assert!(others[4].contains("leaves the module"), "{}", others[4]);
    // Every refusal that reaches the wire is address-free - not just the detach one.
    for text in std::iter::once(&reason).chain(others.iter()) {
        assert!(!text.contains("0x"), "{text}");
    }
    // Only the OS's own wording, which may carry an address, stays folded.
    let folded = trace_error(TraceError::Run(kotama_host::HostError::Proc(
        "POKE 0x7f5c2a001234 refused".into(),
    )));
    assert!(matches!(folded, ScanError::Host(_)), "{folded:?}");
}

/// 写会话入口（round 106 裁决）：`open_write` 的授予带 `WriteMemory`，`open_read_only`
/// 的不带；同一 pid 的两条会话可并存 push。
#[test]
fn open_write_grants_write_memory_and_open_read_only_does_not() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    let ro = registry.open_read_only("ro", pid).expect("opens read-only");
    let w = registry.open_write("w", pid).expect("opens for writing");
    assert_eq!(
        registry.authorize(&ro.id, Capability::WriteMemory),
        Verdict::Refused
    );
    assert_eq!(
        registry.authorize(&w.id, Capability::WriteMemory),
        Verdict::Allowed
    );
    assert_eq!(
        registry.authorize(&w.id, Capability::ReadMemory),
        Verdict::Allowed
    );
    assert!(!ro.grant.has(Capability::WriteMemory));
    assert!(w.grant.has(Capability::WriteMemory));
}

/// `hook_plan` 是只读规划（门 `ReadMemory`，只读会话可用）；不能放是**答案**
///（`feasible=false` + 相对原因、无字节），未知模块是 `Refused`。
#[cfg(target_os = "linux")]
#[test]
fn hook_plan_reads_a_plan_for_a_read_only_session_and_refuses_unknown_modules() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("ro", pid).expect("opens");
    let module_id = registry
        .module_fingerprints("ro")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .map(|(_, id)| id)
        .expect("the test binary is mapped");
    let entry = registry
        .live_image("ro", &module_id)
        .expect("image")
        .entry_rva
        .expect("an entry");
    let plan = registry
        .hook_plan("ro", &module_id, entry, &module_id, entry)
        .expect("a plan");
    assert!(plan.feasible, "{plan:?}");
    assert_eq!(plan.jump.len(), 5);
    assert_eq!(plan.original.len(), plan.overwrite);
    assert!(plan.overwrite >= 5);
    assert_eq!(
        plan.trampoline_offset,
        kotama_host::HOOK_PLAN_TRAMPOLINE_OFFSET
    );
    assert!(!plan.via_relay);
    // A data-page entry is an answer: feasible false, reason only, no bytes.
    let data = registry
        .hook_plan("ro", &module_id, 0, &module_id, 0)
        .expect("an answer");
    assert!(!data.feasible, "{data:?}");
    assert!(
        data.reason
            .as_deref()
            .unwrap_or("")
            .contains("executable code"),
        "{data:?}"
    );
    assert!(data.jump.is_empty() && data.original.is_empty());
    // An unknown module is refused by name.
    let unknown = registry
        .hook_plan("ro", &"0".repeat(64), 0, &module_id, 0)
        .expect_err("unknown module");
    assert!(matches!(unknown, ScanError::Refused { .. }), "{unknown:?}");
}

/// adv @8adb92fa 的两条 S1：relay 的 trampoline 末尾是钩子体的**绝对地址**——
/// `via_relay` 时字节**不下发**（只答形状）；hook 的 rva 与 entry 同序检查（映像内 +
/// 可执行段），越界 / 数据页都是答案或拒，不是 panic。
#[cfg(target_os = "linux")]
#[test]
fn a_relay_plan_withholds_its_trampoline_and_the_hook_rva_is_guarded() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("ro", pid).expect("opens");
    let rows = registry.module_fingerprints("ro").expect("fingerprints");
    let exe_id = rows
        .iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .map(|(_, id)| id.clone())
        .expect("the test binary");
    let libc_id = rows
        .iter()
        .find(|(path, _)| path.contains("libc.so"))
        .map(|(_, id)| id.clone())
        .expect("libc is mapped");
    let entry = registry
        .live_image("ro", &exe_id)
        .expect("exe image")
        .entry_rva
        .expect("an entry");
    let libc_facts = registry.module_facts("ro", &libc_id).expect("libc facts");
    let code_rva = libc_facts
        .sections
        .iter()
        .find(|section| section.executable)
        .map(|section| section.rva + 0x10)
        .expect("libc has an executable section");
    // The test binary and libc are mapped far apart: the plan goes via a relay.
    let plan = registry
        .hook_plan("ro", &exe_id, entry, &libc_id, code_rva)
        .expect("a plan");
    assert!(plan.feasible, "{plan:?}");
    assert!(
        plan.via_relay,
        "exe to libc is out of rel32 reach: {plan:?}"
    );
    assert!(
        plan.trampoline.is_empty(),
        "a relay trampoline carries the hook's absolute address: {:?}",
        plan.trampoline
    );
    assert_eq!(plan.jump.len(), 5);
    // The hook's rva is guarded like the entry's: past the image is an answer
    // with a reason (or a refusal), never a panic.
    let span = libc_facts
        .sections
        .last()
        .map_or(0, |section| section.rva + section.size);
    // Past the image is a refusal by name (the same as an out-of-range entry),
    // and u64::MAX is the same refusal and never an add overflow.
    for rva in [span + 0x1000, u64::MAX] {
        let Err(ScanError::Refused { reason }) =
            registry.hook_plan("ro", &exe_id, entry, &libc_id, rva)
        else {
            panic!("an rva past the image is refused, rva {rva:#x}");
        };
        assert!(reason.contains("leaves the module"), "{reason}");
    }
    // Data is not a hook target either.
    let data = registry
        .hook_plan("ro", &exe_id, entry, &libc_id, 0)
        .expect("an answer");
    assert!(!data.feasible && data.jump.is_empty(), "{data:?}");
}

/// mut @e6cfd884 的三条 S2：① 非 relay 的 trampoline **有交付**（原字节 + 跳回）；
/// ② 读取窗按函数长度封顶——size<5 的函数答 `too short`，不把下一函数当前缀；
/// ③ 中段入口（entry 在另一函数体内）同样被封顶。
#[cfg(target_os = "linux")]
#[test]
fn a_short_function_is_too_short_and_a_near_plan_carries_its_trampoline() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("ro", pid).expect("opens");
    let module_id = registry
        .module_fingerprints("ro")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .map(|(_, id)| id)
        .expect("the test binary is mapped");
    let functions = registry
        .module_functions("ro", &module_id)
        .expect("the table");
    let facts = registry.module_facts("ro", &module_id).expect("facts");
    let is_code = |rva: u64| {
        facts.sections.iter().any(|section| {
            section.executable && rva >= section.rva && rva < section.rva + section.size
        })
    };
    // ② A function shorter than the jump cannot take it - and the plan must not
    // read past it into the next one to find the bytes.
    let short = functions
        .iter()
        .find(|function| function.size > 0 && function.size < 5 && is_code(function.rva))
        .expect("the test binary has a function shorter than a jump");
    let plan = registry
        .hook_plan("ro", &module_id, short.rva, &module_id, short.rva)
        .expect("an answer");
    assert!(!plan.feasible, "{plan:?}");
    assert!(
        plan.reason.as_deref().unwrap_or("").contains("too short"),
        "{plan:?}"
    );
    // ③ Partway into a function is bounded by that function's end, not given
    // the full 16-byte window.
    let long = functions
        .iter()
        .find(|function| function.size > 16 && is_code(function.rva))
        .expect("a function longer than the window");
    let inside = registry
        .hook_plan(
            "ro",
            &module_id,
            long.rva + long.size - 2,
            &module_id,
            long.rva,
        )
        .expect("an answer");
    assert!(
        !inside.feasible && inside.reason.as_deref().unwrap_or("").contains("too short"),
        "two bytes left in the function: {inside:?}"
    );
    // ① A near plan (the function's own start as the hook) carries its
    // trampoline: the displaced bytes then the jump back - overwrite + 5.
    let near = registry
        .hook_plan("ro", &module_id, long.rva, &module_id, long.rva)
        .expect("a plan");
    assert!(near.feasible && !near.via_relay, "{near:?}");
    assert_eq!(
        near.trampoline.len(),
        near.overwrite + 5,
        "the trampoline is delivered for a near hook: {near:?}"
    );
    assert!(near.trampoline.starts_with(&near.original));
}

/// `evidence_get`：只读会话（门 ReadMemory）能问「这条 call 证据从哪来」——答的是
/// 真实的 call 指令地址（回读是一条 direct call、目标就是它）；不是 discovery 的规则
/// 名按名拒；prologue 这类本片不答的规则也按名拒（不答空表）。
#[cfg(target_os = "linux")]
#[test]
fn evidence_get_answers_the_call_sites_of_a_call_target() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("ro", pid).expect("opens");
    let module_id = registry
        .module_fingerprints("ro")
        .expect("fingerprints")
        .into_iter()
        .find(|(path, _)| path.contains("kotama_registry"))
        .map(|(_, id)| id)
        .expect("the test binary is mapped");
    let callee = registry
        .module_functions("ro", &module_id)
        .expect("the table")
        .into_iter()
        .find(|function| {
            function
                .evidence
                .contains(&kotama_host::Evidence::CallTarget)
        })
        .expect("a call target");
    let origins = registry
        .evidence_get("ro", &module_id, callee.rva, "call")
        .expect("origins");
    assert!(!origins.is_empty());
    for origin in &origins {
        assert_eq!(origin.kind, kotama_host::OriginKind::Call);
        // A near call is `E8 disp32`: five bytes, the target five past the site
        // plus the displacement. Read the site back out of the live image and
        // decode it by hand - the registry does not link a disassembler.
        let code = registry
            .read_memory("ro", &module_id, origin.site, 5)
            .unwrap_or_else(|_| panic!("the site is in the image: {origin:?}"));
        assert_eq!(code[0], 0xE8, "{origin:?}: {code:02x?}");
        let displacement = i32::from_le_bytes([code[1], code[2], code[3], code[4]]);
        let target = origin
            .site
            .wrapping_add(5)
            .wrapping_add(i64::from(displacement) as u64);
        assert_eq!(target, callee.rva, "{origin:?}");
        assert_eq!(origin.length, 5);
    }
    // A name no rule uses, and a rule this face does not answer, are refusals
    // by name - never an empty list.
    let bad = registry
        .evidence_get("ro", &module_id, callee.rva, "nope")
        .expect_err("not a rule");
    assert!(matches!(bad, ScanError::Refused { .. }), "{bad:?}");
    let prologue = registry
        .evidence_get("ro", &module_id, callee.rva, "prologue")
        .expect_err("not answered");
    assert!(
        matches!(&prologue, ScanError::Refused { reason } if reason.contains("no origin")),
        "{prologue:?}"
    );
    // A read-only door: an unknown session is refused and audited.
    let ghost = registry
        .evidence_get("ghost", &module_id, callee.rva, "call")
        .expect_err("ghost");
    assert!(matches!(ghost, ScanError::Denied(_)), "{ghost:?}");
    // An unknown module is a refusal by name, not an empty list.
    let unknown = registry
        .evidence_get("ro", "no-such-module", callee.rva, "call")
        .expect_err("unknown module");
    assert!(
        matches!(&unknown, ScanError::Refused { reason } if reason.contains("no module")),
        "{unknown:?}"
    );
}

/// A file under the temp dir, removed when dropped. No dev-dependency for
/// it: the name carries the pid and a counter so parallel tests never meet.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(bytes: &[u8]) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "kotama-registry-file-{}-{}.bin",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).expect("writes the scratch file");
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("a utf-8 temp path")
    }

    /// The path the registry registers: the canonical one. On Windows
    /// `canonicalize` answers a verbatim (`\\?\`) path, which is what `open_file`
    /// stores - the registry stores resolved paths, not the spelling given.
    fn resolved(&self) -> String {
        std::fs::canonicalize(&self.0)
            .expect("canonical")
            .to_str()
            .expect("a utf-8 canonical path")
            .to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A file session is registered by path, holds no handle, is audited like
/// a live one, closes with the same door, and counts as a session.
#[test]
fn a_file_session_is_registered_audited_closed_and_counted() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"not an image, but a file");
    let reference = registry
        .open_file("f1", scratch.path())
        .expect("a readable file registers");
    assert_eq!(reference.path, scratch.resolved());
    assert_eq!(reference.grant, Grant::read_only());
    assert_eq!(registry.file_reference("f1").as_ref(), Some(&reference));
    assert_eq!(registry.len(), 1, "a file session is a session");
    // The id space is shared: a live id is not a file and vice versa.
    assert!(
        registry.reference("f1").is_none(),
        "no live handle behind it"
    );
    assert_eq!(
        registry.authorize_file("f1", Capability::ReadMemory),
        Verdict::Allowed
    );
    assert_eq!(
        registry.authorize_file("f1", Capability::WriteMemory),
        Verdict::Refused,
        "a file session is read-only"
    );
    assert_eq!(
        registry.authorize("f1", Capability::ReadMemory),
        Verdict::Unknown
    );
    assert_eq!(
        registry.authorize_file("ghost", Capability::ReadMemory),
        Verdict::Unknown
    );
    // And every one of those decisions is in the book, allowed or not. The
    // live door's refusals are in it too - one audit for both tables.
    let audit = registry.audit();
    let mine: Vec<_> = audit.iter().filter(|d| d.session == "f1").collect();
    assert_eq!(
        mine.iter().map(|d| d.verdict).collect::<Vec<_>>(),
        // ReadMemory allowed, WriteMemory refused on the file door; the same id asked
        // of the live door is Unknown - three decisions, one book.
        vec![Verdict::Allowed, Verdict::Refused, Verdict::Unknown],
        "{mine:?}"
    );
    assert!(registry.close("f1"));
    assert!(registry.file_reference("f1").is_none());
    assert!(!registry.close("f1"), "closing twice says so");
    assert_eq!(registry.len(), 0);
}

/// A directory, a missing path and a taken id are refused by name, and the
/// id is taken across both tables.
#[test]
fn a_file_session_refuses_what_is_not_a_file_and_taken_ids() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"x");
    let dir = std::env::temp_dir();
    let err = registry
        .open_file("d", dir.to_str().expect("utf-8"))
        .expect_err("a directory");
    assert!(matches!(err, FileOpenError::NotFile(_)), "{err}");
    let err = registry
        .open_file("m", "/nonexistent/kotama/file.bin")
        .expect_err("missing");
    assert!(matches!(err, FileOpenError::NotFile(_)), "{err}");
    registry.open_file("f", scratch.path()).expect("first");
    let err = registry
        .open_file("f", scratch.path())
        .expect_err("duplicate");
    assert!(
        matches!(err, FileOpenError::Register(RegisterError::DuplicateId(_))),
        "{err}"
    );
    // A live session's id is taken too - open one on this very process.
    let me = i32::try_from(std::process::id()).expect("a small pid");
    registry.open_read_only("live", me).expect("live");
    let err = registry
        .open_file("live", scratch.path())
        .expect_err("live id");
    assert!(matches!(err, FileOpenError::Register(_)), "{err}");
    // And the other way round: a live session may not take a file id.
    registry.open_file("f2", scratch.path()).expect("file");
    let me = i32::try_from(std::process::id()).expect("a small pid");
    let err = registry.open_read_only("f2", me).expect_err("file id");
    assert!(
        matches!(err, OpenError::Register(RegisterError::DuplicateId(_))),
        "{err}"
    );
}

/// A FIFO is refused by name without being opened. `File::open` on a FIFO
/// with no writer blocks, and the face's line loop is single-threaded, so
/// opening one would hang the whole stdio face; the stat comes first.
#[cfg(target_os = "linux")]
#[test]
fn a_fifo_is_refused_without_blocking() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "kotama-registry-fifo-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    // The system's mkfifo(1), not the libc call: this crate allows no
    // "unsafe", and a FIFO is all the test needs.
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("runs mkfifo(1)");
    assert!(status.success(), "mkfifo(1) {status}");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(path.clone());
    // The open runs on its own thread and the answer is awaited with a deadline:
    // a blocked `open_file` is then a red assertion here, not a hung test binary -
    // which is what a mutant that drops the stat check would otherwise produce.
    let registry = Arc::new(Registry::new());
    let (tx, rx) = mpsc::channel();
    let opener = Arc::clone(&registry);
    let open_path = path.to_str().expect("utf-8").to_owned();
    std::thread::spawn(move || {
        let answer = opener
            .open_file("fifo", open_path)
            .map(|reference| reference.path)
            .map_err(|error| error.to_string());
        let _ = tx.send(answer);
    });
    let answer = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("open_file blocked on the FIFO");
    let refused = answer.expect_err("a FIFO is not a regular file");
    assert!(refused.contains("not a regular file"), "{refused}");
    assert_eq!(registry.len(), 0);
}

/// `/proc` is refused before the filesystem is touched: its entries are
/// regular files to stat, and process memory or environment is a live session's
/// business. A path that merely starts with the letters is not refused, and the
/// refusal comes even for a `/proc` path that does not exist - proof that no
/// stat was attempted.
#[cfg(target_os = "linux")]
#[test]
fn proc_paths_are_refused_before_any_stat() {
    let registry = Registry::new();
    for path in [
        "/proc/self/mem",
        "/proc/self/environ",
        "/proc/nonexistent/x",
    ] {
        let err = registry.open_file("p", path).expect_err("/proc is refused");
        assert!(matches!(err, FileOpenError::Proc), "{path}: {err}");
    }
    let scratch = Scratch::new(b"x");
    let _ = std::fs::create_dir_all(std::env::temp_dir().join("procx"));
    let lookalike = std::env::temp_dir().join("procx").join("f");
    std::fs::write(&lookalike, b"x").expect("writes");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _g = Guard(lookalike.clone());
    let _ = scratch;
    registry
        .open_file("ok", lookalike.to_str().expect("utf-8"))
        .expect("a path that merely contains 'proc' is not refused");
    assert_eq!(registry.len(), 1);
}

/// The /proc refusal is judged on the resolved path. A literal check on the
/// first component missed `/tmp/../proc/x`, relative paths and symlinks into
/// /proc - each of which opened a session on a process's memory or environment.
#[cfg(target_os = "linux")]
#[test]
fn proc_is_refused_through_dots_relative_paths_and_symlinks() {
    let registry = Registry::new();
    let refused = |path: &str| {
        let err = registry.open_file("p", path).expect_err(path);
        assert!(matches!(err, FileOpenError::Proc), "{path}: {err}");
    };
    refused("/tmp/../proc/self/environ");
    refused("/proc/self/../proc/self/environ");
    // A symlink in the temp dir pointing into /proc.
    let link =
        std::env::temp_dir().join(format!("kotama-registry-proc-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink("/proc/self/environ", &link).expect("symlink");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(link.clone());
    refused(link.to_str().expect("utf-8"));
    // A relative path is refused as relative even when the file exists: the
    // face has no cwd a caller could reason about. Cargo.toml is in the crate
    // root, the cwd cargo runs a unit test under.
    let err = registry.open_file("r", "Cargo.toml").expect_err("relative");
    assert!(matches!(err, FileOpenError::NotFile(_)), "{err}");
    assert!(err.to_string().contains("relative"), "{err}");
    assert_eq!(registry.len(), 0);
}

/// The bound is a ceiling: exactly at it is allowed, one byte over is not.
/// The mutant that turns the comparison into ">=" reddens this.
#[test]
fn a_file_exactly_at_the_bound_is_allowed() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(scratch.path())
        .expect("opens");
    file.set_len(MAX_FILE_BYTES).expect("sparsely sizes it");
    drop(file);
    registry
        .open_file("at", scratch.path())
        .expect("exactly at the bound is allowed");
    assert_eq!(registry.len(), 1);
}

/// A nested directory that happens to be called "proc" is not /proc: the check
/// looks at the root's first component, not at any component named proc, and
/// not at the string prefix.
#[test]
fn a_nested_directory_named_proc_is_not_proc() {
    let deep =
        std::env::temp_dir().join(format!("kotama-registry-procdeep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&deep);
    std::fs::create_dir_all(deep.join("proc")).expect("mkdir");
    std::fs::write(deep.join("proc").join("f"), b"x").expect("write");
    struct DirGuard(std::path::PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(deep.clone());
    let registry = Registry::new();
    let path = deep.join("proc").join("f");
    registry
        .open_file("deep", path.to_str().expect("utf-8"))
        .expect("a nested proc lookalike is not /proc");
}

/// The session holds the resolved path: opened through a symlink, the stored
/// path is the file's, so every later read goes where the open's check went.
#[cfg(target_os = "linux")]
#[test]
fn a_session_opened_through_a_symlink_stores_the_resolved_path() {
    let scratch = Scratch::new(b"x");
    let resolved = std::fs::canonicalize(scratch.path()).expect("canonical");
    let link = std::env::temp_dir().join(format!("kotama-registry-symlink-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&resolved, &link).expect("symlink");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(link.clone());
    let registry = Registry::new();
    let reference = registry
        .open_file("s", link.to_str().expect("utf-8"))
        .expect("opens");
    assert_eq!(reference.path, resolved.to_str().expect("utf-8"));
    assert_eq!(
        registry.file_reference("s").expect("registered").path,
        resolved.to_str().expect("utf-8")
    );
}

/// The file door reads a file whole, so its size is bounded: a sparse file one
/// byte over the bound is refused by name, and nothing reads it.
#[test]
fn a_file_over_the_bound_is_refused_without_being_read() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(scratch.path())
        .expect("opens");
    file.set_len(MAX_FILE_BYTES + 1).expect("sparsely sizes it");
    drop(file);
    let err = registry
        .open_file("big", scratch.path())
        .expect_err("over the bound");
    assert!(
        matches!(err, FileOpenError::TooLarge { size, max } if size == MAX_FILE_BYTES + 1 && max == MAX_FILE_BYTES),
        "{err}"
    );
    assert_eq!(registry.len(), 0);
}

/// The bound is applied again at the read, not only at the door's stat: the
/// door judged a one-byte file and opened it, the file is grown a page past
/// the bound before the read, and the read answers `TooLarge` - not a
/// prefix of the file parsed, fingerprinted and served as if it were the
/// whole of it. The growth is sparse, so only the read's own bound can
/// refuse this: the door's stat saw a small file. The file is larger than
/// one byte past the bound on purpose: the size in the error is where the
/// read stopped, which pins the stop - a read with no bound would answer the
/// file's whole size, and one cut at the bound would not refuse at all.
#[test]
fn a_file_that_grew_after_the_door_judged_it_is_refused_not_truncated() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"x");
    registry.open_file("f", scratch.path()).expect("opens");
    let open = registry
        .file_read_door("f")
        .expect("the door admits the small file it saw");
    let grown = std::fs::OpenOptions::new()
        .write(true)
        .open(scratch.path())
        .expect("opens for writing");
    grown
        .set_len(MAX_FILE_BYTES + 4096)
        .expect("sparsely sizes it");
    drop(grown);
    let err = open.reader.read().expect_err("over the bound");
    // It reads one byte past the bound and stops there: that byte is what
    // tells the read it went over, and the file has 4095 more to give. A
    // read cut at the bound would answer a prefix; one with no bound would
    // answer all 4096.
    assert!(
        matches!(err, FileReadError::TooLarge { size, max } if size == MAX_FILE_BYTES + 1 && max == MAX_FILE_BYTES),
        "{err}"
    );
    let shown = err.to_string();
    assert!(shown.contains("over the bound"), "{shown}");
}

/// The other side of the read's bound: a file of exactly the bound is read
/// whole. The bound is a ceiling, not an exclusive one - the same as at the
/// door, and now pinned at the read as well. Sparse, so the read costs page
/// cache and nothing on disk.
#[test]
fn a_file_exactly_at_the_bound_is_read_whole() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"x");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(scratch.path())
        .expect("opens");
    file.set_len(MAX_FILE_BYTES).expect("sparsely sizes it");
    drop(file);
    registry
        .open_file("f", scratch.path())
        .expect("opens at the bound");
    let open = registry.file_read_door("f").expect("the door admits");
    let bytes = open.reader.read().expect("reads whole at the bound");
    assert_eq!(bytes.len() as u64, MAX_FILE_BYTES);
}
/// The read door is a door: an unknown session is refused, and the refusal is
/// in the audit. The two registry-side file tools go through it first, so with
/// the session gone each refuses by name instead of reading anything.
#[test]
fn the_file_read_door_refuses_without_a_session_and_audits_it() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"x");
    registry.open_file("f", scratch.path()).expect("opens");
    registry.close("f");
    let before = registry.audit().len();
    let err = registry.file_read_door("f").expect_err("gone");
    assert!(matches!(err, FileReadError::Denied(_)), "{err}");
    let err = registry.file_module_functions("f").expect_err("gone");
    assert!(matches!(err, FileReadError::Denied(_)), "{err}");
    let err = registry
        .file_evidence_get("f", 0, "entry")
        .expect_err("gone");
    assert!(
        matches!(err, FileEvidenceError::Read(FileReadError::Denied(_))),
        "{err}"
    );
    let audit = registry.audit();
    assert_eq!(audit.len(), before + 3, "each refusal is audited");
    assert!(
        audit[before..]
            .iter()
            .all(|d| d.session == "f" && d.verdict == Verdict::Unknown),
        "{audit:?}"
    );
}

/// The checks run again on every read. A file session holds a path, and what
/// stands at it now is what gets read: a symlink into /proc swapped in after
/// the open, or the file grown past the bound, is refused at the door, not
/// read. (Local access to the path is needed for this - the remote shape that
/// opened /proc directly is closed at the open.)
#[cfg(target_os = "linux")]
#[test]
fn the_read_door_re_judges_what_stands_at_the_path_now() {
    let scratch = Scratch::new(b"x");
    let path = std::path::PathBuf::from(scratch.path());
    let registry = Registry::new();
    registry
        .open_file("f", path.to_str().expect("utf-8"))
        .expect("opens");
    // Swapped for a symlink into /proc.
    std::fs::remove_file(&path).expect("unlinks");
    std::os::unix::fs::symlink("/proc/self/pagemap", &path).expect("symlink");
    let err = registry
        .file_read_door("f")
        .expect_err("a symlink into /proc");
    assert!(
        matches!(
            err,
            FileReadError::Read(kotama_host::FileReadError::Read { .. })
        ),
        "{err}"
    );
    assert!(err.to_string().contains("/proc"), "{err}");
    // Swapped back for a file over the bound.
    std::fs::remove_file(&path).expect("unlinks");
    let big = std::fs::File::create(&path).expect("creates");
    big.set_len(MAX_FILE_BYTES + 1).expect("sizes");
    drop(big);
    let err = registry.file_read_door("f").expect_err("over the bound");
    assert!(err.to_string().contains("over the"), "{err}");
    // And back to a small file: the door opens again.
    std::fs::write(&path, b"x").expect("restores");
    let file = registry.file_read_door("f").expect("reads again");
    assert_eq!(
        file.reference.path,
        std::fs::canonicalize(&path)
            .expect("canonical")
            .to_str()
            .expect("a utf-8 canonical path")
    );
}

/// The module-side evidence door is a door: an unknown session is refused (and
/// audited), a rule discovery does not use is refused by name, and a valid rule
/// on a caller-loaded module answers. The server comes here with the module the
/// function table read, so a row the table marks `pdb` has a `pdb` site.
#[cfg(target_os = "linux")]
#[test]
fn file_evidence_of_takes_the_module_and_gates_on_its_id() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"x");
    registry.open_file("f", scratch.path()).expect("opens");
    let bytes = std::fs::read(std::env::current_exe().expect("this binary")).expect("reads");
    let module = kotama_host::LoadedModule::parse(&bytes).expect("parses");
    let before = registry.audit().len();
    let err = registry
        .file_evidence_of("ghost", &module, 0, "entry")
        .expect_err("unknown");
    assert!(
        matches!(err, FileEvidenceError::Read(FileReadError::Denied(_))),
        "{err}"
    );
    assert_eq!(registry.audit().len(), before + 1);
    let err = registry
        .file_evidence_of("f", &module, 0, "not-a-rule")
        .expect_err("bad rule");
    assert!(matches!(err, FileEvidenceError::Refused { .. }), "{err}");
    assert!(err.to_string().contains("not a rule"), "{err}");
    let entry = module.entry_rva.expect("an entry");
    let origins = registry
        .file_evidence_of("f", &module, entry, "entry")
        .expect("answers");
    assert!(!origins.is_empty(), "the entry rule answers on 0x{entry:x}");
    // The path-reading twin's door is the same: after close it refuses too.
    registry.close("f");
    let err = registry
        .file_evidence_get("f", entry, "entry")
        .expect_err("gone");
    assert!(
        matches!(err, FileEvidenceError::Read(FileReadError::Denied(_))),
        "{err}"
    );
}

/// 解析缓存有全局上限：打开着的文件会话不释放（`session_close` 仍不可用），每个常驻
/// 1× 文件大小——超过上限时**最久没被用到的会话先失忆**，`close` 释放自己的份额。
///
/// mutate: M162 (the parse cache never evicts: it grows past its cap).
/// mutate: M163 (a single parse over the cap is remembered anyway).
/// mutate: M165 (close keeps the session's parse-cache account).
/// mutate: M166 (re-remembering an id leaves its old account in the LRU list).
/// mutate: M167 (an over-cap parse leaves the session's earlier parse cached).
#[cfg(target_os = "linux")]
#[test]
fn the_parse_cache_forgets_the_least_recently_used_session() {
    let _serial = self_memory();
    let me = std::env::current_exe().expect("this binary");
    let bytes = std::fs::read(&me).expect("reads self");
    let mut registry = Registry::new();
    // A cap below one file: nothing is remembered.
    registry.parse_cache_cap = 1;
    let first = Scratch::new(&bytes);
    registry.open_file("a", first.path()).expect("opens");
    let (_file, probe) = registry.file_module("a").expect("parses");
    let size = probe.data.len();
    assert!(size > 1, "the image is bigger than a byte");
    let (_file, again) = registry.file_module("a").expect("parses again");
    assert!(
        !std::sync::Arc::ptr_eq(&probe, &again),
        "over the cap: not remembered"
    );
    assert!(
        registry.lock().files.get("a").expect("a").loaded.is_none(),
        "an over-cap parse leaves nothing behind (not even an older entry)"
    );
    // A cap that holds one file: the parse is remembered until it is hit again.
    registry.parse_cache_cap = size + 1;
    let (_file, warm) = registry.file_module("a").expect("parses");
    let (_file, hit) = registry.file_module("a").expect("hits");
    assert!(
        std::sync::Arc::ptr_eq(&warm, &hit),
        "under the cap: remembered"
    );
    // Re-remembering the same id (stamp moved) keeps one account, not two. The cap is
    // raised so no eviction runs here: two accounts for one id have to show up directly.
    registry.parse_cache_cap = 2 * size;
    let retouch = std::fs::OpenOptions::new()
        .write(true)
        .open(first.path())
        .expect("opens");
    retouch
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(1))
        .expect("moves the mtime");
    drop(retouch);
    let (_file, _moved) = registry.file_module("a").expect("parses the moved file");
    {
        let state = registry.lock();
        let ids: Vec<&str> = state
            .parse_cache_lru
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec!["a"],
            "one account per session, however often it parses"
        );
    }
    // A parse over the cap drops the session's earlier parse too: its account is gone, so
    // the old module must not stay cached outside the books.
    registry.parse_cache_cap = 1;
    let retouch_over = std::fs::OpenOptions::new()
        .write(true)
        .open(first.path())
        .expect("opens");
    retouch_over
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))
        .expect("moves the mtime again");
    drop(retouch_over);
    let (_file, _oversize) = registry.file_module("a").expect("parses the changed file");
    assert!(registry.lock().files.get("a").expect("a").loaded.is_none());

    registry.parse_cache_cap = size + 1;
    // b's parse evicts a (the oldest one), so a has to parse fresh below.
    let (_file, reloaded) = registry.file_module("a").expect("parses again");
    let other = Scratch::new(&bytes);
    registry.open_file("b", other.path()).expect("opens");
    let (_file, _b) = registry.file_module("b").expect("parses");
    let (_file, after) = registry.file_module("a").expect("parses again");
    assert!(
        !std::sync::Arc::ptr_eq(&reloaded, &after),
        "the least recently used session was evicted"
    );
    // A close releases the session's share of the budget.
    assert!(registry.close("a"), "closes");
    assert!(
        registry.lock().parse_cache_lru.is_empty(),
        "close drops a's parse-cache account"
    );
}

/// 上限是构造参数：默认 = `PARSE_CACHE_BYTES`，部署给的另一个值原样采用。
#[test]
fn the_parse_cache_cap_comes_from_the_constructor() {
    let default = Registry::new();
    assert_eq!(
        default.parse_cache_cap, PARSE_CACHE_BYTES,
        "the compiled default"
    );
    let configured = Registry::with_parse_cache_cap(7);
    assert_eq!(configured.parse_cache_cap, 7, "the caller's number");
}

/// 命中把会话移到最新端，所以下一轮淘汰的是另一个（不是只有直接调 `touch_parse` 才算数——
/// 这里走的是 `file_module` 真正的命中路径）。
///
/// mutate: M164 (a cache hit does not touch the LRU order).
#[cfg(target_os = "linux")]
#[test]
fn the_parse_cache_hit_bumps_the_session_ahead_of_the_next_eviction() {
    let _serial = self_memory();
    let me = std::env::current_exe().expect("this binary");
    let bytes = std::fs::read(&me).expect("reads self");
    let mut registry = Registry::new();
    registry.parse_cache_cap = 1;
    let probe = Scratch::new(&bytes);
    registry.open_file("a", probe.path()).expect("opens");
    let (_file, one) = registry.file_module("a").expect("parses");
    let size = one.data.len();
    // A cap for two files, three sessions: after a hit, the unhit one goes.
    registry.parse_cache_cap = 2 * size;
    let (_file, a1) = registry.file_module("a").expect("parses");
    let b = Scratch::new(&bytes);
    registry.open_file("b", b.path()).expect("opens");
    let (_file, b1) = registry.file_module("b").expect("parses");
    // The hit: a moves to the newest end, b is now the oldest.
    let (_file, a2) = registry.file_module("a").expect("hits");
    assert!(std::sync::Arc::ptr_eq(&a1, &a2), "a is cached");
    let c = Scratch::new(&bytes);
    registry.open_file("c", c.path()).expect("opens");
    let (_file, _c1) = registry.file_module("c").expect("parses");
    let (_file, a3) = registry.file_module("a").expect("still cached");
    assert!(
        std::sync::Arc::ptr_eq(&a2, &a3),
        "the hit session survived the eviction"
    );
    let (_file, b2) = registry.file_module("b").expect("parses again");
    assert!(
        !std::sync::Arc::ptr_eq(&b1, &b2),
        "the session that was not touched got evicted"
    );
}

/// LRU 序本身：命中把会话移到最新端（下一轮淘汰的是更早的那个）。
#[cfg(target_os = "linux")]
#[test]
fn the_parse_cache_hit_moves_the_session_to_the_newest_end() {
    let registry = Registry::new();
    {
        let mut state = registry.lock();
        state.parse_cache_lru = vec![("a".to_string(), 5), ("b".to_string(), 5)];
        state.touch_parse("a");
        let order: Vec<&str> = state
            .parse_cache_lru
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(order, vec!["b", "a"], "a hit moves the session to the end");
    }
}

/// A file session parses its file **once per stamp**: reading and parsing an
/// image per call was 5 s of every tool call on a big file. A file that changed
/// is parsed again - the cache keys on the handle's size and mtime.
///
/// mutate: M152 (a file session parses its file on every call).
/// mutate: M153 (the parse cache ignores the stamp).
/// mutate: M154 (the parse cache ignores the companion's stamp).
/// mutate: M156 (the parse cache compares the length only).
#[cfg(target_os = "linux")]
#[test]
fn a_file_session_parses_its_image_once_per_stamp() {
    // Parsing copies of this binary allocates tens of megabytes while other tests
    // scan this process's own writable memory - serialized with them, as they are
    // with each other.
    let _serial = self_memory();
    let registry = Registry::new();
    let me = std::env::current_exe().expect("this binary");
    let scratch = Scratch::new(&std::fs::read(&me).expect("reads self"));
    registry.open_file("f", scratch.path()).expect("opens");
    let (_file, first) = registry.file_module("f").expect("parses");
    let (_file, second) = registry.file_module("f").expect("answers");
    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "an unchanged file is parsed once, not once per call"
    );
    // The cached module is the file's own: the id is the one the id cache answers.
    assert_eq!(
        first.module_id().to_hex(),
        registry.file_module_id("f").ok().flatten().expect("an id"),
    );
    // A file rewritten in place - same length, new mtime - is parsed again: the key
    // is the pair, not the length.
    let retouch = std::fs::OpenOptions::new()
        .write(true)
        .open(scratch.path())
        .expect("opens");
    retouch
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(1))
        .expect("moves the mtime");
    drop(retouch);
    let (_file, retouched) = registry.file_module("f").expect("parses again");
    assert!(
        !std::sync::Arc::ptr_eq(&second, &retouched),
        "a new mtime with the same length is parsed again"
    );
    // The companion is part of the key: a PDB that moved is a different key even
    // though the image did not move, so the names it carries are read again.
    let with_pdb = Registry::new();
    let image = Scratch::new(&std::fs::read(&me).expect("reads self"));
    let pdb = format!("{}.pdb", image.path());
    std::fs::write(&pdb, b"not a pdb yet").expect("writes a companion");
    with_pdb.open_file("f", image.path()).expect("opens");
    let (_file, warm) = with_pdb.file_module("f").expect("parses");
    let mut grown = std::fs::read(&pdb).expect("reads the companion");
    grown.push(b'!');
    std::fs::write(&pdb, &grown).expect("moves the companion's stamp");
    let (_file, after) = with_pdb.file_module("f").expect("parses again");
    assert!(
        !std::sync::Arc::ptr_eq(&warm, &after),
        "a companion that moved is a different key"
    );
    let _ = std::fs::remove_file(&pdb);
    // The cache sits **behind the door**: with a warm cache, the path is swapped
    // for a symlink into /proc and the next question is refused - a cache
    // consulted before the door would answer the module it remembers.
    std::fs::remove_file(scratch.path()).expect("removes the scratch file");
    std::os::unix::fs::symlink("/proc/self/mem", scratch.path()).expect("links into /proc");
    let refused = registry.file_module("f").expect_err("refused at the door");
    let text = refused.to_string();
    assert!(
        text.contains("/proc"),
        "the door judged the path again rather than answering from the cache: {text}"
    );
    // A file that changed is parsed again - and one that is no longer an image
    // is refused rather than answered from the cache.
    std::fs::remove_file(scratch.path()).expect("removes the link");
    std::fs::write(scratch.path(), b"not an image").expect("shrinks");
    let error = registry.file_module("f").expect_err("no longer parses");
    assert!(matches!(error, FileReadError::Unparsable(_)), "{error}");
}

/// The module id is cached by the file's size: a second question on an
/// unchanged file is answered from the cache (the file is not read again), a
/// file rewritten to the same length still answers the cached id - the cache
/// keys on size, and the fingerprint is only recomputed when the size moves -
/// and a file that changed size is read again and answers its new id.
#[cfg(target_os = "linux")]
#[test]
fn the_file_module_id_is_cached_by_the_files_size() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"not an image yet");
    registry.open_file("f", scratch.path()).expect("opens");
    // Not an image: no id, and none is cached.
    assert_eq!(registry.file_module_id("f").ok().flatten(), None);
    // A real image (the test binary), same path, different size: read again.
    let me = std::env::current_exe().expect("this binary");
    std::fs::write(scratch.path(), std::fs::read(&me).expect("reads self")).expect("swaps");
    let first = registry
        .file_module_id("f")
        .ok()
        .flatten()
        .expect("an id now");
    let module =
        kotama_host::LoadedModule::parse(&std::fs::read(&me).expect("self")).expect("parses");
    assert_eq!(first, module.module_id().to_hex());
    // Same size again: the cached id - the file is not read (its size is what
    // the cache keys on; a same-length rewrite would still answer this id,
    // which is the trade the cache makes and the doc says so).
    // The cached answer is not read: with the file made unreadable, the hit
    // still answers - the door only stats, and the cache is consulted before
    // any read. (A cache that read would fail here.)
    let before = registry.audit().len();
    let again = registry.file_module_id("f").ok().flatten().expect("cached");
    assert_eq!(again, first);
    assert_eq!(
        registry.audit().len(),
        before + 1,
        "each question is one audit entry"
    );
    let mut perms = std::fs::metadata(scratch.path())
        .expect("stat")
        .permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(scratch.path(), perms).expect("chmod");
    let unread = registry
        .file_module_id("f")
        .ok()
        .flatten()
        .expect("still cached");
    assert_eq!(unread, first, "answered from the cache, not from the file");
    let mut perms = std::fs::metadata(scratch.path())
        .expect("stat")
        .permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(scratch.path(), perms).expect("chmod back");
    // The fingerprint is the image's - its sections - not the whole file's: a byte
    // appended past the image, or one flipped in the file header, leaves the
    // id alone. But a file whose image changed and whose size moved is read
    // again, and answers its new id - a cache that answered without comparing
    // the size would answer the old one here.
    // The fingerprint covers the executable sections only - a byte anywhere
    // else leaves it alone - so the change is made where the module says its
    // first executable section is, at the file offset equal to its rva (how
    // this platform's linker lays an executable out; the assert below is what
    // proves the choice, not the comment). A byte appended past the image
    // moves the size, and the file still parses.
    let parsed =
        kotama_host::LoadedModule::parse(&std::fs::read(&me).expect("self")).expect("parses");
    let text_rva = (0u64..)
        .map(|rva| rva * 0x1000)
        .find_map(|rva| {
            parsed
                .section_at(rva)
                .filter(|s| s.executable)
                .map(|s| s.rva)
        })
        .expect("an executable section");
    let mut changed = std::fs::read(&me).expect("self");
    let at = usize::try_from(text_rva).expect("fits");
    changed[at] ^= 0xff;
    changed.push(0);
    std::fs::write(scratch.path(), &changed).expect("rewrites");
    let reparsed = kotama_host::LoadedModule::parse(&changed).expect("still parses");
    assert_ne!(
        reparsed.module_id().to_hex(),
        first,
        "the flipped byte is in the image: rva {text_rva}"
    );
    let after = registry.file_module_id("f").ok().flatten().expect("an id");
    assert_ne!(after, first, "a changed image is a different image");
    // The door still judges the path, every time: with the file replaced by a
    // symlink into /proc the question is refused - not answered from the cache,
    // not read through the link. A cache consulted before the door would answer.
    std::fs::remove_file(scratch.path()).expect("unlinks");
    std::os::unix::fs::symlink("/proc/self/environ", scratch.path()).expect("links into /proc");
    let err = registry
        .file_module_id("f")
        .expect_err("the door refuses a symlink into /proc");
    assert!(matches!(err, FileReadError::Read(_)), "{err}");
}

/// The whole-file read is not under the registry's lock: while one session's
/// file is being read (a large image, seconds), another session's question
/// that hits its cache is answered in milliseconds. A read under the lock
/// would hold the second question for the whole of the first.
#[cfg(target_os = "linux")]
#[test]
fn the_whole_file_read_is_not_under_the_registry_lock() {
    let registry = std::sync::Arc::new(Registry::new());
    let small = Scratch::new(b"not an image");
    registry.open_file("small", small.path()).expect("opens");
    let big = Scratch::new(b"placeholder");
    let me = std::env::current_exe().expect("this binary");
    std::fs::write(big.path(), std::fs::read(&me).expect("self")).expect("places");
    // Warm the small session's cache (None, but the entry is looked up the same way).
    assert_eq!(registry.file_module_id("small").ok().flatten(), None);
    let other = std::sync::Arc::clone(&registry);
    let reader = std::thread::spawn(move || {
        other.open_file("big", big.path()).expect("opens");
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    let started = std::time::Instant::now();
    let answer = registry.file_module_id("small").ok().flatten();
    let elapsed = started.elapsed();
    reader.join().expect("the reader finishes");
    assert_eq!(answer, None);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "the small question waited {elapsed:?} behind the big read"
    );
    // The other half: a miss in `file_module_id` reads too, and that read is
    // outside the lock as well. The big file is the test binary, appended by
    // one byte after its open so the entry's stamp no longer matches - the
    // question is a real miss and a whole-file read of a real image, seconds
    // long; the small session's question, asked while that read is in flight,
    // is answered at once.
    let big2 = Scratch::new(b"placeholder");
    std::fs::copy(&me, big2.path()).expect("places the image");
    registry.open_file("big2", big2.path()).expect("opens");
    let mut grown = std::fs::read(big2.path()).expect("reads back");
    grown.push(0);
    std::fs::write(big2.path(), &grown).expect("moves the stamp");
    let other = std::sync::Arc::clone(&registry);
    let reader = std::thread::spawn(move || {
        other.file_module_id("big2").expect("reads");
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    let started = std::time::Instant::now();
    let answer = registry.file_module_id("small").ok().flatten();
    let elapsed = started.elapsed();
    reader.join().expect("the reader finishes");
    assert_eq!(answer, None);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "the small question waited {elapsed:?} behind the big miss read"
    );
}

/// The write-back after a miss names the path it read. A session closed and
/// re-opened under the same id on another path while its read was in flight
/// is not answered with the first file's id: the late write-back is dropped,
/// and the new entry answers its own file.
#[cfg(target_os = "linux")]
#[test]
fn a_late_write_back_does_not_cross_to_a_reopened_path() {
    let registry = std::sync::Arc::new(Registry::new());
    let big = Scratch::new(b"placeholder");
    let me = std::env::current_exe().expect("this binary");
    std::fs::copy(&me, big.path()).expect("places");
    registry.open_file("f", big.path()).expect("opens");
    // The stamp moves after the open - the last byte flipped in place - so the
    // reader's question is a miss and its read is in flight for a while.
    let mut flipped = std::fs::read(big.path()).expect("reads back");
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    std::fs::write(big.path(), &flipped).expect("moves the stamp");
    let other_path = Scratch::new(b"placeholder");
    std::fs::write(other_path.path(), vec![0u8; flipped.len()]).expect("same length, not an image");
    // The re-opened entry must carry the same stamp as the big file, or the
    // next question on it would be a miss that heals the pollution by itself.
    let mtime = std::fs::metadata(big.path())
        .expect("stat")
        .modified()
        .expect("mtime");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(other_path.path())
        .expect("opens");
    file.set_modified(mtime).expect("same mtime");
    drop(file);
    let other = std::sync::Arc::clone(&registry);
    let reader = std::thread::spawn(move || other.file_module_id("f").expect("reads"));
    std::thread::sleep(std::time::Duration::from_millis(50));
    // Meanwhile the session is closed and the id re-opened on the other file.
    assert!(registry.close("f"), "closes");
    let reopened = registry
        .open_file("f", other_path.path())
        .expect("re-opens under the same id");
    assert_ne!(reopened.path, big.path());
    let late = reader.join().expect("the reader finishes");
    assert!(late.is_some(), "the big file is an image and parsed");
    // The late answer is the big file's; what matters is that the re-opened
    // entry is not given it.
    assert_eq!(
        registry.file_module_id("f").ok().flatten(),
        None,
        "the big file's id did not land on it"
    );
}

/// A parse read off the old file must not land on the entry that replaced it:
/// a session closed and re-opened under the same id on another path while the
/// read is in flight keeps its own answer. The id cache has this test; the
/// parse cache is the same shape.
///
/// mutate: M155 (the late parse is written back to whatever entry holds the id).
#[cfg(target_os = "linux")]
#[test]
fn a_file_session_does_not_carry_a_late_parse_to_a_reopened_path() {
    let _serial = self_memory();
    let registry = std::sync::Arc::new(Registry::new());
    let big = Scratch::new(b"placeholder");
    let me = std::env::current_exe().expect("this binary");
    std::fs::copy(&me, big.path()).expect("places");
    registry.open_file("f", big.path()).expect("opens");
    // The stamp moves after the open - the last byte flipped in place - so the
    // reader's question is a miss and its read is in flight for a while.
    let mut flipped = std::fs::read(big.path()).expect("reads back");
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    std::fs::write(big.path(), &flipped).expect("moves the stamp");
    let other_path = Scratch::new(b"placeholder");
    std::fs::write(other_path.path(), vec![0u8; flipped.len()]).expect("same length, not an image");
    // The re-opened entry must carry the same stamp as the big file, or the
    // next question on it would be a miss that heals the pollution by itself.
    let mtime = std::fs::metadata(big.path())
        .expect("stat")
        .modified()
        .expect("mtime");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(other_path.path())
        .expect("opens");
    file.set_modified(mtime).expect("same mtime");
    drop(file);
    let other = std::sync::Arc::clone(&registry);
    let reader = std::thread::spawn(move || other.file_module("f").expect("parses the big file"));
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(registry.close("f"), "closes");
    let reopened = registry
        .open_file("f", other_path.path())
        .expect("re-opens under the same id");
    assert_ne!(reopened.path, big.path());
    let late = reader.join().expect("the reader finishes");
    assert!(late.1.module_id().to_hex().len() > 8, "the big file parsed");
    // The late parse is the big file's; the re-opened entry is not given it,
    // and its own file is not an image.
    let error = registry
        .file_module("f")
        .expect_err("the reopened entry answers its own file");
    assert!(matches!(error, FileReadError::Unparsable(_)), "{error}");
}

/// The door hands out the file it judged, not the path: with the path swapped
/// for a symlink into /proc after the door's judgement and before the read,
/// the read still answers the original file's bytes. The five file tools read
/// through this handle, so the window between the judgement and the read - the
/// one an adversarial reviewer hammered 16,309 times through - is closed.
#[cfg(target_os = "linux")]
#[test]
fn the_file_is_read_from_the_handle_not_the_path() {
    let registry = Registry::new();
    let scratch = Scratch::new(b"the bytes that were judged");
    registry.open_file("f", scratch.path()).expect("opens");
    let open = registry.file_read_door("f").expect("the door admits");
    // The swap happens here, with the handle already open.
    std::fs::remove_file(scratch.path()).expect("unlinks");
    std::os::unix::fs::symlink("/proc/self/environ", scratch.path()).expect("swaps in /proc");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(std::path::PathBuf::from(scratch.path()));
    let read = open.reader.read().expect("reads");
    assert_eq!(
        read, b"the bytes that were judged",
        "not /proc, not an error"
    );
    // And the next question, judged afresh, refuses the path.
    let err = registry
        .file_read_door("f")
        .expect_err("the door re-judges");
    assert!(matches!(err, FileReadError::Read(_)), "{err}");
}

/// The companion PDB goes through the same door as the image: a real one is
/// opened and its bytes answer; a symlink standing where the companion would
/// be is not followed (the image is still admitted, without a companion); a
/// FIFO is not opened at all.
#[cfg(target_os = "linux")]
#[test]
fn the_companion_pdb_passes_the_same_door_as_the_image() {
    let registry = Registry::new();
    let dir = std::env::temp_dir().join(format!("kotama-registry-pdb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("makes a dir");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(dir.clone());
    let image = dir.join("loops.exe");
    std::fs::write(&image, b"MZ-not-really-an-image-but-bytes").expect("places the image");
    let pdb = dir.join("loops.pdb");
    std::fs::write(&pdb, b"Microsoft C/C++ MSF 7.00\r\n").expect("places the companion");
    registry
        .open_file("f", image.to_str().expect("utf-8"))
        .expect("opens");
    // A real companion: opened, and its bytes are the file's.
    let open = registry.file_read_door("f").expect("the door admits");
    let companion = open.pdb.as_ref().expect("the companion is opened");
    assert_eq!(
        companion.read().expect("reads"),
        b"Microsoft C/C++ MSF 7.00\r\n"
    );
    // The companion becomes a symlink into /proc: not followed, and the
    // image is still admitted - the companion only adds evidence.
    std::fs::remove_file(&pdb).expect("unlinks");
    std::os::unix::fs::symlink("/proc/self/environ", &pdb).expect("swaps in /proc");
    let open = registry
        .file_read_door("f")
        .expect("the image is still admitted");
    assert!(open.pdb.is_none(), "a symlink companion is not followed");
    // The companion becomes a FIFO: not opened, not blocked on.
    std::fs::remove_file(&pdb).expect("unlinks");
    let ok = std::process::Command::new("mkfifo")
        .arg(&pdb)
        .status()
        .expect("mkfifo");
    assert!(ok.success());
    let started = std::time::Instant::now();
    let open = registry
        .file_read_door("f")
        .expect("the image is still admitted");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "blocked on the FIFO"
    );
    assert!(open.pdb.is_none(), "a FIFO companion is not opened");
}

/// A companion over the bound is not opened, and the image stays admitted:
/// the size is judged on the handle, so a sparse file that claims more than
/// the bound is refused by its claimed size - not read to find out.
#[cfg(target_os = "linux")]
#[test]
fn an_oversized_companion_is_not_opened_and_the_image_stays_admitted() {
    let registry = Registry::new();
    let dir = std::env::temp_dir().join(format!("kotama-registry-pdb-big-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("makes a dir");
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(dir.clone());
    let image = dir.join("loops.exe");
    std::fs::write(&image, b"MZ-bytes").expect("places the image");
    let pdb = dir.join("loops.pdb");
    let file = std::fs::File::create(&pdb).expect("creates the companion");
    file.set_len(MAX_FILE_BYTES + 1)
        .expect("claims over the bound");
    drop(file);
    registry
        .open_file("f", image.to_str().expect("utf-8"))
        .expect("opens");
    let started = std::time::Instant::now();
    let open = registry.file_read_door("f").expect("the image is admitted");
    assert!(open.pdb.is_none(), "an oversized companion is not opened");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the size was judged without reading"
    );
}

/// D0 的 `Hook` 门：`open_hook` 是 `open_write` 加 `Hook`——不多不少（`Inject` / `Freeze`
/// 仍不授），`open_read_only` / `open_write` 都不授 `Hook`。
#[test]
fn open_hook_grants_hook_and_nothing_beyond_write() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    let ro = registry.open_read_only("ro", pid).expect("opens read-only");
    let w = registry.open_write("w", pid).expect("opens for writing");
    let h = registry
        .open_hook("h", pid)
        .expect("opens for hook control");
    for (name, reference) in [("read-only", &ro), ("write", &w)] {
        assert!(
            !reference.grant.has(Capability::Hook),
            "{name} must not carry Hook"
        );
    }
    assert!(h.grant.has(Capability::Hook));
    assert!(
        h.grant.has(Capability::WriteMemory),
        "hook control writes slots"
    );
    assert!(!h.grant.has(Capability::Inject), "Hook is not Inject");
    assert!(!h.grant.has(Capability::Freeze));
    assert!(!h.grant.has(Capability::Trace));
    // The same pid keeps all three sessions open side by side.
    assert_eq!(registry.len(), 3);
}

/// `authorize_speed` 是常驻变速通道的门：只对带 `Hook` 的会话交出句柄，拒绝与未知
/// 都留审计行；交出的是注册表里那把句柄，不是另开的。
#[test]
fn authorize_speed_hands_the_handle_only_to_a_hook_session() {
    let registry = Registry::new();
    let pid = i32::try_from(std::process::id()).unwrap();
    registry.open_read_only("ro", pid).expect("opens");
    registry.open_write("w", pid).expect("opens");
    let h = registry.open_hook("h", pid).expect("opens");
    let before = registry.audit().len();
    assert_eq!(
        registry
            .authorize_speed("ro")
            .err()
            .expect("read-only has no Hook"),
        SpeedError::Denied(Verdict::Refused)
    );
    assert_eq!(
        registry
            .authorize_speed("w")
            .err()
            .expect("write alone has no Hook"),
        SpeedError::Denied(Verdict::Refused)
    );
    assert_eq!(
        registry.authorize_speed("nope").err().expect("unknown"),
        SpeedError::Denied(Verdict::Unknown)
    );
    let audit = registry.audit();
    let rows: Vec<_> = audit[before..]
        .iter()
        .filter(|d| d.capability == Capability::Hook)
        .collect();
    assert_eq!(
        rows.iter().map(|d| d.verdict).collect::<Vec<_>>(),
        vec![Verdict::Refused, Verdict::Refused, Verdict::Unknown],
        "every refusal is on the audit, in order"
    );
    let handle = registry.authorize_speed(&h.id).expect("allowed");
    assert_eq!(handle.process().pid(), pid);
    assert!(handle.write_allowed(), "the handle is the write one");
    assert_eq!(
        registry.audit().last().map(|d| d.verdict),
        Some(Verdict::Allowed),
        "the allowed decision is audited too"
    );
    assert!(
        std::ptr::eq(
            Arc::as_ptr(&handle),
            Arc::as_ptr(
                &registry
                    .authorize_handle(&h.id, Capability::Hook)
                    .1
                    .expect("handle")
            )
        ),
        "the same handle the registry holds"
    );
}
