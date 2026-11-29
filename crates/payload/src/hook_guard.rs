//! Enforcement of the hook-body contract: no allocation, no locking, no I/O.
//!
//! The crate contract states the rule; this module is what makes the allocation half
//! checkable. A hook body runs on the target's thread, inside the target's lock
//! hierarchy, with the loader possibly still holding its lock. Allocating can deadlock
//! the heap; locking can invert against a lock the caller holds; I/O can block a
//! real-time thread. None of that is recoverable from inside the hook, so the rule is
//! absolute.
//!
//! **Allocation is counted at run time** by [`GuardedAllocator`], a `GlobalAlloc` wrapper
//! that increments a counter whenever a hook body is on the stack. The count is read
//! after the hook returns, not raised inside it: a panic inside a hook would take the
//! target process down, which is the one outcome worse than the violation.
//!
//! **The flag and the counter belong to the thread.** A hook body can only allocate on
//! its own thread, so only that thread is charged. Heap work on the payload's service
//! thread while a hook runs on a target thread is not the hook's — and with one
//! process-wide counter it was: every concurrent allocation was charged to whichever
//! hook happened to be on the stack, and two hooks on two threads reset each other's
//! count. The per-thread counter cannot see allocation done on another thread at the
//! hook's request; starting a thread is blocking by another name, and like the two rules
//! below that one stays review-enforced.
//!
//! **Locking and I/O are not mechanically enforced here, and that is a known limit.**
//! `clippy::disallowed_methods` would be the right tool, but its configuration is
//! crate-wide and this crate's service thread legitimately uses `std::net`; Cargo also
//! refuses per-crate lint overrides under `lints.workspace = true`. So those two rules
//! stay review-enforced until a hook body exists that is worth a dedicated crate with
//! its own lint config. Stating that beats a comment claiming a check that does not run.
//!
//! A hook body that needs to hand data out writes into a pre-reserved, lock-free slot
//! owned by the caller. Nothing in this module allocates, locks or performs I/O itself.

#![allow(unsafe_code)] // GlobalAlloc is an unsafe trait; the wrapper adds no new invariants.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// How many hook bodies are on this thread's stack; zero when none is.
    static IN_HOOK: Cell<usize> = const { Cell::new(0) };

    /// Allocations this thread made since its outermost live hook body was entered.
    static HOOK_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// The allocator reads both. A thread-local that needs destruction would register its
// destructor on first use — through the allocator — so not dropping is a precondition
// of `alloc`, not a style choice. This fails the build if it is ever lost.
const _: () = assert!(!core::mem::needs_drop::<Cell<usize>>());

/// A `GlobalAlloc` that counts the allocations a hook body makes on its own thread.
///
/// Install it once per binary with `#[global_allocator]`; the payload does this so the
/// count is live in every build, not only under test.
pub struct GuardedAllocator;

unsafe impl GlobalAlloc for GuardedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if IN_HOOK.with(Cell::get) > 0 {
            HOOK_ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
        // SAFETY: the layout is passed through unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the pointer and layout come from a matching `alloc` on `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Marks a region in which a hook body runs, on the thread that enters it.
///
/// Entering the outermost body on a thread resets that thread's counter; a nested body
/// does not, so the outer body's count stays whole.
#[must_use = "the guard leaves the hook body on drop; binding it keeps the region scoped"]
pub struct HookGuard;

impl HookGuard {
    /// Enter a hook body.
    pub fn enter() -> Self {
        let outermost = IN_HOOK.with(|depth| {
            let was = depth.get();
            depth.set(was + 1);
            was == 0
        });

        if outermost {
            HOOK_ALLOCATIONS.with(|count| count.set(0));
        }

        Self
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        // Each drop pairs with an enter, so this cannot reach below zero; saturating
        // keeps a hypothetical misuse from becoming a panic inside the target.
        IN_HOOK.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Allocations the calling thread made during its most recent hook body.
///
/// Per thread: another thread's hooks never touch it.
#[must_use]
pub fn hook_allocations() -> usize {
    HOOK_ALLOCATIONS.with(Cell::get)
}

/// Run `body` as a hook body and report how many allocations it made on this thread.
///
/// This is the shape every hook dispatcher uses: the count is observed after the body
/// returns, so a violating hook is reported rather than aborted. A nested `measure`
/// reports the inner body's own count; the outer body's count includes everything that
/// happened while it was on the stack, the nested body included.
pub fn measure<R>(body: impl FnOnce() -> R) -> (R, usize) {
    let guard = HookGuard::enter();
    let since = hook_allocations();
    let result = body();
    let count = hook_allocations() - since;
    drop(guard);
    (result, count)
}

/// A hook body the payload can install: a plain function pointer plus the value it
/// is called with.
///
/// The pointer is a `fn`, not a boxed closure or a trait object, and that is the whole
/// design. A capturing closure needs a heap allocation to hold its environment, a trait
/// object needs a box, and both are exactly what a hook body may not do — so the type
/// accepts neither. What is left is a function that takes a context by value and
/// returns a value, which is what a hook installed at a target's entry can be.
///
/// [`HookBody::invoke`](Self::invoke) is the only way to run one, and it wraps the call
/// in [`measure`]: every invocation reports how many allocations the body made on the
/// calling thread, so a body that violates the contract is recorded at each call rather
/// than trusted until review.
///
/// A body that needs to hand data out writes into a slot the caller reserved; the
/// context is how it gets the slot's address without allocating for it.
// No `PartialEq`: comparing `fn` pointers says nothing useful, since their addresses
// are not guaranteed unique, and nothing here needs to compare bodies — the table
// resolves by name and the host by address.
#[derive(Clone, Copy, Debug)]
pub struct HookBody<C, R> {
    function: fn(C) -> R,
}

impl<C, R> HookBody<C, R> {
    /// Declare a body. Declaring it runs nothing and allocates nothing.
    #[must_use]
    pub const fn new(function: fn(C) -> R) -> Self {
        Self { function }
    }

    /// Call the body with `context`, as a hook body, and report what it did.
    ///
    /// The count is this body's own: another hook on another thread, or the service
    /// thread's work while this body is on the stack, is not charged to it.
    pub fn invoke(&self, context: C) -> (R, usize) {
        measure(|| (self.function)(context))
    }

    /// The body's entry address in this process — where a jump to it would land.
    ///
    /// This is what a host asks for with `Request::InstallHook`: the address it points
    /// the overwritten entry at. It is the function itself, read through the pointer,
    /// so it is valid for as long as the payload is loaded and the table is `static`.
    #[must_use]
    pub fn entry_address(&self) -> u64 {
        self.function as usize as u64
    }
}

/// One row of a payload's hook table: a stable name and the body it selects.
///
/// No `PartialEq`: a row's identity is its name, and `find` compares exactly that.
#[derive(Clone, Copy, Debug)]
pub struct HookEntry<R> {
    /// The name a host sends in `Request::InstallHook`.
    pub name: &'static str,
    /// The body that name selects.
    pub body: HookBody<HookSlot, R>,
}

/// The context a payload hook body is invoked with: where to put its result.
///
/// A hook body installed at a target's entry cannot return a value the way a call
/// does — the target's own calling convention decides what comes back — so it writes
/// through the slot instead. The slot is the target's own return-value home, which
/// the host knows; the payload only hands the body its address.
///
/// # What the caller must guarantee
///
/// `out` must point to a live, aligned, singly-owned `u64` for the whole call, and the
/// dereference must happen on the thread that entered the hook. The `Send` and `Sync`
/// below are what let a slot be *handed* across a thread boundary; they do not make the
/// pointed-to memory valid there. A slot built over a stack local and dereferenced on
/// another thread is undefined behaviour, and nothing in this type prevents it — that
/// is the caller's obligation, and it is why the fields are the only way to build one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookSlot {
    /// Where the body's result goes.
    pub out: *mut u64,
    /// The tick the body was called on, for a body whose result depends on it.
    pub tick: u32,
}

// SAFETY: a slot is a raw address and an integer, both plain-old-data, so the value
// itself may cross a thread boundary. This says nothing about the memory `out` points
// to — see "What the caller must guarantee" above.
unsafe impl Send for HookSlot {}
// SAFETY: as above; sharing the value is sharing an address, not the pointee.
unsafe impl Sync for HookSlot {}

impl<R> HookEntry<R> {
    /// Resolve `name` against a table, `None` when the table has no such row.
    #[must_use]
    pub fn find<'a>(table: &'a [Self], name: &str) -> Option<&'a Self> {
        table.iter().find(|entry| entry.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HOOK_TABLE;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn a_hook_body_that_does_not_allocate_counts_zero() {
        let (sum, allocations) = measure(|| {
            // Pure stack work: no heap, no lock, no I/O.
            let mut total = 0u64;
            for i in 0..100u64 {
                total = total.wrapping_add(i);
            }
            total
        });
        assert_eq!(sum, 4950);
        assert_eq!(allocations, 0, "stack-only work must not allocate");
    }

    #[test]
    fn a_hook_body_that_allocates_is_counted() {
        let (_leak, allocations) = measure(|| {
            // The most innocuous allocation there is; it must still be seen.
            let v: Vec<u8> = Vec::with_capacity(16);
            v
        });
        assert!(
            allocations >= 1,
            "a Vec allocation inside a hook must be counted"
        );
    }

    #[test]
    fn a_string_format_inside_a_hook_is_counted() {
        let (text, allocations) = measure(|| format!("{}-{}", 1, 2));
        assert_eq!(text, "1-2");
        assert!(allocations >= 1);
    }

    /// Two consecutive clean hooks each read zero: the outermost entry resets the
    /// counter, so a clean hook never inherits the previous one's count — through
    /// `measure` and through the reader alike. `measure` is relative to where it
    /// started, so only the reader can see a reset that did not happen.
    ///
    /// mutate: no-reset-on-entry, leaving-never-happens (the reader then still shows
    /// the dirty hook's count after the clean one returned).
    #[test]
    fn a_clean_hook_after_a_dirty_one_still_reads_zero() {
        let (_, dirty) = measure(|| {
            let _ = Vec::<u8>::with_capacity(8);
        });
        assert!(dirty >= 1);
        let (_, clean) = measure(|| 0);
        assert_eq!(clean, 0, "the count must reset on entry");
        assert_eq!(
            hook_allocations(),
            0,
            "the reader must see the reset, not the previous hook's count"
        );
    }

    /// With no hook on the stack nothing is charged: a thread that never ran one is
    /// unguarded, and a hook that returned leaves its thread unguarded again.
    ///
    /// mutate: leaving-never-happens (depth stays above zero, so the allocation after
    /// the hook is charged) and counts-every-allocation (the flag is never consulted,
    /// so the allocation before any hook is charged).
    #[test]
    fn allocations_outside_any_hook_are_not_counted() {
        let before = hook_allocations();
        let _ = vec![0u8; 64];
        assert_eq!(
            hook_allocations(),
            before,
            "a thread that ran no hook is unguarded"
        );
        let _ = measure(|| 0);
        let after = hook_allocations();
        let _ = vec![0u8; 64];
        assert_eq!(
            hook_allocations(),
            after,
            "a returned hook leaves its thread unguarded"
        );
    }

    /// Block on a flag without a lock, a channel or an allocation. The obvious
    /// channel handshake would not do: a channel's first blocking receive switches its
    /// implementation, and that allocates — on whichever thread blocks, here inside
    /// the hook body whose allocations are being counted.
    fn wait_for(flag: &AtomicBool) {
        while !flag.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
    }

    /// A hook on another thread cannot reset this one. With one process-wide counter
    /// the other hook's entry zeroed it mid-body and its drop cleared the flag, so the
    /// allocation after the other hook returned went uncounted.
    ///
    /// mutate: process-wide-counter (statics shared by every thread leave the second
    /// allocation invisible; the count falls to one).
    #[test]
    fn a_hook_on_another_thread_cannot_reset_this_one() {
        static IN_BODY: AtomicBool = AtomicBool::new(false);
        static OTHER_RETURNED: AtomicBool = AtomicBool::new(false);
        let other = std::thread::spawn(|| {
            wait_for(&IN_BODY);
            // Runs while the first hook is still on its stack.
            let (_, other) = measure(|| 0);
            OTHER_RETURNED.store(true, Ordering::Release);
            other
        });
        let (_, count) = measure(|| {
            let _ = Vec::<u8>::with_capacity(8);
            IN_BODY.store(true, Ordering::Release);
            wait_for(&OTHER_RETURNED);
            let _ = Vec::<u8>::with_capacity(8);
        });
        assert_eq!(other.join().unwrap(), 0);
        assert_eq!(
            count, 2,
            "both allocations are this hook's, before and after the other hook"
        );
    }

    /// Heap work on another thread is not the hook's. The payload's service thread
    /// keeps running while a hook is on a target thread's stack; none of its
    /// allocations are a violation of that hook.
    ///
    /// mutate: process-wide-counter (every `vec![0; 64]` below lands in the hook's
    /// count and the zero fails).
    #[test]
    fn allocations_from_another_thread_are_not_the_hooks() {
        static START: AtomicBool = AtomicBool::new(false);
        static DONE: AtomicBool = AtomicBool::new(false);
        let neighbor = std::thread::spawn(|| {
            wait_for(&START);
            let kept: Vec<Vec<u8>> = (0..256).map(|_| vec![0u8; 64]).collect();
            drop(kept);
            DONE.store(true, Ordering::Release);
        });
        let (_, count) = measure(|| {
            START.store(true, Ordering::Release);
            wait_for(&DONE);
        });
        neighbor.join().unwrap();
        assert_eq!(count, 0, "another thread's heap work is not the hook's");
    }

    /// A hook that calls another hook. The inner body reads its own count alone, and
    /// the outer body's count is whole — the inner body returning does not end the
    /// outer body's guard, so its last allocation is counted too.
    ///
    /// mutate: flag-not-depth (one bit, cleared by the inner drop, leaves the outer
    /// body's last allocation uncounted: the outer reads 2, not 3).
    #[test]
    fn nested_hook_bodies_each_read_their_own_count() {
        let (_, outer) = measure(|| {
            let _ = Vec::<u8>::with_capacity(4);
            let (_, inner) = measure(|| {
                let _ = Vec::<u8>::with_capacity(4);
            });
            assert_eq!(inner, 1, "the inner body reads its own allocation alone");
            let _ = Vec::<u8>::with_capacity(4);
        });
        assert_eq!(
            outer, 3,
            "own, the inner's, and own after the inner returned"
        );
    }

    /// A context carrying a slot's address: the body writes through it instead of
    /// returning a value that would need a home.
    use HookSlot as Slot;

    fn record(slot: Slot) -> u64 {
        let doubled = u64::from(slot.tick) * 2;
        // SAFETY: the slot is a valid pointer for the duration of the call; the tests
        // below only ever pass a pointer to a live local.
        unsafe { *slot.out = doubled };
        doubled
    }

    /// A body that breaks the contract, for the tests that need to see it noticed.
    fn leaky(_: ()) -> usize {
        Vec::<u8>::with_capacity(64).len()
    }

    /// The one shape that matters: a declared body that touches memory only through
    /// the context it was given reports zero allocations, on every call.
    ///
    /// mutate: invoke-skips-measure (calling the function directly leaves the count at
    /// whatever the last body left, and the zero below cannot be told from a stale one
    /// — see `an_unmeasured_call_cannot_be_told_from_a_clean_one` for the negative side).
    #[test]
    fn a_declared_body_reports_its_own_allocations_per_call() {
        let body = HookBody::new(record as fn(Slot) -> u64);
        let mut out = 0u64;
        let (value, allocations) = body.invoke(Slot {
            out: &mut out,
            tick: 21,
        });
        assert_eq!((value, out, allocations), (42, 42, 0));
        // Twice: the count is per call, not accumulated.
        let (_, again) = body.invoke(Slot {
            out: &mut out,
            tick: 1,
        });
        assert_eq!(again, 0);
    }

    /// A body that allocates is seen to allocate — the count is a reading, not a
    /// formality that always says zero.
    #[test]
    fn a_body_that_allocates_is_recorded_as_such() {
        let (_, allocations) = HookBody::new(leaky as fn(()) -> usize).invoke(());
        assert!(allocations >= 1, "a Vec inside the body must be counted");
    }

    /// The negative side of the first test: without `measure`, a clean reading is
    /// indistinguishable from a stale one. This is what makes `invoke` more than a
    /// function call — it resets the count so each body starts from zero.
    #[test]
    fn an_unmeasured_call_cannot_be_told_from_a_clean_one() {
        let dirty = HookBody::new(leaky as fn(()) -> usize);
        let _ = dirty.invoke(()); // leaves a non-zero count on this thread
        assert!(hook_allocations() >= 1);
        // The same function called directly does not go through the guard, so the
        // reader still shows the dirty body's count.
        let _ = leaky(());
        assert!(hook_allocations() >= 1, "a direct call is not a hook call");
        // Whereas a declared body's invocation does reset it.
        let (_, allocations) = HookBody::new(record as fn(Slot) -> u64).invoke(Slot {
            out: &mut 0u64,
            tick: 0,
        });
        assert_eq!(allocations, 0);
    }

    /// Declaring a body allocates nothing: the type is two words and `new` is `const`.
    #[test]
    fn declaring_a_body_is_free() {
        let _ = hook_allocations();
        let guard = HookGuard::enter();
        let since = hook_allocations();
        let body = HookBody::new(record as fn(Slot) -> u64);
        let count = hook_allocations() - since;
        drop(guard);
        let _ = body;
        assert_eq!(count, 0, "declaring must not allocate");
    }

    /// Two bodies on two threads each read their own count: the same guarantee the
    /// module makes for `measure`, held for the type that will be installed.
    #[test]
    fn bodies_on_other_threads_do_not_share_a_count() {
        static START: AtomicBool = AtomicBool::new(false);
        static DONE: AtomicBool = AtomicBool::new(false);
        let neighbor = std::thread::spawn(move || {
            wait_for(&START);
            let (length, allocations) = HookBody::new(leaky as fn(()) -> usize).invoke(());
            assert_eq!(length, 0, "with_capacity does not change len");
            DONE.store(true, Ordering::Release);
            allocations
        });
        START.store(true, Ordering::Release);
        let (_, mine) = HookBody::new(record as fn(Slot) -> u64).invoke(Slot {
            out: &mut 0u64,
            tick: 3,
        });
        wait_for(&DONE);
        let theirs = neighbor.join().unwrap();
        assert_eq!(mine, 0, "my clean body is not charged for theirs");
        assert!(theirs >= 1, "their allocating body is charged for its own");
    }

    /// The context reaches the body by value, so a body cannot outlive the slot it was
    /// given — the pointer is copied in, not borrowed from the type.
    #[test]
    fn the_context_is_taken_by_value() {
        fn takes_address(slot: Slot) -> usize {
            slot.out as usize
        }
        let mut out = 0u64;
        let address = &mut out as *mut u64 as usize;
        let (seen, _) = HookBody::new(takes_address as fn(Slot) -> usize).invoke(Slot {
            out: &mut out,
            tick: 0,
        });
        assert_eq!(seen, address);
    }

    /// `entry_address` is the address a jump lands on, so calling through it must run
    /// the same function with the same result. Measured by transmuting the integer back
    /// to a `fn` and calling it, twice, for the same body: this pins that one body's
    /// address is its function and is stable across calls. The host's own round trip —
    /// through `dispatch` and the wire — is `a_named_hook_body_resolves_to_its_entry`.
    ///
    /// mutate: entry-address-off-by-one (adding 1 lands in the middle of the first
    /// instruction; the call either crashes or returns something else).
    #[test]
    fn the_entry_address_is_the_function() {
        let body = HookBody::new(record as fn(Slot) -> u64);
        let address = body.entry_address();
        assert_ne!(address, 0, "a static function has an address");
        // SAFETY: `address` was produced from a `fn(Slot) -> u64` one line up, and the
        // function is static, so the pointer is valid for the call.
        let back = unsafe { std::mem::transmute::<u64, fn(Slot) -> u64>(address) };
        let mut out = 0u64;
        assert_eq!(
            back(Slot {
                out: &mut out,
                tick: 5
            }),
            10
        );
        assert_eq!(out, 10);
        // And it is stable: the same body gives the same address every time.
        assert_eq!(body.entry_address(), address);
    }

    /// The table resolves a name to its row and refuses a name it does not hold —
    /// no fallback row, no "closest match".
    #[test]
    fn a_table_resolves_by_exact_name() {
        static TABLE: [HookEntry<u64>; 1] = [HookEntry {
            name: "record",
            body: HookBody::new(record as fn(Slot) -> u64),
        }];
        assert_eq!(
            HookEntry::find(&TABLE, "record").map(|entry| entry.name),
            Some("record")
        );
        assert!(
            HookEntry::find(&TABLE, "Record").is_none(),
            "names are exact"
        );
        // Every way a name can be "almost" a row's name, each of which a lax matcher
        // answers: a prefix, a suffix, a substring, a case fold, a longer name, and the
        // empty string. One probe per direction is not enough — a suffix matcher
        // passed this test while it asked only for a prefix and a case fold.
        for almost in ["rec", "ord", "eco", "Record", "records", ""] {
            assert!(
                HookEntry::find(&TABLE, almost).is_none(),
                "{almost:?} must select nothing"
            );
        }
        // And against the real table's own name, with the direction the earlier probes
        // could not see: a suffix of it is not it.
        assert!(HookEntry::find(&HOOK_TABLE, "tick").is_none());
        assert!(HookEntry::find(&HOOK_TABLE, "the-tick").is_none());

        // With two rows, each name finds its own row; and when two rows share a name
        // the first one wins, so a table reads top to bottom.
        static PAIR: [HookEntry<u64>; 2] = [
            HookEntry {
                name: "first",
                body: HookBody::new(record as fn(Slot) -> u64),
            },
            HookEntry {
                name: "second",
                body: HookBody::new(|slot: Slot| u64::from(slot.tick) + 1),
            },
        ];
        assert_eq!(
            HookEntry::find(&PAIR, "first").map(|e| e.name),
            Some("first")
        );
        assert_eq!(
            HookEntry::find(&PAIR, "second").map(|e| e.name),
            Some("second")
        );
        let twin = [
            HookEntry::<u64> {
                name: "same",
                body: HookBody::new(record as fn(Slot) -> u64),
            },
            HookEntry::<u64> {
                name: "same",
                body: HookBody::new(|_| 7),
            },
        ];
        let won = HookEntry::find(&twin, "same").expect("a shared name still resolves");
        let mut out = 0u64;
        let (value, _) = won.body.invoke(Slot {
            out: &mut out,
            tick: 1,
        });
        assert_eq!(
            value, 2,
            "the first row with that name wins, not the last (7)"
        );
        assert!(
            HookEntry::<u64>::find(&[], "record").is_none(),
            "an empty table holds nothing"
        );
    }

    /// The reader belongs to the thread that ran the hook: afterwards that thread reads
    /// the count, and a thread that ran no hook reads zero.
    ///
    /// mutate: process-wide-counter (the fresh thread reads the dirty count).
    #[test]
    fn the_reader_belongs_to_the_thread_that_ran_the_hook() {
        let (_, dirty) = measure(|| {
            let _ = Vec::<u8>::with_capacity(8);
        });
        assert!(dirty >= 1);
        assert_eq!(hook_allocations(), dirty);
        assert_eq!(
            std::thread::spawn(hook_allocations).join().unwrap(),
            0,
            "a thread that ran no hook has no count"
        );
    }
}

#[global_allocator]
static ALLOCATOR: GuardedAllocator = GuardedAllocator;
