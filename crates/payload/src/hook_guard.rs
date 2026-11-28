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

#[cfg(test)]
mod tests {
    use super::*;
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
