//! POSIX timer hook bodies (Linux x86_64): `timer_create`, `timer_settime`,
//! `timer_gettime`, `timer_getoverrun` and `timer_delete`, scaled by the one
//! speed state the read group in [`super::speed_clock`] owns (K5, S4 slice
//! C2).
//!
//! A timer's `it_value` and `it_interval` are durations in virtual time (or,
//! with `TIMER_ABSTIME`, a virtual deadline), scaled on the way in like the
//! wait group's `clock_nanosleep`: a relative value becomes `d / factor` of
//! real time (truncated, never floored — the multiplex ruling, not the sleep
//! family's floor), an absolute one is mapped back through the read group's
//! anchor (`real_deadline_ns`), and both apply only to the two wall clocks
//! (`CLOCK_REALTIME` / `CLOCK_MONOTONIC`). A timer on any other clock (CPU
//! clocks, the process or thread clock, a dynamic `clockid` of another
//! process) counts something the speed state does not own and is handed
//! through untouched, arm and read alike. What the kernel reports back — the
//! previous timer in `timer_settime`'s `old_value` and `timer_gettime`'s
//! current value — is the real time left until the next expiry; it is
//! converted to virtual units (real × factor) for a relative or an absolute
//! arming alike, since the virtual remainder is factor × the real one either
//! way. `timer_getoverrun` is a count, not a duration, and is handed through.
//!
//! A relative value or interval that truncates to zero is a disarm (a zero
//! it_value) or a one-shot (a zero it_interval), as the caller asked in
//! virtual time. A SIGEV_NONE timer's read-back keeps showing the old expiry
//! until the moment it would have fired (the kernel only stops the timer then,
//! nothing is delivered to notice it earlier), so the tests read the disarmed
//! state back through a signal timer.
//!
//! Which clock each timer runs on is the one piece of state this module keeps:
//! a fixed table of (timer id, clock) entries, written on a
//! successful `timer_create` and `timer_settime` and read by the read-back
//! paths. It is a plain array of atomics under a sequence counter and a
//! try-lock, so a hook body never allocates, blocks or calls into libc:
//! `timer_create`, `timer_settime` and `timer_delete` are the only writers,
//! and a writer that cannot take the lock skips the bookkeeping. A `timer_create`
//! that loses the race, or finds the table full, leaves the timer unscaled for
//! good: the clock is only known at creation, so no later `timer_settime` can
//! remember it, and the timer passes through until it is created again.
//! The kernel's timer ids are small integers in the low 32 bits of `timer_t`
//! and the first one is 0, so a slot's id cannot double as the "free" marker:
//! every slot carries a separate occupied flag. Entries are reused by timer
//! id; `timer_delete` releases one.
//!
//! The raw `timer_create` does not implement `SIGEV_THREAD` (the kernel answers
//! `EINVAL`; glibc emulates it with a helper thread and a pointer-shaped
//! `timer_t`), so a hooked `timer_create` with that notification fails where
//! the library call would have succeeded.
//!
//! The bodies call the raw syscalls (`SYS_timer_create` / `SYS_timer_settime`
//! / `SYS_timer_gettime` / `SYS_timer_getoverrun` / `SYS_timer_delete`),
//! never a libc entry the host might redirect back into them, and allocate
//! nothing. glibc's wrappers are not cancellation points; neither are the
//! raw syscalls.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use super::super::speed_poll::{finish, scaled_timeout_ns, virtual_remaining_ns};
    use speed_clock::NANOS;

    /// One remembered timer: the clock it runs on.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Armed {
        clockid: libc::clockid_t,
    }

    /// How many distinct timers the table remembers. A process with more
    /// timers than this has its extras handed through unscaled; the table is
    /// a fixed size so that no hook body ever allocates.
    const ARMED_SLOTS: usize = 64;

    /// The table and its sequence counter: odd while a writer is between the
    /// entry store and the counter flip, so a reader retries rather than
    /// tearing an entry.
    static ARMED: [ArmedSlot; ARMED_SLOTS] = [EMPTY; ARMED_SLOTS];
    static ARMED_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// One slot: `occupied` marks it in use. The id cannot be the marker —
    /// the kernel's first timer id is 0, which is a null `timer_t`.
    struct ArmedSlot {
        occupied: std::sync::atomic::AtomicBool,
        id: std::sync::atomic::AtomicPtr<std::ffi::c_void>,
        clockid: std::sync::atomic::AtomicI32,
    }

    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY: ArmedSlot = ArmedSlot {
        occupied: std::sync::atomic::AtomicBool::new(false),
        id: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
        clockid: std::sync::atomic::AtomicI32::new(0),
    };

    /// The writer's lock: `timer_create`, `timer_settime` and `timer_delete`
    /// are the only writers; two of them at once take turns, and the one that
    /// cannot take the lock skips the bookkeeping rather than waiting.
    static ARMED_WRITE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Take the writer's lock; a body that cannot take it leaves the table
    /// alone rather than blocking.
    fn try_write_lock() -> bool {
        ARMED_WRITE
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::Acquire,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    }

    fn write_unlock() {
        ARMED_WRITE.store(false, std::sync::atomic::Ordering::Release);
    }

    /// Remember the clock `id` runs on; the caller holds the writer's lock, so
    /// the write cannot tear against another writer. The sequence counter still
    /// flips odd around the store so a reader that does not take the lock
    /// retries rather than reading a half-written entry.
    fn remember(id: libc::timer_t, clockid: libc::clockid_t) {
        ARMED_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let taken = |s: &ArmedSlot| s.occupied.load(std::sync::atomic::Ordering::Relaxed);
        let slot = ARMED
            .iter()
            .find(|s| taken(s) && s.id.load(std::sync::atomic::Ordering::Relaxed) == id)
            .or_else(|| ARMED.iter().find(|s| !taken(s)));
        if let Some(slot) = slot {
            slot.clockid
                .store(clockid, std::sync::atomic::Ordering::Relaxed);
            slot.id.store(id, std::sync::atomic::Ordering::Relaxed);
            // Occupied goes last: a reader that sees it finds the rest in place.
            slot.occupied
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        ARMED_SEQ.fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Release the slot held by `id`; the caller holds the writer's lock.
    fn forget(id: libc::timer_t) {
        ARMED_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Some(slot) = ARMED.iter().find(|s| {
            s.occupied.load(std::sync::atomic::Ordering::Relaxed)
                && s.id.load(std::sync::atomic::Ordering::Relaxed) == id
        }) {
            slot.occupied
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        ARMED_SEQ.fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Look up the clock `id` runs on, retrying while a writer is in flight.
    /// The wait is bounded: a writer preempted mid-store must not keep a hook
    /// body spinning, so after sixteen tries the answer is "not found" — the
    /// worst case is one call handed through unscaled.
    fn lookup_armed(id: libc::timer_t) -> Option<Armed> {
        for _ in 0..16 {
            let before = ARMED_SEQ.load(std::sync::atomic::Ordering::Acquire);
            if before % 2 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let found = ARMED.iter().find(|s| {
                s.occupied.load(std::sync::atomic::Ordering::Relaxed)
                    && s.id.load(std::sync::atomic::Ordering::Relaxed) == id
            });
            let Some(slot) = found else {
                if ARMED_SEQ.load(std::sync::atomic::Ordering::Acquire) == before {
                    return None;
                }
                continue;
            };
            let clockid = slot.clockid.load(std::sync::atomic::Ordering::Relaxed);
            if ARMED_SEQ.load(std::sync::atomic::Ordering::Acquire) == before {
                return Some(Armed { clockid });
            }
        }
        None
    }

    /// Resolve one S4-C2 hook body name to its entry address, or `None` for a
    /// name the semaphore group does not answer either.
    ///
    /// mutate: M100 (the POSIX timer body names are swapped)
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-timer-create" => Some(timer_create_hook as *const () as usize as u64),
            "scale-timer-settime" => Some(timer_settime_hook as *const () as usize as u64),
            "scale-timer-gettime" => Some(timer_gettime_hook as *const () as usize as u64),
            "scale-timer-getoverrun" => Some(timer_getoverrun_hook as *const () as usize as u64),
            "scale-timer-delete" => Some(timer_delete_hook as *const () as usize as u64),
            other => super::super::speed_sem::lookup(other),
        }
    }

    /// A `timespec` in nanoseconds, or `None` when the kernel refuses it (a
    /// negative field or a `tv_nsec` of a second or more); saturating.
    fn timespec_ns(ts: &libc::timespec) -> Option<i64> {
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= NANOS {
            return None;
        }
        Some(ts.tv_sec.saturating_mul(NANOS).saturating_add(ts.tv_nsec))
    }

    /// The two durations of an `itimerspec` in nanoseconds, or `None` when the
    /// kernel would refuse either field.
    fn itimerspec_ns(its: &libc::itimerspec) -> Option<(i64, i64)> {
        Some((timespec_ns(&its.it_value)?, timespec_ns(&its.it_interval)?))
    }

    /// Nanoseconds split into a `timespec`.
    fn ns_to_timespec(ns: i64) -> libc::timespec {
        let ns = ns.max(0);
        libc::timespec {
            tv_sec: (ns / NANOS) as libc::time_t,
            tv_nsec: (ns % NANOS) as libc::c_long,
        }
    }

    /// A timer clock the speed state owns: the two wall clocks.
    // mutate: M107 (a timer on a CPU clock is scaled as if it were a wall clock)
    fn scaled_clock(clockid: libc::clockid_t) -> bool {
        clockid == libc::CLOCK_REALTIME || clockid == libc::CLOCK_MONOTONIC
    }

    /// The `itimerspec` a relative arming becomes: both durations `d / factor`.
    fn scaled_relative(value_ns: i64, interval_ns: i64, factor: f64) -> libc::itimerspec {
        libc::itimerspec {
            it_interval: ns_to_timespec(scaled_timeout_ns(interval_ns, factor)),
            it_value: ns_to_timespec(scaled_timeout_ns(value_ns, factor)),
        }
    }

    /// The `itimerspec` an absolute arming becomes: the virtual deadline is
    /// mapped back to the clock's real time, the interval is scaled like a
    /// relative duration.
    fn scaled_absolute(
        clockid: libc::clockid_t,
        deadline_ns: i64,
        interval_ns: i64,
        factor: f64,
    ) -> libc::itimerspec {
        // A zero value with TIMER_ABSTIME is the POSIX disarm, not a deadline
        // at the epoch: mapping it through the anchor would arm a timer that
        // has already expired (and with an interval, keep it firing).
        // mutate: M109 (an absolute zero deadline is mapped through the anchor instead of disarming)
        if deadline_ns == 0 {
            return libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
            };
        }
        let (sec, nsec) =
            speed_clock::split_ns(speed_clock::real_deadline_ns(clockid, deadline_ns));
        libc::itimerspec {
            it_interval: ns_to_timespec(scaled_timeout_ns(interval_ns, factor)),
            it_value: libc::timespec {
                tv_sec: sec,
                tv_nsec: nsec,
            },
        }
    }

    /// Write a kernel-reported `itimerspec` back in virtual units: the time
    /// left until the next expiry and the interval, both real × factor. The
    /// kernel reports a remaining time for an absolute timer too (POSIX
    /// `timer_gettime` never echoes the deadline), and the virtual remainder
    /// is factor × the real one either way.
    fn virtualize(its: &mut libc::itimerspec, factor: f64) {
        let interval_ns = timespec_ns(&its.it_interval).unwrap_or(0);
        its.it_interval = ns_to_timespec(virtual_remaining_ns(interval_ns, factor));
        // mutate: M103 (the remaining time is left in real units)
        let value_ns = timespec_ns(&its.it_value).unwrap_or(0);
        its.it_value = ns_to_timespec(virtual_remaining_ns(value_ns, factor));
    }

    /// `int timer_create(clockid_t, struct sigevent *, timer_t *)`: the timer
    /// is created as asked — the clock and the delivery method are the
    /// caller's — and remembered with its clock, so `timer_settime` knows
    /// from the first arming whether the durations are the speed state's to
    /// scale. The kernel writes the id (a small integer, the first one 0)
    /// through the caller's pointer whatever it held before.
    pub(crate) extern "C" fn timer_create_hook(
        clockid: libc::clockid_t,
        evp: *mut libc::sigevent,
        timerid: *mut libc::timer_t,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_timer_create, clockid, evp, timerid) };
        if rc >= 0 && !timerid.is_null() && try_write_lock() {
            // SAFETY: on success the kernel wrote the new id through this pointer.
            remember(unsafe { *timerid }, clockid);
            write_unlock();
        }
        finish(rc, saved)
    }

    /// `int timer_settime(timer_t, int, const struct itimerspec *, struct
    /// itimerspec *)`: on a wall clock the new value is scaled (relative
    /// durations divided by the factor, an absolute deadline mapped back
    /// through the anchor) and the old value the kernel reports is converted to
    /// virtual units; on any other clock the call passes through unchanged.
    /// A timespec the kernel refuses is handed through as it came.
    pub(crate) extern "C" fn timer_settime_hook(
        timerid: libc::timer_t,
        flags: libc::c_int,
        new: *const libc::itimerspec,
        old: *mut libc::itimerspec,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // mutate: M108 (the table is ignored and every timer is treated as unscaled)
        let armed = match lookup_armed(timerid).filter(|a| scaled_clock(a.clockid)) {
            // Not a timer this table knows, or not on a wall clock. A timer
            // the table does not know stays unscaled: the clock it runs on is
            // only known at timer_create, so a create that lost the lock race
            // or found the table full is handed through until the table has
            // room and the timer is created again.
            None => {
                // SAFETY: the pointers are the caller's; the raw syscall answers
                // EFAULT or EINVAL instead of faulting.
                let rc =
                    unsafe { libc::syscall(libc::SYS_timer_settime, timerid, flags, new, old) };
                return finish(rc, saved);
            }
            Some(armed) => armed,
        };
        let factor = speed_clock::current_factor();
        let scaled = if new.is_null() {
            None
        } else {
            // SAFETY: the caller's non-null pointer; a bad one faults here
            // rather than answering EFAULT (the speed-family convention).
            let requested = unsafe { *new };
            match itimerspec_ns(&requested) {
                // mutate: M104 (an itimerspec the kernel refuses is normalised instead of handed through)
                None => None,
                Some((value_ns, interval_ns)) => {
                    if flags & libc::TIMER_ABSTIME != 0 {
                        // mutate: M101 (an absolute deadline is scaled as if it were a relative duration)
                        Some(scaled_absolute(
                            armed.clockid,
                            value_ns,
                            interval_ns,
                            factor,
                        ))
                    } else {
                        // mutate: M102 (a relative timer is armed unscaled)
                        Some(scaled_relative(value_ns, interval_ns, factor))
                    }
                }
            }
        };
        let effective: *const libc::itimerspec = match &scaled {
            Some(its) => its as *const libc::itimerspec,
            None => new,
        };
        // SAFETY: the pointer is the caller's `new`, a null `new`, or the local
        // scaled copy; the raw syscall answers EFAULT or EINVAL.
        let rc = unsafe { libc::syscall(libc::SYS_timer_settime, timerid, flags, effective, old) };
        if rc >= 0 {
            if try_write_lock() {
                remember(timerid, armed.clockid);
                write_unlock();
            }
            if !old.is_null() {
                // SAFETY: on success the kernel wrote `old` through this pointer;
                // it describes the previous arming; the remainder is converted
                // like any other, whichever flag that arming used.
                // mutate: M105 (the previous timer the kernel reported is left in real units)
                virtualize(unsafe { &mut *old }, factor);
            }
        }
        finish(rc, saved)
    }

    /// `int timer_gettime(timer_t, struct itimerspec *)`: on a wall clock the
    /// remaining time and interval are converted to virtual units.
    pub(crate) extern "C" fn timer_gettime_hook(
        timerid: libc::timer_t,
        curr: *mut libc::itimerspec,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the pointer is the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_timer_gettime, timerid, curr) };
        if rc >= 0
            && !curr.is_null()
            && lookup_armed(timerid).is_some_and(|a| scaled_clock(a.clockid))
        {
            // SAFETY: on success the kernel wrote `curr` through this pointer.
            // mutate: M106 (the remaining time is left in real units)
            virtualize(unsafe { &mut *curr }, speed_clock::current_factor());
        }
        finish(rc, saved)
    }

    /// `int timer_getoverrun(timer_t)`: a count of missed expirations, not a
    /// duration; handed through.
    pub(crate) extern "C" fn timer_getoverrun_hook(timerid: libc::timer_t) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the timer id is the caller's; the raw syscall answers EINVAL.
        let rc = unsafe { libc::syscall(libc::SYS_timer_getoverrun, timerid) };
        finish(rc, saved)
    }

    /// `int timer_delete(timer_t)`: deletes the timer and forgets how it was
    /// armed.
    pub(crate) extern "C" fn timer_delete_hook(timerid: libc::timer_t) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the timer id is the caller's; the raw syscall answers EINVAL.
        let rc = unsafe { libc::syscall(libc::SYS_timer_delete, timerid) };
        if rc >= 0 && try_write_lock() {
            forget(timerid);
            write_unlock();
        }
        finish(rc, saved)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::speed_poll::{arm_sigusr1, disarm_sigusr1, SIGUSR1_SEEN};
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        fn errno_of(run: impl FnOnce() -> libc::c_int) -> (libc::c_int, libc::c_int) {
            speed_clock::set_errno(0);
            let rc = run();
            (rc, speed_clock::current_errno())
        }

        fn locked() -> std::sync::MutexGuard<'static, ()> {
            speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        /// A timer that delivers SIGUSR1, with a handler installed for the
        /// lifetime of the guard (the shared SIGUSR1 test handler).
        struct SigTimer {
            id: libc::timer_t,
            previous: libc::sigaction,
        }

        impl SigTimer {
            fn new(clockid: libc::clockid_t) -> Self {
                let previous = arm_sigusr1();
                Self::create(clockid, previous)
            }

            /// Like `new`, but with a zero-initialised `timer_t` slot: the
            /// first timer a process creates gets the kernel id 0, which is
            /// what a zeroed slot reads back as. The id is not asserted on.
            fn new_zero(clockid: libc::clockid_t) -> Self {
                let previous = arm_sigusr1();
                let mut ev: libc::sigevent = unsafe { std::mem::zeroed() };
                ev.sigev_notify = libc::SIGEV_SIGNAL;
                ev.sigev_signo = libc::SIGUSR1;
                let mut id: libc::timer_t = std::ptr::null_mut();
                let (rc, errno) = errno_of(|| timer_create_hook(clockid, &mut ev, &mut id));
                assert_eq!((rc, errno), (0, 0), "timer_create");
                Self { id, previous }
            }

            /// A timer that delivers SIGUSR1 to the ignored disposition: its
            /// disarmed state is observable at once, unlike a SIGEV_NONE
            /// timer's, whose read-back keeps the old expiry until the moment
            /// it would have fired. One `silent` timer at a time: the
            /// disposition it replaced is kept in a single slot that
            /// `forget_silent` puts back.
            fn silent(clockid: libc::clockid_t) -> libc::timer_t {
                assert!(
                    !IGNORED_TAKEN.with(|c| c.get()),
                    "a silent timer is already live"
                );
                IGNORED_TAKEN.with(|c| c.set(true));
                let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
                let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
                // SAFETY: SIG_IGN for SIGUSR1, keeping what was there.
                unsafe {
                    ignore.sa_sigaction = libc::SIG_IGN;
                    libc::sigaction(libc::SIGUSR1, &ignore, &mut previous);
                }
                let timer = Self::create(clockid, previous);
                IGNORED.with(|cell| cell.set(previous));
                let id = timer.id;
                std::mem::forget(timer);
                id
            }

            fn create(clockid: libc::clockid_t, previous: libc::sigaction) -> Self {
                let mut ev: libc::sigevent = unsafe { std::mem::zeroed() };
                ev.sigev_notify = libc::SIGEV_SIGNAL;
                ev.sigev_signo = libc::SIGUSR1;
                // The kernel writes a small integer id through the pointer
                // whatever it held; the first timer in a process gets 0, which
                // is a null timer_t, so the table keys on an occupied flag.
                let mut id: libc::timer_t = usize::MAX as libc::timer_t;
                let (rc, errno) = errno_of(|| timer_create_hook(clockid, &mut ev, &mut id));
                assert_eq!((rc, errno), (0, 0), "timer_create");
                Self { id, previous }
            }
        }

        thread_local! {
            /// The disposition a `silent` timer replaced, restored by `forget_silent`.
            static IGNORED: std::cell::Cell<libc::sigaction> = const { std::cell::Cell::new(unsafe { std::mem::zeroed() }) };
            static IGNORED_TAKEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }

        /// Delete a `silent` timer and put the SIGUSR1 disposition back.
        fn forget_silent(id: libc::timer_t) {
            let _ = timer_delete_hook(id);
            IGNORED.with(|cell| {
                let previous = cell.get();
                // SAFETY: restoring the disposition that was in place before.
                unsafe {
                    libc::sigaction(libc::SIGUSR1, &previous, std::ptr::null_mut());
                }
            });
            IGNORED_TAKEN.with(|c| c.set(false));
        }

        impl Drop for SigTimer {
            fn drop(&mut self) {
                let _ = timer_delete_hook(self.id);
                disarm_sigusr1(self.previous);
            }
        }

        fn its(sec: i64, nsec: i64, interval_sec: i64, interval_nsec: i64) -> libc::itimerspec {
            libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: interval_sec,
                    tv_nsec: interval_nsec,
                },
                it_value: libc::timespec {
                    tv_sec: sec,
                    tv_nsec: nsec,
                },
            }
        }

        fn ts_ns(ts: &libc::timespec) -> i64 {
            ts.tv_sec.saturating_mul(NANOS).saturating_add(ts.tv_nsec)
        }

        /// Wait until the shared SIGUSR1 handler has flipped its seen flag.
        fn wait_fires(deadline: Duration) -> Option<Duration> {
            let started = Instant::now();
            while !SIGUSR1_SEEN.load(Ordering::Relaxed) {
                if started.elapsed() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Some(started.elapsed())
        }

        /// mutate: M100 (the POSIX timer body names are swapped)
        #[test]
        fn the_bodies_resolve_by_name_and_through_the_chain() {
            let create = timer_create_hook as *const () as usize as u64;
            let settime = timer_settime_hook as *const () as usize as u64;
            let gettime = timer_gettime_hook as *const () as usize as u64;
            let getoverrun = timer_getoverrun_hook as *const () as usize as u64;
            let delete = timer_delete_hook as *const () as usize as u64;
            assert_eq!(lookup("scale-timer-create"), Some(create));
            assert_eq!(lookup("scale-timer-settime"), Some(settime));
            assert_eq!(lookup("scale-timer-gettime"), Some(gettime));
            assert_eq!(lookup("scale-timer-getoverrun"), Some(getoverrun));
            assert_eq!(lookup("scale-timer-delete"), Some(delete));
            assert_eq!(
                lookup("scale-alarm"),
                None,
                "the itimer group is not answered here"
            );
            assert_eq!(speed_clock::lookup("scale-timer-settime"), Some(settime));
            assert_eq!(speed_clock::lookup("scale-timer-delete"), Some(delete));
            assert_eq!(speed_clock::lookup("scale-timer-foo"), None);
        }

        /// mutate: M102 (a relative timer is armed unscaled)
        /// mutate: M105 (the previous timer the kernel reported is left in real units)
        /// mutate: M106 (the remaining time is left in real units)
        #[test]
        fn relative_timers_scale_in_and_out() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            for clockid in [libc::CLOCK_MONOTONIC, libc::CLOCK_REALTIME] {
                let id = SigTimer::silent(clockid);
                let mut old = its(7, 0, 0, 0);
                let (rc, errno) =
                    errno_of(|| timer_settime_hook(id, 0, &its(10, 500_000_000, 2, 0), &mut old));
                assert_eq!(
                    (rc, errno),
                    (0, 0),
                    "a wall-clock timer is armed ({clockid})"
                );
                assert_eq!(ts_ns(&old.it_value), 0, "no previous timer to report");
                let mut curr = its(0, 0, 0, 0);
                let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
                assert_eq!((rc, errno), (0, 0));
                let remaining = ts_ns(&curr.it_value);
                assert!(
                    (5_000_000_000..=10_500_000_000).contains(&remaining),
                    "{clockid}: the remaining time is virtual: {remaining}ns"
                );
                assert_eq!(
                    ts_ns(&curr.it_interval),
                    2_000_000_000,
                    "the interval is virtual"
                );
                // Rearming reports the previous timer in virtual units too.
                let mut old = its(0, 0, 0, 0);
                let (rc, errno) =
                    errno_of(|| timer_settime_hook(id, 0, &its(0, 0, 0, 0), &mut old));
                assert_eq!((rc, errno), (0, 0));
                let old_remaining = ts_ns(&old.it_value);
                assert!(
                    (5_000_000_000..=10_500_000_000).contains(&old_remaining),
                    "{clockid}: the previous timer is virtual: {old_remaining}ns"
                );
                assert_eq!(ts_ns(&old.it_interval), 2_000_000_000);
                let mut curr = its(0, 0, 0, 0);
                let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
                assert_eq!((rc, errno), (0, 0));
                assert_eq!(ts_ns(&curr.it_value), 0, "the timer is disarmed");
                forget_silent(id);
            }
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M101 (an absolute deadline is scaled as if it were a relative duration)
        /// mutate: M103 (the remaining time is left in real units)
        #[test]
        fn absolute_deadlines_map_through_the_anchor() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let id = SigTimer::silent(libc::CLOCK_MONOTONIC);
            // The virtual monotonic clock runs ten times the real one from the
            // anchor: a virtual deadline 10 s out is a real one about 1 s out.
            // The virtual monotonic clock runs ten times the real one from the
            // anchor: the virtual "now" is what the read group's clock_gettime
            // body answers, computed here with the same mapping.
            let virt_ns = speed_clock::virtual_now_ns().expect("virtual monotonic");
            let deadline_ns = virt_ns + 10_000_000_000;
            let deadline = libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: libc::timespec {
                    tv_sec: deadline_ns / NANOS,
                    tv_nsec: deadline_ns % NANOS,
                },
            };
            let mut old = its(0, 0, 0, 0);
            let (rc, errno) =
                errno_of(|| timer_settime_hook(id, libc::TIMER_ABSTIME, &deadline, &mut old));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "an absolute wall-clock deadline is armed"
            );
            let mut curr = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            // The kernel reports the real time left (about 1 s); the body
            // converts it like any remainder, so the caller reads about 10 s
            // of virtual time left — the same units a relative arming reads.
            let left = ts_ns(&curr.it_value);
            assert!(
                (5_000_000_000..=10_500_000_000).contains(&left),
                "the remaining time to an absolute deadline is virtual: {left}ns"
            );
            // The disarm reports the previous (absolute) timer's remaining
            // time, converted like any other.
            let mut old = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_settime_hook(id, 0, &its(0, 0, 0, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            assert!(
                (4_000_000_000..=10_500_000_000).contains(&ts_ns(&old.it_value)),
                "the previous absolute timer's remainder is virtual: {}ns",
                ts_ns(&old.it_value)
            );
            forget_silent(id);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M109 (an absolute zero deadline is mapped through the anchor instead of disarming)
        #[test]
        fn an_absolute_zero_value_disarms() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let timer = SigTimer::new(libc::CLOCK_MONOTONIC);
            // TIMER_ABSTIME with a zero value is the POSIX disarm: under
            // factor 10 a mapping through the anchor would arm a deadline in
            // the past and, with the interval below, start a real storm.
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(
                    timer.id,
                    libc::TIMER_ABSTIME,
                    &its(0, 0, 0, 100_000_000),
                    std::ptr::null_mut(),
                )
            });
            assert_eq!((rc, errno), (0, 0));
            let mut curr = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_gettime_hook(timer.id, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(ts_ns(&curr.it_value), 0, "the absolute zero disarmed");
            assert_eq!(ts_ns(&curr.it_interval), 0);
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                !SIGUSR1_SEEN.load(Ordering::Relaxed),
                "nothing fires after the disarm"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The kernel's first timer id is 0 — a null `timer_t`. The table
        /// must still key on it.
        #[test]
        fn a_zero_timer_id_is_remembered_like_any_other() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // The kernel hands out ids 0, 1, 2, ... in order, so the process's
            // first timer — and only that one — gets id 0, a null timer_t.
            // That first timer is whichever test wins the state lock first,
            // not necessarily this one, so the id is printed and the test
            // only asserts the scaled deadline; the id-0 path itself is
            // pinned by the table tests below, which drive the table with a
            // null id directly.
            let wall = SigTimer::new_zero(libc::CLOCK_MONOTONIC);
            let virt_ns = speed_clock::virtual_now_ns().expect("virtual monotonic");
            let deadline_ns = virt_ns + 1_000_000_000;
            let deadline = libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: libc::timespec {
                    tv_sec: deadline_ns / NANOS,
                    tv_nsec: deadline_ns % NANOS,
                },
            };
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(
                    wall.id,
                    libc::TIMER_ABSTIME,
                    &deadline,
                    std::ptr::null_mut(),
                )
            });
            assert_eq!((rc, errno), (0, 0), "a timer from a zeroed slot is armed");
            let elapsed = wait_fires(Duration::from_secs(2)).expect("the scaled timer fires");
            assert!(
                (Duration::from_millis(50)..Duration::from_millis(500)).contains(&elapsed),
                "a timer from a zeroed slot is mapped through its own clock: {elapsed:?}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The table must key a null id — the kernel's first timer — like any
        /// other: an id of 0 is remembered, found and released, and never
        /// confused with a free slot. The table is driven directly since the
        /// process hands out id 0 only once.
        #[test]
        fn the_table_keys_a_null_timer_id() {
            let _state = locked();
            let null: libc::timer_t = std::ptr::null_mut();
            let other: libc::timer_t = 1 as libc::timer_t;
            assert_eq!(lookup_armed(null), None, "a null id starts unremembered");
            assert!(try_write_lock(), "the table lock is free");
            remember(other, libc::CLOCK_MONOTONIC);
            remember(null, libc::CLOCK_THREAD_CPUTIME_ID);
            write_unlock();
            // A null id is found by its own entry, not by the free slots
            // after it, and keeps the clock it was remembered with.
            assert_eq!(
                lookup_armed(null).map(|a| a.clockid),
                Some(libc::CLOCK_THREAD_CPUTIME_ID)
            );
            assert_eq!(
                lookup_armed(other).map(|a| a.clockid),
                Some(libc::CLOCK_MONOTONIC)
            );
            assert_eq!(
                lookup_armed(2 as libc::timer_t),
                None,
                "an unknown id is not found"
            );
            assert!(try_write_lock(), "the table lock is free again");
            forget(null);
            write_unlock();
            assert_eq!(lookup_armed(null), None, "a forgotten id is gone");
            assert_eq!(
                lookup_armed(other).map(|a| a.clockid),
                Some(libc::CLOCK_MONOTONIC),
                "the other entry is untouched"
            );
            assert!(try_write_lock(), "the table lock is free again");
            forget(other);
            write_unlock();
        }

        #[test]
        fn a_signal_timer_fires_after_the_scaled_interval() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let timer = SigTimer::new(libc::CLOCK_MONOTONIC);
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(
                    timer.id,
                    0,
                    &its(0, 100_000_000, 0, 50_000_000),
                    std::ptr::null_mut(),
                )
            });
            assert_eq!((rc, errno), (0, 0));
            let elapsed = wait_fires(Duration::from_secs(2)).expect("the scaled timer fires");
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(80)).contains(&elapsed),
                "100 ms virtual fires in about 10 ms real: {elapsed:?}"
            );
            // Overrun is the kernel's count, handed through: a non-negative
            // count (a delayed delivery may have skipped a 5 ms period) with
            // errno untouched.
            let (rc, errno) = errno_of(|| timer_getoverrun_hook(timer.id));
            assert_eq!(errno, 0, "overrun leaves errno alone");
            assert!(rc >= 0, "overrun is a count: {rc}");
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(timer.id, 0, &its(0, 0, 0, 0), std::ptr::null_mut())
            });
            assert_eq!((rc, errno), (0, 0));
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M107 (a timer on a CPU clock is scaled as if it were a wall clock)
        #[test]
        fn other_clocks_are_handed_through_unscaled() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // A thread CPU clock is not a wall clock. The timer is armed for
            // 200 ms of this thread's CPU time; after ~60 ms of spinning the
            // kernel still reports about 140 ms left. Under a hook that scaled
            // CPU timers too it would have been armed for 20 ms and already
            // have fired, so the read-back would be zero.
            let id = SigTimer::silent(libc::CLOCK_THREAD_CPUTIME_ID);
            let mut old = its(0, 0, 0, 0);
            let (rc, errno) =
                errno_of(|| timer_settime_hook(id, 0, &its(0, 200_000_000, 0, 0), &mut old));
            assert_eq!((rc, errno), (0, 0), "a CPU-clock timer is armed");
            let started = Instant::now();
            while started.elapsed() < Duration::from_millis(60) {
                std::hint::spin_loop();
            }
            let mut curr = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            let remaining = ts_ns(&curr.it_value);
            assert!(
                (50_000_000..=200_000_000).contains(&remaining),
                "a CPU-clock timer is not scaled: {remaining}ns"
            );
            // The disarm reports the previous CPU timer through old unchanged
            // (not converted) and a read-back afterwards is zero.
            let mut old = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_settime_hook(id, 0, &its(0, 0, 0, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            assert!(
                (50_000_000..=200_000_000).contains(&ts_ns(&old.it_value)),
                "the previous CPU timer is reported as it was: {}ns",
                ts_ns(&old.it_value)
            );
            let mut curr = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(ts_ns(&curr.it_value), 0, "a disarmed CPU timer reads zero");
            forget_silent(id);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M104 (an itimerspec the kernel refuses is normalised instead of handed through)
        #[test]
        fn refused_values_and_unknown_ids_are_the_kernel_s() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let id = SigTimer::silent(libc::CLOCK_MONOTONIC);
            let sentinel = its(3, 7, 5, 11);
            let bad = [
                its(0, 1_000_000_000, 0, 0),
                its(0, -1, 0, 0),
                its(-1, 0, 0, 0),
                its(1, 0, 0, 1_000_000_000),
            ];
            for new in bad {
                let mut old = sentinel;
                let (rc, errno) = errno_of(|| timer_settime_hook(id, 0, &new, &mut old));
                assert_eq!(
                    (rc, errno),
                    (-1, libc::EINVAL),
                    "a bad itimerspec is refused"
                );
                assert_eq!(ts_ns(&old.it_value), 3_000_000_007, "old is left alone");
                assert_eq!(ts_ns(&old.it_interval), 5_000_000_011);
            }
            // A null new is EINVAL for POSIX timers (no read-back form).
            let mut old = sentinel;
            let (rc, errno) = errno_of(|| timer_settime_hook(id, 0, std::ptr::null(), &mut old));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            // A timer id the kernel never handed out: a pointer into a static
            // the kernel cannot have in its table.
            static BOGUS: u8 = 0;
            let bogus: libc::timer_t = &BOGUS as *const u8 as *mut std::ffi::c_void;
            let (rc, errno) = errno_of(|| timer_settime_hook(bogus, 0, &its(1, 0, 0, 0), &mut old));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            let (rc, errno) = errno_of(|| timer_gettime_hook(bogus, &mut old));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            let (rc, errno) = errno_of(|| timer_getoverrun_hook(bogus));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            static BAD_OLD: u8 = 0;
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(
                    id,
                    0,
                    &its(1, 0, 0, 0),
                    &BAD_OLD as *const u8 as *mut libc::itimerspec,
                )
            });
            assert_eq!(
                (rc, errno),
                (-1, libc::EFAULT),
                "a bad old pointer is EFAULT"
            );
            forget_silent(id);
            let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut old));
            assert_eq!((rc, errno), (-1, libc::EINVAL), "a deleted id is unknown");
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn factor_one_round_trips() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let id = SigTimer::silent(libc::CLOCK_MONOTONIC);
            let mut old = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| {
                timer_settime_hook(id, 0, &its(1, 500_000_000, 0, 500_000_000), &mut old)
            });
            assert_eq!((rc, errno), (0, 0));
            let mut curr = its(0, 0, 0, 0);
            let (rc, errno) = errno_of(|| timer_gettime_hook(id, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert!(
                (1_000_000_000..=1_500_000_000).contains(&ts_ns(&curr.it_value)),
                "factor 1 keeps the remaining time"
            );
            assert_eq!(ts_ns(&curr.it_interval), 500_000_000);
            forget_silent(id);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::lookup;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn lookup(_name: &str) -> Option<u64> {
    None
}
