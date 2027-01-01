//! Semaphore deadline hook bodies (Linux x86_64): `sem_timedwait` and
//! `sem_clockwait`, scaled by the one speed state the read group in
//! [`super::speed_clock`] owns (K5, S4 slice C3). The condition-variable
//! family (`pthread_cond_timedwait` and its clock variant, the timed lock and
//! barrier waits) runs a longer internal sequence than a semaphore and is not
//! hooked: it stays unscaled.
//!
//! glibc's semaphore has no syscall of its own to call through: the entry
//! takes a lock-free fast path (decrement the value when it is positive) and
//! otherwise registers as a waiter and parks in `futex`, all through
//! internal symbols a GOT hook cannot chain back to. These bodies therefore
//! reimplement the protocol on the caller's `sem_t` the way glibc 2.36 does,
//! so a `sem_post` from glibc wakes a waiter parked here and vice versa: the
//! first eight bytes of `sem_t` are the value and the waiter count packed as
//! two 32-bit halves, and the word at offset 8 is the futex private flag.
//!
//! The caller's absolute deadline is in virtual time; it is mapped back to the
//! clock's real time through the read group's anchor (`real_deadline_ns`) and
//! handed to `FUTEX_WAIT_BITSET` with the matching clock flag — `sem_timedwait`
//! is `CLOCK_REALTIME`, `sem_clockwait` takes `CLOCK_REALTIME` or
//! `CLOCK_MONOTONIC` and answers `EINVAL` for any other clock, as glibc does.
//! A `tv_nsec` out of range (negative or a second or more — the glibc entry
//! compares the field unsigned) is `EINVAL` before anything else, as at the
//! glibc entry; a negative `tv_sec` is not refused there and is not refused
//! here — with a positive value the fast path succeeds, with a zero value the
//! deadline has passed and the wait answers `ETIMEDOUT` at once, before the
//! kernel (which would refuse the negative timespec). The deadline is
//! const and nothing is written back. Interruption answers `EINTR` (glibc does
//! not retry), expiry `ETIMEDOUT`.
//!
//! The futex wait takes its bitset as the sixth syscall argument: `libc::syscall`
//! is variadic and the C wrapper reads that argument from the stack whatever the
//! caller passed, so `uaddr2` (ignored by the wait) gets its own `null` slot —
//! without it the kernel would read the bitset from an uninitialised stack word.
//!
//! The bodies touch the caller's semaphore with 64-bit atomics and the raw
//! `futex` syscall only — no allocation, no lock, no libc entry. glibc's
//! wrappers are cancellation points (the slow path parks cancellable); the
//! raw futex wait is not, so a thread cancelled while parked here is
//! cancelled when the wait returns, as with the other speed bodies.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use super::super::speed_poll::finish;
    use speed_clock::NANOS;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// `FUTEX_WAIT_BITSET`: wait until `*uaddr == val` no longer holds or the
    /// absolute deadline passes; the libc crate only pins these for Android.
    const FUTEX_WAIT_BITSET: libc::c_int = 9;
    /// Take the deadline on `CLOCK_REALTIME` instead of `CLOCK_MONOTONIC`.
    const FUTEX_CLOCK_REALTIME: libc::c_int = 256;
    /// The futex is process-private; the semaphore stores this flag at offset 8.
    const FUTEX_PRIVATE_FLAG: libc::c_int = 128;
    /// Wake on any bit of the waiter's bitset.
    const FUTEX_BITSET_MATCH_ANY: libc::c_int = -1;

    /// Resolve one S4-C3 hook body name to its entry address, or `None`.
    ///
    /// mutate: M110 (the semaphore body names are swapped)
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-sem-timedwait" => Some(sem_timedwait_hook as *const () as usize as u64),
            "scale-sem-clockwait" => Some(sem_clockwait_hook as *const () as usize as u64),
            _ => None,
        }
    }

    /// A `timespec` in nanoseconds, or `None` when its `tv_nsec` is out of
    /// range (negative or a second or more: the glibc entry compares the
    /// field unsigned); saturating. A negative `tv_sec` reads as it stands —
    /// the deadline has then passed.
    fn deadline_ns(ts: &libc::timespec) -> Option<i64> {
        // mutate: M117 (a negative tv_nsec is let through)
        if ts.tv_nsec < 0 || ts.tv_nsec >= NANOS {
            return None;
        }
        Some(ts.tv_sec.saturating_mul(NANOS).saturating_add(ts.tv_nsec))
    }

    /// The real deadline a virtual one becomes on `clockid`, split back into a
    /// `timespec`; the read group maps it through its anchor (factor 1 keeps it).
    fn real_deadline(clockid: libc::clockid_t, deadline_ns: i64) -> libc::timespec {
        let (sec, nsec) =
            speed_clock::split_ns(speed_clock::real_deadline_ns(clockid, deadline_ns));
        libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        }
    }

    /// The semaphore's value and waiter count as one 64-bit word (the value in
    /// the low half, the waiters in the high half): the layout glibc's atomics
    /// operate on, 8-byte aligned through the `sem_t` union.
    fn word(sem: *mut libc::sem_t) -> *const AtomicU64 {
        sem.cast::<AtomicU64>()
    }

    /// The futex flag glibc keeps at offset 8: 0 for a process-private
    /// semaphore, `FUTEX_PRIVATE_FLAG` for a shared one (the flag is XORed into
    /// the operation).
    fn private_flag(sem: *mut libc::sem_t) -> libc::c_int {
        // SAFETY: a valid `sem_t` is 32 bytes; offset 8 is inside it.
        unsafe { *(sem.cast::<libc::c_int>().add(2)) }
    }

    /// Take the semaphore if its value is positive: decrement the value,
    /// leaving the waiter count alone. Returns the word read, so the slow
    /// path can start from it.
    fn try_acquire(word: *const AtomicU64) -> Result<(), u64> {
        // SAFETY: the caller's semaphore, aligned as the layout requires.
        let current = unsafe { (*word).load(Ordering::SeqCst) };
        if current as u32 == 0 {
            return Err(current);
        }
        // SAFETY: as above; a 64-bit compare-and-swap, lock-free on this target.
        match unsafe {
            (*word).compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
        } {
            Ok(_) => Ok(()),
            Err(actual) => Err(actual),
        }
    }

    /// Wait for the semaphore with an absolute deadline on `clockid`, the
    /// protocol glibc's slow path runs: register as a waiter, then loop —
    /// take the value if it turned positive (undoing the registration in the
    /// same compare-and-swap), otherwise park in `futex` until woken,
    /// interrupted or expired. The operation carries the semaphore's own
    /// private flag, so glibc's `sem_post` wakes this waiter.
    fn wait_deadline(
        sem: *mut libc::sem_t,
        clockid: libc::clockid_t,
        deadline_ns: i64,
    ) -> libc::c_int {
        let word = word(sem);
        let deadline = real_deadline(clockid, deadline_ns);
        let op = FUTEX_WAIT_BITSET
            | if clockid == libc::CLOCK_REALTIME {
                FUTEX_CLOCK_REALTIME
            } else {
                0
            }
            // mutate: M111 (the futex ignores the semaphore's private flag and always waits process-privately)
            | (FUTEX_PRIVATE_FLAG ^ private_flag(sem));
        // Register as a waiter: the high half of the word counts us.
        // SAFETY: the caller's semaphore; a 64-bit fetch-and-add.
        let mut seen = unsafe { (*word).fetch_add(1 << 32, Ordering::SeqCst) };
        loop {
            if seen as u32 != 0 {
                // Take the value and undo the registration in one step.
                // SAFETY: as above.
                match unsafe {
                    (*word).compare_exchange(
                        seen,
                        seen.wrapping_sub(1 << 32).wrapping_sub(1),
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                } {
                    Ok(_) => return 0,
                    Err(actual) => {
                        seen = actual;
                        continue;
                    }
                }
            }
            // Park until the value word changes, the deadline passes or a
            // signal lands. The kernel checks the low 32 bits against 0 and
            // takes the bitset from the sixth argument. `libc::syscall` is
            // variadic: the C wrapper reads that argument from the stack
            // whatever the caller passed, so `uaddr2` (ignored by this
            // operation) gets its own `null` slot and the bitset lands in
            // the right one — without it the kernel would read the bitset
            // from an uninitialised stack word.
            // SAFETY: the semaphore and the deadline are the caller's and a
            // local; the raw syscall answers EFAULT instead of faulting.
            let rc = unsafe {
                // mutate: M116 (the bitset is passed in the uaddr2 slot and zero reaches the kernel)
                libc::syscall(
                    libc::SYS_futex,
                    sem,
                    op,
                    0,
                    &deadline as *const libc::timespec,
                    std::ptr::null::<libc::c_int>(),
                    FUTEX_BITSET_MATCH_ANY,
                )
            };
            if rc == 0 {
                // Woken (or the value changed under us): reload and retry.
                // SAFETY: as above.
                seen = unsafe { (*word).load(Ordering::SeqCst) };
                continue;
            }
            let errno = speed_clock::current_errno();
            if errno == libc::EAGAIN {
                // The value changed between our load and the syscall.
                // SAFETY: as above.
                seen = unsafe { (*word).load(Ordering::SeqCst) };
                continue;
            }
            // Expiry or interruption: undo the registration and report.
            // SAFETY: as above.
            unsafe { (*word).fetch_sub(1 << 32, Ordering::SeqCst) };
            // mutate: M112 (the waiter registration is left behind on the expiry exit)
            return -1;
        }
    }

    /// The shared entry of the two bodies: validate the deadline like the
    /// glibc entry, take the fast path, then wait on the clock given.
    fn sem_wait_hook(
        sem: *mut libc::sem_t,
        clockid: libc::clockid_t,
        abs_timeout: *const libc::timespec,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the caller's non-null pointer; a bad one faults here rather
        // than answering EFAULT (the speed-family convention).
        let requested = unsafe { *abs_timeout };
        let Some(deadline_ns) = deadline_ns(&requested) else {
            speed_clock::set_errno(libc::EINVAL);
            return -1;
        };
        if try_acquire(word(sem)).is_ok() {
            return finish(0, saved);
        }
        // A negative tv_sec is not refused, but the deadline has then passed:
        // glibc answers ETIMEDOUT before touching the kernel, which would
        // refuse the negative timespec — and so does the body, at every
        // factor (at factor 1 the mapping leaves the deadline as it is).
        if requested.tv_sec < 0 {
            speed_clock::set_errno(libc::ETIMEDOUT);
            return finish(-1, saved);
        }
        // mutate: M114 (the virtual deadline is handed to the kernel unmapped)
        let rc = wait_deadline(sem, clockid, deadline_ns);
        finish(i64::from(rc), saved)
    }

    /// `int sem_timedwait(sem_t *, const struct timespec *)`: the deadline is
    /// on `CLOCK_REALTIME`; the body reimplements glibc's protocol with the
    /// deadline mapped to the real clock.
    pub(crate) extern "C" fn sem_timedwait_hook(
        sem: *mut libc::sem_t,
        abs_timeout: *const libc::timespec,
    ) -> libc::c_int {
        sem_wait_hook(sem, libc::CLOCK_REALTIME, abs_timeout)
    }

    /// `int sem_clockwait(sem_t *, clockid_t, const struct timespec *)`: as
    /// `sem_timedwait` on `CLOCK_REALTIME` or `CLOCK_MONOTONIC`; any other
    /// clock is `EINVAL`, as glibc answers.
    pub(crate) extern "C" fn sem_clockwait_hook(
        sem: *mut libc::sem_t,
        clockid: libc::clockid_t,
        abs_timeout: *const libc::timespec,
    ) -> libc::c_int {
        // mutate: M115 (a foreign clock is waited on as if it were the realtime clock)
        if !(clockid == libc::CLOCK_REALTIME || clockid == libc::CLOCK_MONOTONIC) {
            speed_clock::set_errno(libc::EINVAL);
            return -1;
        }
        sem_wait_hook(sem, clockid, abs_timeout)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::speed_poll::{arm_sigusr1, disarm_sigusr1, spawn_killer};
        use std::sync::atomic::Ordering as Rel;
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

        /// A semaphore with its value at `value`, destroyed on drop.
        struct Sem(libc::sem_t);

        impl Sem {
            fn new(pshared: libc::c_int, value: libc::c_uint) -> Self {
                let mut sem: libc::sem_t = unsafe { std::mem::zeroed() };
                let rc = unsafe { libc::sem_init(&mut sem, pshared, value) };
                assert_eq!(rc, 0, "sem_init");
                Self(sem)
            }
            fn ptr(&mut self) -> *mut libc::sem_t {
                &mut self.0
            }
            fn value(&mut self) -> libc::c_int {
                let mut out: libc::c_int = 0;
                unsafe { libc::sem_getvalue(&mut self.0, &mut out) };
                out
            }
            /// The waiter count glibc keeps in the high half of the first word.
            fn waiters(&self) -> u32 {
                let word = word(&self.0 as *const libc::sem_t as *mut libc::sem_t);
                // SAFETY: the semaphore is alive and aligned.
                (unsafe { (*word).load(Ordering::SeqCst) } >> 32) as u32
            }
        }

        impl Drop for Sem {
            fn drop(&mut self) {
                unsafe { libc::sem_destroy(&mut self.0) };
            }
        }

        /// A rescue for the timeout tests: a thread that posts the semaphore
        /// after half a second, so a wait that never ends on its own (a body
        /// that hands the kernel a deadline far in the future) fails the
        /// assertion on its return value instead of hanging the test. The
        /// returned handle is joined once the wait has returned.
        fn rescue_poster(raw: usize) -> std::thread::JoinHandle<()> {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(500));
                // SAFETY: the address names a semaphore that outlives the join.
                unsafe { libc::sem_post(raw as *mut libc::sem_t) };
            })
        }

        /// A virtual deadline `ns` of virtual time out on `clockid`, read
        /// through the read group's mapping (what the hooked target sees).
        fn deadline_out(clockid: libc::clockid_t, ns: i64) -> libc::timespec {
            let now = speed_clock::virtual_now_on(clockid).expect("virtual now");
            let (sec, nsec) = speed_clock::split_ns(now + ns);
            libc::timespec {
                tv_sec: sec,
                tv_nsec: nsec,
            }
        }

        /// mutate: M110 (the semaphore body names are swapped)
        #[test]
        fn the_bodies_resolve_by_name_and_through_the_chain() {
            let timedwait = sem_timedwait_hook as *const () as usize as u64;
            let clockwait = sem_clockwait_hook as *const () as usize as u64;
            assert_eq!(lookup("scale-sem-timedwait"), Some(timedwait));
            assert_eq!(lookup("scale-sem-clockwait"), Some(clockwait));
            assert_eq!(
                lookup("scale-timer-create"),
                None,
                "the timer group is not answered here"
            );
            assert_eq!(speed_clock::lookup("scale-sem-timedwait"), Some(timedwait));
            assert_eq!(speed_clock::lookup("scale-sem-clockwait"), Some(clockwait));
            assert_eq!(speed_clock::lookup("scale-sem-foo"), None);
        }

        /// mutate: M114 (the virtual deadline is handed to the kernel unmapped)
        /// mutate: M115 (a foreign clock is waited on as if it were the realtime clock)
        #[test]
        fn a_zero_semaphore_times_out_after_the_scaled_deadline() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // 100 ms of virtual time out: the wait lasts about 10 ms of real
            // time. Each wait gets its own semaphore and a rescue poster.
            let mut sems = [Sem::new(0, 0), Sem::new(0, 0), Sem::new(0, 0)];
            let waits = [
                (libc::CLOCK_REALTIME, true),
                (libc::CLOCK_MONOTONIC, true),
                (libc::CLOCK_REALTIME, false),
            ];
            for (sem, (clockid, clockwait)) in sems.iter_mut().zip(waits) {
                let rescue = rescue_poster(sem.ptr() as usize);
                let abs = deadline_out(clockid, 100_000_000);
                let before = (abs.tv_sec, abs.tv_nsec);
                let started = Instant::now();
                let (rc, errno) = errno_of(|| {
                    if clockwait {
                        sem_clockwait_hook(sem.ptr(), clockid, &abs)
                    } else {
                        sem_timedwait_hook(sem.ptr(), &abs)
                    }
                });
                let elapsed = started.elapsed();
                rescue.join().expect("rescue");
                assert_eq!(
                    (rc, errno),
                    (-1, libc::ETIMEDOUT),
                    "a zero semaphore times out (clock {clockid}, clockwait={clockwait})"
                );
                assert!(
                    (Duration::from_millis(5)..Duration::from_millis(80)).contains(&elapsed),
                    "clock {clockid}: 100 ms virtual is about 10 ms real: {elapsed:?}"
                );
                assert_eq!((abs.tv_sec, abs.tv_nsec), before, "the deadline is const");
                assert_eq!(sem.waiters(), 0, "the waiter registration is undone");
            }
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn a_positive_semaphore_is_taken_on_the_fast_path() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let mut sem = Sem::new(0, 3);
            // A deadline in the past does not matter for a positive value:
            // glibc takes it before looking at the clock (the slow path would
            // take it the same way, so this pins the contract, not the
            // branch).
            let past = libc::timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
            let (rc, errno) = errno_of(|| sem_timedwait_hook(sem.ptr(), &past));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "a positive semaphore is taken regardless of the deadline"
            );
            assert_eq!(sem.value(), 2);
            assert_eq!(sem.waiters(), 0, "the fast path registers no waiter");
            // A successful call leaves the caller's errno as it was. glibc's
            // entry never touches errno on the way to success; the body gets
            // the same observable behaviour by saving at entry and restoring
            // through `finish` (its raw `syscall` can write errno). The preset
            // pins that the body hands `finish` the saved value, not a zero.
            speed_clock::set_errno(libc::EAGAIN);
            let rc = sem_timedwait_hook(sem.ptr(), &past);
            assert_eq!(
                (rc, speed_clock::current_errno()),
                (0, libc::EAGAIN),
                "a success does not disturb the caller's errno"
            );
            assert_eq!(sem.value(), 1);
            let abs = deadline_out(libc::CLOCK_REALTIME, 0);
            let (rc, errno) =
                errno_of(|| sem_clockwait_hook(sem.ptr(), libc::CLOCK_MONOTONIC, &abs));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(sem.value(), 0);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The reimplementation interoperates with glibc: a `sem_post` from
        /// another thread wakes a waiter parked here, on a private and on a
        /// shared semaphore alike, and the registration is undone.
        #[test]
        fn a_glibc_post_wakes_a_parked_waiter() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            for pshared in [0, 1] {
                let mut sem = Sem::new(pshared, 0);
                let started = Instant::now();
                // The semaphore lives on this thread's stack and outlives the
                // poster (joined below); its address crosses the thread
                // boundary as a plain integer.
                let raw = sem.ptr() as usize;
                let poster = std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(30));
                    // SAFETY: the address is the live semaphore named above.
                    unsafe { libc::sem_post(raw as *mut libc::sem_t) }
                });
                let abs = deadline_out(libc::CLOCK_REALTIME, 10_000_000_000);
                // errno is preset so the success path has to give it back.
                speed_clock::set_errno(libc::EAGAIN);
                let rc = sem_timedwait_hook(sem.ptr(), &abs);
                let errno = speed_clock::current_errno();
                poster.join().expect("poster");
                let elapsed = started.elapsed();
                assert_eq!(
                    (rc, errno),
                    (0, libc::EAGAIN),
                    "woken by glibc's sem_post, errno kept (pshared={pshared})"
                );
                assert!(
                    (Duration::from_millis(20)..Duration::from_millis(400)).contains(&elapsed),
                    "the post arrives after about 30 ms: {elapsed:?}"
                );
                assert_eq!(sem.value(), 0);
                assert_eq!(
                    sem.waiters(),
                    0,
                    "no registration is left behind (pshared={pshared})"
                );
            }
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A signal interrupts the wait: glibc answers `EINTR` without
        /// retrying, and so does the body.
        #[test]
        fn an_interrupted_wait_answers_eintr() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let mut sem = Sem::new(0, 0);
            let previous = arm_sigusr1();
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (killer, _sent) =
                spawn_killer(parked_thread, done.clone(), Duration::from_millis(10));
            let abs = deadline_out(libc::CLOCK_REALTIME, 10_000_000_000);
            let (rc, errno) = errno_of(|| sem_timedwait_hook(sem.ptr(), &abs));
            done.store(true, Rel::Relaxed);
            killer.join().expect("killer");
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "the signal interrupts the wait"
            );
            assert_eq!(
                sem.waiters(),
                0,
                "the registration is undone on interruption"
            );
            disarm_sigusr1(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M115 (a foreign clock is waited on as if it were the realtime clock)
        #[test]
        fn refusals_match_glibc() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let mut positive = Sem::new(0, 1);
            let mut zero = Sem::new(0, 0);
            // A tv_nsec of a second or more is refused before anything else,
            // even on a positive semaphore.
            let bad = libc::timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            };
            let (rc, errno) = errno_of(|| sem_timedwait_hook(positive.ptr(), &bad));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            let (rc, errno) =
                errno_of(|| sem_clockwait_hook(positive.ptr(), libc::CLOCK_REALTIME, &bad));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            assert_eq!(positive.value(), 1, "a refused call takes nothing");
            // A negative tv_nsec is refused the same way: glibc compares the
            // field unsigned, so it is EINVAL before anything else, the
            // positive semaphore stays untouched and no waiter is registered.
            let negative = libc::timespec {
                tv_sec: 0,
                tv_nsec: -1,
            };
            let (rc, errno) = errno_of(|| sem_timedwait_hook(positive.ptr(), &negative));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            assert_eq!(positive.value(), 1, "a negative tv_nsec takes nothing");
            let (rc, errno) = errno_of(|| sem_timedwait_hook(zero.ptr(), &negative));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            assert_eq!(zero.waiters(), 0);
            // Only the two wall clocks are clockwait clocks. Each refused
            // wait gets a rescue poster: a body that waited on a foreign
            // clock would read the realtime deadline as monotonic time and
            // park for ages — the rescue turns that into a failed assertion.
            for clockid in [
                libc::CLOCK_THREAD_CPUTIME_ID,
                libc::CLOCK_PROCESS_CPUTIME_ID,
                99,
            ] {
                let mut foreign = Sem::new(0, 0);
                let rescue = rescue_poster(foreign.ptr() as usize);
                let abs = deadline_out(libc::CLOCK_REALTIME, 100_000_000);
                let (rc, errno) = errno_of(|| sem_clockwait_hook(foreign.ptr(), clockid, &abs));
                rescue.join().expect("rescue");
                assert_eq!(
                    (rc, errno),
                    (-1, libc::EINVAL),
                    "clock {clockid} is refused"
                );
            }
            // A negative tv_sec is not refused: with a zero value the
            // deadline is in the past and the wait expires at once.
            let past = libc::timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
            let (rc, errno) = errno_of(|| sem_timedwait_hook(zero.ptr(), &past));
            assert_eq!((rc, errno), (-1, libc::ETIMEDOUT));
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M114 (the virtual deadline is handed to the kernel unmapped)
        #[test]
        fn factor_one_waits_the_full_deadline() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let mut sem = Sem::new(0, 0);
            let rescue = rescue_poster(sem.ptr() as usize);
            let abs = deadline_out(libc::CLOCK_REALTIME, 100_000_000);
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sem_timedwait_hook(sem.ptr(), &abs));
            let elapsed = started.elapsed();
            rescue.join().expect("rescue");
            assert_eq!((rc, errno), (-1, libc::ETIMEDOUT));
            assert!(
                (Duration::from_millis(50)..Duration::from_millis(400)).contains(&elapsed),
                "factor 1 keeps the 100 ms deadline: {elapsed:?}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A negative `tv_sec` on a zero semaphore has passed at every factor:
        /// glibc answers ETIMEDOUT without the kernel (which refuses the
        /// negative timespec), and the body does the same — at factor 1 the
        /// mapping leaves the deadline alone, so only the short-circuit keeps
        /// the answer ETIMEDOUT instead of EINVAL. Nothing is registered.
        ///
        /// mutate: M118 (a negative tv_sec reaches the kernel at factor one)
        #[test]
        fn a_negative_deadline_is_etimedout_at_factor_one() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let mut sem = Sem::new(0, 0);
            let rescue = rescue_poster(sem.ptr() as usize);
            let past = libc::timespec {
                tv_sec: -1,
                tv_nsec: 500_000_000,
            };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sem_timedwait_hook(sem.ptr(), &past));
            let elapsed = started.elapsed();
            rescue.join().expect("rescue");
            assert_eq!((rc, errno), (-1, libc::ETIMEDOUT));
            assert!(
                elapsed < Duration::from_millis(400),
                "a past deadline does not wait: {elapsed:?}"
            );
            assert_eq!(sem.waiters(), 0, "nothing is registered");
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
