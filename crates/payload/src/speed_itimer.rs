//! Remaining wait-family hook bodies (Linux x86_64): the real-time interval
//! timers `alarm`, `setitimer` and `getitimer`, and the signal wait
//! `sigtimedwait`, scaled by the one speed state the read group in
//! [`super::speed_clock`] owns (K5, S4 slice C1).
//!
//! `setitimer`, `getitimer` and `alarm` all drive the kernel's ITIMER_REAL
//! timer — the one wall-clock timer of the three: its `it_value` and
//! `it_interval` are both durations in virtual time, scaled on the way in
//! (`d / factor`, truncated to microseconds like every timeval) and the
//! remaining time and interval the kernel reports back are converted to
//! virtual units (real × factor). ITIMER_VIRTUAL and ITIMER_PROF count CPU
//! time, not wall time, and are handed through untouched. A negative field or
//! a `tv_usec` of a second or more is refused by the kernel with `EINVAL`;
//! the body hands the original through, so the kernel answers and leaves
//! `old` alone. `alarm` sets the same ITIMER_REAL timer through the raw
//! `setitimer` syscall (the `alarm` syscall has whole-second granularity and
//! cannot express a scaled second) and returns the virtual seconds left on
//! the previous alarm the way the kernel's own alarm rounds: to the nearest
//! second with a half second counting up, and a sub-second remainder with no
//! whole second left counts as one. A null `new` `setitimer` disables the
//! timer on Linux (a zero `new` by another name) and reports the previous one
//! through `old`, so its `old` is converted as well.
//!
//! `sigtimedwait` takes a `const timespec` like `ppoll`: null is the infinite
//! wait, a field the kernel refuses is handed through as it came, and the
//! timeout is scaled with no write-back. The sigmask is handed with the
//! kernel's eight-byte sigset size, as glibc does.
//!
//! The bodies call the raw syscalls (`SYS_setitimer`, `SYS_getitimer`,
//! `SYS_rt_sigtimedwait`), never a libc entry the host might redirect back
//! into them, and allocate nothing. glibc's `sigtimedwait` wrapper is a
//! cancellation point (the `alarm`, `setitimer` and `getitimer` wrappers are
//! bare syscalls, as these bodies are); the raw syscalls are not. After a
//! signal is returned the body applies the same `siginfo.si_code` fix-up as
//! glibc: `SI_TKILL` becomes `SI_USER`.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use super::super::speed_poll::{
        finish, ns_to_timeval, scaled_timeout_ns, scaled_timespec, timeval_ns,
        virtual_remaining_ns, KERNEL_SIGSET_BYTES,
    };
    use speed_clock::NANOS;

    /// Resolve one S4-C1 hook body name to its entry address, or `None` for a
    /// name the POSIX timer group does not answer either.
    ///
    /// mutate: M80 (the itimer body names are swapped)
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-alarm" => Some(alarm_hook as *const () as usize as u64),
            "scale-setitimer" => Some(setitimer_hook as *const () as usize as u64),
            "scale-getitimer" => Some(getitimer_hook as *const () as usize as u64),
            "scale-sigtimedwait" => Some(sigtimedwait_hook as *const () as usize as u64),
            other => super::super::speed_posixtimer::lookup(other),
        }
    }

    /// A zero `timeval` literal (the hook bodies cannot call `mem::zeroed`).
    fn zero_timeval() -> libc::timeval {
        libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        }
    }

    /// An `itimerval`'s two durations in nanoseconds when the kernel would
    /// accept them (each timeval with non-negative fields and a `tv_usec`
    /// below a second), else `None`; saturating on the way.
    fn itimerval_ns(iv: &libc::itimerval) -> Option<(i64, i64)> {
        fn one(tv: &libc::timeval) -> Option<i64> {
            if tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1_000_000 {
                return None;
            }
            Some(
                tv.tv_sec
                    .saturating_mul(NANOS)
                    .saturating_add(tv.tv_usec.saturating_mul(1_000)),
            )
        }
        Some((one(&iv.it_value)?, one(&iv.it_interval)?))
    }

    /// An `itimerval` scaled on the way in: the first expiration and the
    /// interval both become `d / factor` of real time, in microseconds.
    fn scaled_itimerval(value_ns: i64, interval_ns: i64, factor: f64) -> libc::itimerval {
        libc::itimerval {
            it_interval: ns_to_timeval(scaled_timeout_ns(interval_ns, factor)),
            it_value: ns_to_timeval(scaled_timeout_ns(value_ns, factor)),
        }
    }

    /// Write a kernel-reported real `itimerval` back in virtual units: the
    /// remaining time and the interval both real × factor.
    fn virtualize_itimerval(iv: &mut libc::itimerval, factor: f64) {
        iv.it_value = ns_to_timeval(virtual_remaining_ns(timeval_ns(&iv.it_value), factor));
        iv.it_interval = ns_to_timeval(virtual_remaining_ns(timeval_ns(&iv.it_interval), factor));
    }

    /// `int setitimer(int, const struct itimerval *, struct itimerval *)`:
    /// ITIMER_REAL's `it_value` and `it_interval` are scaled on the way in and
    /// the `old` the kernel reports is converted to virtual units; a timer
    /// value the kernel refuses is handed through untouched. The CPU-time
    /// timers (ITIMER_VIRTUAL / ITIMER_PROF) are handed through as they are.
    pub(crate) extern "C" fn setitimer_hook(
        which: libc::c_int,
        new: *const libc::itimerval,
        old: *mut libc::itimerval,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // mutate: M88 (a CPU-time timer is scaled as if it were the real-time one)
        if which != libc::ITIMER_REAL {
            // SAFETY: the pointers are the caller's; the raw syscall answers
            // EFAULT or EINVAL instead of faulting.
            let rc = unsafe { libc::syscall(libc::SYS_setitimer, which, new, old) };
            return finish(rc, saved);
        }
        let factor = speed_clock::current_factor();
        let scaled = if new.is_null() {
            // A null `new` disables the timer on Linux; the `old` it reports is converted below.
            None
        } else {
            // SAFETY: the caller's non-null pointer; a bad one faults here
            // rather than answering EFAULT (the speed-family convention).
            let requested = unsafe { *new };
            // mutate: M89 (an itimerval the kernel refuses is normalised instead of handed through)
            itimerval_ns(&requested).map(|(value_ns, interval_ns)| {
                // mutate: M81 (the new real timer is armed unscaled)
                scaled_itimerval(value_ns, interval_ns, factor)
            })
        };
        let effective: *const libc::itimerval = match &scaled {
            Some(iv) => iv as *const libc::itimerval,
            None => new,
        };
        // SAFETY: the pointer is the caller's `new`, a null `new`, or the
        // local scaled copy; the raw syscall answers EFAULT or EINVAL.
        let rc = unsafe { libc::syscall(libc::SYS_setitimer, which, effective, old) };
        if rc >= 0 && !old.is_null() {
            // SAFETY: on success the kernel wrote `old` through this pointer.
            // mutate: M82 (the previous timer the kernel reported is left in real units)
            virtualize_itimerval(unsafe { &mut *old }, factor);
        }
        finish(rc, saved)
    }

    /// `int getitimer(int, struct itimerval *)`: ITIMER_REAL's remaining time
    /// and interval are converted from real to virtual units; the CPU-time
    /// timers and a refused `which` pass through.
    pub(crate) extern "C" fn getitimer_hook(
        which: libc::c_int,
        curr: *mut libc::itimerval,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // SAFETY: the pointer is the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_getitimer, which, curr) };
        // mutate: M85 (the remaining time is left in real units)
        if rc >= 0 && which == libc::ITIMER_REAL && !curr.is_null() {
            let factor = speed_clock::current_factor();
            // SAFETY: on success the kernel wrote `curr` through this pointer.
            virtualize_itimerval(unsafe { &mut *curr }, factor);
        }
        finish(rc, saved)
    }

    /// `unsigned int alarm(unsigned int)`: arms the kernel's ITIMER_REAL timer
    /// through `setitimer` for `seconds / factor` of real time and returns the
    /// virtual seconds left on the previous alarm, rounded the way the kernel's
    /// own alarm rounds.
    pub(crate) extern "C" fn alarm_hook(seconds: libc::c_uint) -> libc::c_uint {
        let saved = speed_clock::current_errno();
        let factor = speed_clock::current_factor();
        let new = if seconds == 0 {
            libc::itimerval {
                it_interval: zero_timeval(),
                it_value: zero_timeval(),
            }
        } else {
            // `seconds` is an unsigned 32-bit count: × 1e9 still fits i64.
            let requested_ns = i64::from(seconds).saturating_mul(NANOS);
            libc::itimerval {
                it_interval: zero_timeval(),
                // mutate: M84 (the new alarm is armed in real seconds instead of scaled)
                it_value: ns_to_timeval(scaled_timeout_ns(requested_ns, factor)),
            }
        };
        let mut old = libc::itimerval {
            it_interval: zero_timeval(),
            it_value: zero_timeval(),
        };
        // SAFETY: both pointers name locals of this call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_setitimer,
                libc::ITIMER_REAL,
                &new as *const libc::itimerval,
                &mut old as *mut libc::itimerval,
            )
        };
        if rc < 0 {
            // A refused alarm reports no previous alarm; the syscall's errno
            // stays for the caller.
            return 0;
        }
        speed_clock::set_errno(saved);
        if old.it_value.tv_sec == 0 && old.it_value.tv_usec == 0 {
            return 0;
        }
        // mutate: M83 (the previous alarm is reported in real seconds)
        let remaining = virtual_remaining_ns(timeval_ns(&old.it_value), factor);
        let sec = remaining / NANOS;
        let nsec = remaining % NANOS;
        // mutate: M92 (the kernel's sub-second bump is dropped and the seconds are floored)
        let bump = (sec == 0 && nsec > 0) || nsec >= 500_000_000;
        // mutate: M91 (the previous alarm is rounded up to the next second instead of like the kernel)
        let secs = if bump { sec + 1 } else { sec };
        secs as libc::c_uint
    }

    /// `int sigtimedwait(const sigset_t *, siginfo_t *, const struct timespec *)`:
    /// the timeout is scaled like `ppoll`'s (const, no write-back; null is the
    /// infinite wait; a timespec the kernel refuses is handed through) and the
    /// sigmask with the kernel's sigset size. Success is the signal number;
    /// `EAGAIN` on expiry, `EINTR` on interruption.
    pub(crate) extern "C" fn sigtimedwait_hook(
        set: *const libc::sigset_t,
        info: *mut libc::siginfo_t,
        timeout: *const libc::timespec,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        let mut scaled = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // mutate: M86 (sigtimedwait's timeout is handed over unscaled)
        let effective = scaled_timespec(timeout, &mut scaled);
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigtimedwait,
                set,
                info,
                effective,
                // mutate: M87 (the sigmask is handed with glibc's sigset size)
                KERNEL_SIGSET_BYTES,
            )
        };
        if rc >= 0 && !info.is_null() {
            // SAFETY: on success the kernel wrote `info` through this pointer.
            let code = unsafe { (*info).si_code };
            // mutate: M90 (the SI_TKILL code is left as the kernel reported it)
            if code == libc::SI_TKILL {
                // SAFETY: the same pointer the kernel just wrote; a plain store.
                unsafe {
                    (*info).si_code = libc::SI_USER;
                }
            }
        }
        finish(rc, saved)
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use super::*;
        use crate::speed_poll::{arm_sigusr1, disarm_sigusr1};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        static SIGALRM_COUNT: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn on_sigalrm(_: libc::c_int) {
            SIGALRM_COUNT.fetch_add(1, Ordering::Relaxed);
        }

        /// Install the SIGALRM handler with `sigaction` (no `SA_RESTART`) and
        /// return the previous disposition so the test can put it back.
        fn arm_sigalrm() -> libc::sigaction {
            // SAFETY: a zeroed sigaction filled in place; the handler is a plain C fn.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_sigalrm as extern "C" fn(libc::c_int) as usize;
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: installing a handler for SIGALRM only.
            unsafe {
                libc::sigaction(libc::SIGALRM, &action, &mut previous);
            }
            SIGALRM_COUNT.store(0, Ordering::Relaxed);
            previous
        }

        fn disarm_sigalrm(previous: libc::sigaction) {
            // SAFETY: restoring a disposition that was in place before.
            unsafe {
                libc::sigaction(libc::SIGALRM, &previous, std::ptr::null_mut());
            }
        }

        fn iv(sec: libc::time_t, usec: libc::suseconds_t) -> libc::itimerval {
            libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                it_value: libc::timeval {
                    tv_sec: sec,
                    tv_usec: usec,
                },
            }
        }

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

        /// Wait until the SIGALRM handler has run at least `target` times,
        /// and report how long that took (None on the deadline).
        fn wait_fires(target: usize, deadline: Duration) -> Option<Duration> {
            let started = Instant::now();
            while SIGALRM_COUNT.load(Ordering::Relaxed) < target {
                if started.elapsed() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Some(started.elapsed())
        }

        /// Block or restore the caller thread's signal mask around a
        /// `sigtimedwait` test.
        fn block_sigusr1() -> libc::sigset_t {
            // SAFETY: a zeroed set filled in place.
            let set: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR1);
                set
            };
            let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: blocking SIGUSR1 on this thread only.
            unsafe {
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut previous);
            }
            previous
        }

        fn restore_mask(previous: libc::sigset_t) {
            // SAFETY: restoring the mask that was in place before.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
            }
        }

        /// mutate: M80 (the itimer body names are swapped)
        #[test]
        fn the_bodies_resolve_by_name_and_through_the_chain() {
            let alarm = alarm_hook as *const () as usize as u64;
            let setitimer = setitimer_hook as *const () as usize as u64;
            let getitimer = getitimer_hook as *const () as usize as u64;
            let sigtimedwait = sigtimedwait_hook as *const () as usize as u64;
            assert_eq!(lookup("scale-alarm"), Some(alarm));
            assert_eq!(lookup("scale-setitimer"), Some(setitimer));
            assert_eq!(lookup("scale-getitimer"), Some(getitimer));
            assert_eq!(lookup("scale-sigtimedwait"), Some(sigtimedwait));
            assert_eq!(
                lookup("scale-epoll-wait"),
                None,
                "the epoll group is not answered here"
            );
            assert_eq!(speed_clock::lookup("scale-alarm"), Some(alarm));
            assert_eq!(speed_clock::lookup("scale-setitimer"), Some(setitimer));
            assert_eq!(speed_clock::lookup("scale-getitimer"), Some(getitimer));
            assert_eq!(
                speed_clock::lookup("scale-sigtimedwait"),
                Some(sigtimedwait)
            );
            assert_eq!(speed_clock::lookup("scale-alarm2"), None);
        }

        /// mutate: M85 (the remaining time is left in real units)
        #[test]
        fn real_timers_are_scaled_in_and_out() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigalrm();

            // A 100 ms virtual one-shot fires after about 10 ms of real time.
            let mut old = iv(7, 0);
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(0, 100_000), &mut old));
            assert_eq!((rc, errno), (0, 0), "a valid real timer is armed");
            assert_eq!(timeval_ns(&old.it_value), 0, "no previous timer to report");
            let elapsed = wait_fires(1, Duration::from_secs(2)).expect("the scaled alarm fired");
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "100 ms virtual is about 10 ms real: {elapsed:?}"
            );

            // The one-shot is spent: getitimer reports zeros.
            let mut curr = iv(3, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0), "getitimer succeeds after the expiry");
            assert_eq!(timeval_ns(&curr.it_value), 0, "the one-shot is spent");
            assert_eq!(timeval_ns(&curr.it_interval), 0);

            // 10 s virtual value and interval, read back: the remaining time
            // has not run out much, the interval is exactly 10 s virtual.
            let mut periodic = iv(10, 0);
            periodic.it_interval = libc::timeval {
                tv_sec: 10,
                tv_usec: 0,
            };
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &periodic, std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0), "a periodic real timer is armed");
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            let remaining = timeval_ns(&curr.it_value);
            assert!(
                (5_000_000_000..=10_000_000_000).contains(&remaining),
                "the remaining time is virtual: {remaining}ns"
            );
            assert_eq!(
                timeval_ns(&curr.it_interval),
                10_000_000_000,
                "the interval is virtual"
            );

            // Rearming hands the previous timer back in virtual units too.
            let mut old = iv(0, 0);
            let (rc, errno) = errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(0, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            let old_remaining = timeval_ns(&old.it_value);
            assert!(
                (5_000_000_000..=10_000_000_000).contains(&old_remaining),
                "the previous timer is reported in virtual time: {old_remaining}"
            );
            assert_eq!(timeval_ns(&old.it_interval), 10_000_000_000);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(timeval_ns(&curr.it_value), 0, "the timer is disarmed");

            disarm_sigalrm(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn a_repeating_real_timer_fires_at_the_scaled_interval() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigalrm();

            // 50 ms virtual value and interval: about 5 ms real between fires.
            let mut periodic = iv(0, 50_000);
            periodic.it_interval = libc::timeval {
                tv_sec: 0,
                tv_usec: 50_000,
            };
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &periodic, std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0));
            let elapsed =
                wait_fires(3, Duration::from_secs(2)).expect("three scaled fires arrived");
            assert!(
                elapsed < Duration::from_millis(80),
                "three 50 ms virtual fires take about 15 ms real: {elapsed:?}"
            );
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(0, 0), std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0), "the repeating timer is disarmed");

            disarm_sigalrm(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M83 (the previous alarm is reported in real seconds)
        /// mutate: M84 (the new alarm is armed in real seconds instead of scaled)
        #[test]
        fn alarm_uses_scaled_seconds_and_reports_virtual_remainders() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigalrm();

            assert_eq!(alarm_hook(0), 0, "no alarm is armed yet");
            assert_eq!(alarm_hook(10), 0, "the first alarm replaces nothing");
            // The previous alarm was 10 s virtual; a moment later at least 8
            // virtual seconds are left.
            let left = alarm_hook(5);
            assert!(
                (8..=10).contains(&left),
                "the previous alarm reported virtual seconds: {left}"
            );
            // The 5 s virtual alarm is armed as 0.5 s real, so the virtual
            // remainder read back is about 5 s and the interval is zero.
            let mut curr = iv(3, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            let remaining = timeval_ns(&curr.it_value);
            assert!(
                (2_000_000_000..=5_000_000_000).contains(&remaining),
                "the armed alarm reads back in virtual time: {remaining}ns"
            );
            assert_eq!(timeval_ns(&curr.it_interval), 0, "alarm has no interval");
            let left = alarm_hook(0);
            assert!(
                (3..=5).contains(&left),
                "the cancelled alarm reports its virtual remainder: {left}"
            );
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(timeval_ns(&curr.it_value), 0, "alarm(0) cancels the timer");

            // A 1 s virtual alarm fires after about 100 ms of real time.
            SIGALRM_COUNT.store(0, Ordering::Relaxed);
            assert_eq!(alarm_hook(1), 0);
            let elapsed = wait_fires(1, Duration::from_secs(3)).expect("the scaled alarm fired");
            assert!(
                (Duration::from_millis(20)..Duration::from_millis(600)).contains(&elapsed),
                "1 s virtual is about 100 ms real: {elapsed:?}"
            );

            disarm_sigalrm(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M91 (the previous alarm is rounded up to the next second instead of like the kernel)
        /// mutate: M92 (the kernel's sub-second bump is dropped and the seconds are floored)
        #[test]
        fn alarm_rounds_like_the_kernel() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigalrm();

            // 10 s virtual is 1 s real. After 275 ms real about 7.25 s virtual
            // are left: the kernel's rounding says 7, rounding up would say 8.
            let mut old = iv(0, 0);
            let (rc, errno) = errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(10, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            std::thread::sleep(Duration::from_millis(275));
            assert_eq!(
                alarm_hook(0),
                7,
                "7.25 s virtual rounds to 7 like the kernel"
            );

            // After 220 ms real about 7.8 s are left: a half second rounds up.
            let mut old = iv(0, 0);
            let (rc, errno) = errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(10, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            std::thread::sleep(Duration::from_millis(220));
            assert_eq!(
                alarm_hook(0),
                8,
                "7.8 s virtual rounds to 8 like the kernel"
            );

            // Under one second left, any remainder counts as one second.
            let mut old = iv(0, 0);
            let (rc, errno) = errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(1, 0), &mut old));
            assert_eq!((rc, errno), (0, 0));
            std::thread::sleep(Duration::from_millis(40));
            assert_eq!(
                alarm_hook(0),
                1,
                "a sub-second remainder counts as one second"
            );

            disarm_sigalrm(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn factor_one_and_a_halved_factor_scale_the_round_trip() {
            let _state = locked();
            let previous_alarm = arm_sigalrm();
            let previous_usr1 = arm_sigusr1();
            let saved_mask = block_sigusr1();
            // SAFETY: a zeroed set filled in place.
            let set: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR1);
                set
            };

            // Factor one: the round trip is the identity.
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let mut periodic = iv(1, 500_000);
            periodic.it_interval = libc::timeval {
                tv_sec: 0,
                tv_usec: 500_000,
            };
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &periodic, std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0));
            let mut curr = iv(0, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            let remaining = timeval_ns(&curr.it_value);
            assert!(
                (1_000_000_000..=1_500_000_000).contains(&remaining),
                "factor 1 keeps the remaining time: {remaining}ns"
            );
            assert_eq!(timeval_ns(&curr.it_interval), 500_000_000);
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &iv(0, 0), std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(alarm_hook(2), 0);
            assert_eq!(
                alarm_hook(0),
                2,
                "factor 1 rounds the same way as the kernel"
            );
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 60_000_000,
            };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, std::ptr::null_mut(), &ts));
            let elapsed = started.elapsed();
            assert_eq!((rc, errno), (-1, libc::EAGAIN));
            assert!(
                (Duration::from_millis(20)..Duration::from_millis(200)).contains(&elapsed),
                "factor 1 keeps the 60 ms wait: {elapsed:?}"
            );

            // Factor one half: a 200 ms virtual timer runs 400 ms of real time.
            speed_clock::configure(0.5f64.to_bits()).expect("factor 0.5");
            let mut slow = iv(0, 200_000);
            slow.it_interval = libc::timeval {
                tv_sec: 0,
                tv_usec: 200_000,
            };
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &slow, std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0));
            let mut curr = iv(0, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            let remaining = timeval_ns(&curr.it_value);
            assert!(
                (50_000_000..=200_000_000).contains(&remaining),
                "a halved factor reads back in virtual units: {remaining}ns"
            );
            assert_eq!(timeval_ns(&curr.it_interval), 200_000_000);
            assert_eq!(
                alarm_hook(0),
                1,
                "about 200 ms virtual left rounds up to one second"
            );
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 150_000_000,
            };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, std::ptr::null_mut(), &ts));
            let elapsed = started.elapsed();
            assert_eq!((rc, errno), (-1, libc::EAGAIN));
            assert!(
                (Duration::from_millis(200)..Duration::from_millis(900)).contains(&elapsed),
                "150 ms virtual under factor 0.5 waits about 300 ms: {elapsed:?}"
            );

            restore_mask(saved_mask);
            disarm_sigusr1(previous_usr1);
            disarm_sigalrm(previous_alarm);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn cpu_time_timers_are_handed_through_unscaled() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            for which in [libc::ITIMER_VIRTUAL, libc::ITIMER_PROF] {
                let mut old = iv(0, 0);
                let (rc, errno) = errno_of(|| setitimer_hook(which, &iv(1000, 0), &mut old));
                assert_eq!((rc, errno), (0, 0), "a CPU-time timer is armed ({which})");
                assert_eq!(timeval_ns(&old.it_value), 0, "no previous timer to report");
                let mut curr = iv(0, 0);
                let (rc, errno) = errno_of(|| getitimer_hook(which, &mut curr));
                assert_eq!((rc, errno), (0, 0));
                let remaining = timeval_ns(&curr.it_value);
                assert!(
                    (990_000_000_000..=1_000_050_000_000).contains(&remaining),
                    "a CPU-time timer is not scaled ({which}): {remaining}ns"
                );
                // Rearming reports the previous timer unchanged, not converted.
                let mut old = iv(0, 0);
                let (rc, errno) = errno_of(|| setitimer_hook(which, &iv(500, 0), &mut old));
                assert_eq!((rc, errno), (0, 0));
                let old_remaining = timeval_ns(&old.it_value);
                assert!(
                    (990_000_000_000..=1_000_050_000_000).contains(&old_remaining),
                    "the previous CPU-time timer is not converted ({which}): {old_remaining}ns"
                );
                let mut curr = iv(0, 0);
                let (rc, errno) = errno_of(|| getitimer_hook(which, &mut curr));
                assert_eq!((rc, errno), (0, 0));
                let remaining = timeval_ns(&curr.it_value);
                assert!(
                    (490_000_000_000..=500_050_000_000).contains(&remaining),
                    "the rearmed CPU-time timer reads back unchanged ({which}): {remaining}ns"
                );
                let (rc, errno) =
                    errno_of(|| setitimer_hook(which, &iv(0, 0), std::ptr::null_mut()));
                assert_eq!((rc, errno), (0, 0));
            }
            // An unknown timer id is the kernel's EINVAL in both calls.
            let mut old = iv(0, 0);
            let (rc, errno) = errno_of(|| setitimer_hook(9, &iv(1, 0), &mut old));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            let mut curr = iv(0, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(9, &mut curr));
            assert_eq!((rc, errno), (-1, libc::EINVAL));
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M82 (the previous timer the kernel reported is left in real units)
        /// mutate: M89 (an itimerval the kernel refuses is normalised instead of handed through)
        #[test]
        fn a_bad_itimer_is_refused_and_a_null_new_clears_the_timer() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigalrm();
            let sentinel = libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 3,
                    tv_usec: 7,
                },
                it_value: libc::timeval {
                    tv_sec: 7,
                    tv_usec: 13,
                },
            };
            let bad = [
                libc::itimerval {
                    it_interval: libc::timeval {
                        tv_sec: 0,
                        tv_usec: 0,
                    },
                    it_value: libc::timeval {
                        tv_sec: 1,
                        tv_usec: 1_000_000,
                    },
                },
                libc::itimerval {
                    it_interval: libc::timeval {
                        tv_sec: 0,
                        tv_usec: 0,
                    },
                    it_value: libc::timeval {
                        tv_sec: 0,
                        tv_usec: -1,
                    },
                },
                libc::itimerval {
                    it_interval: libc::timeval {
                        tv_sec: 0,
                        tv_usec: 0,
                    },
                    it_value: libc::timeval {
                        tv_sec: -1,
                        tv_usec: 0,
                    },
                },
                libc::itimerval {
                    it_interval: libc::timeval {
                        tv_sec: 0,
                        tv_usec: 1_000_000,
                    },
                    it_value: libc::timeval {
                        tv_sec: 1,
                        tv_usec: 0,
                    },
                },
            ];
            for new in bad {
                let mut old = sentinel;
                let (rc, errno) = errno_of(|| setitimer_hook(libc::ITIMER_REAL, &new, &mut old));
                assert_eq!(
                    (rc, errno),
                    (-1, libc::EINVAL),
                    "a bad itimerval is refused"
                );
                assert_eq!(old.it_value.tv_sec, 7, "old is left alone");
                assert_eq!(old.it_value.tv_usec, 13);
                assert_eq!(old.it_interval.tv_sec, 3);
                assert_eq!(old.it_interval.tv_usec, 7);
            }
            // A null `new` disables the timer on Linux and reports what it was,
            // in virtual units.
            let periodic = libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 10,
                    tv_usec: 0,
                },
                it_value: libc::timeval {
                    tv_sec: 10,
                    tv_usec: 0,
                },
            };
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, &periodic, std::ptr::null_mut()));
            assert_eq!((rc, errno), (0, 0));
            let mut old = iv(0, 0);
            let (rc, errno) =
                errno_of(|| setitimer_hook(libc::ITIMER_REAL, std::ptr::null(), &mut old));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "a null new disables the timer and reports it"
            );
            let remaining = timeval_ns(&old.it_value);
            assert!(
                (5_000_000_000..=10_000_000_000).contains(&remaining),
                "the readback is in virtual units: {remaining}"
            );
            assert_eq!(timeval_ns(&old.it_interval), 10_000_000_000);
            let mut curr = iv(3, 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, &mut curr));
            assert_eq!((rc, errno), (0, 0));
            assert_eq!(
                timeval_ns(&curr.it_value),
                0,
                "a null new cleared the timer"
            );
            assert_eq!(timeval_ns(&curr.it_interval), 0);
            let (rc, errno) = errno_of(|| getitimer_hook(libc::ITIMER_REAL, std::ptr::null_mut()));
            assert_eq!(
                (rc, errno),
                (-1, libc::EFAULT),
                "a null curr is the kernel's EFAULT"
            );
            disarm_sigalrm(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M86 (sigtimedwait's timeout is handed over unscaled)
        /// mutate: M87 (the sigmask is handed with glibc's sigset size)
        #[test]
        fn sigtimedwait_scales_its_timeout_and_hands_the_sigmask_over() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigusr1();
            let saved_mask = block_sigusr1();
            // SAFETY: a zeroed set filled in place.
            let set: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR1);
                set
            };
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, std::ptr::null_mut(), &ts));
            let elapsed = started.elapsed();
            assert_eq!(
                (rc, errno),
                (-1, libc::EAGAIN),
                "a 100 ms virtual timeout expires"
            );
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "100 ms virtual is about 10 ms real: {elapsed:?}"
            );
            assert_eq!(
                (ts.tv_sec, ts.tv_nsec),
                (0, 100_000_000),
                "the const timeout is not written back"
            );
            // A zero timeout polls once and returns at once.
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, std::ptr::null_mut(), &zero));
            assert_eq!((rc, errno), (-1, libc::EAGAIN));
            // Timespecs the kernel refuses come through as EINVAL, not as a wait.
            let bad = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000_000,
                },
                libc::timespec {
                    tv_sec: -1,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: -5,
                },
            ];
            for ts in bad {
                let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, std::ptr::null_mut(), &ts));
                assert_eq!(
                    (rc, errno),
                    (-1, libc::EINVAL),
                    "tv_sec={} tv_nsec={}",
                    ts.tv_sec,
                    ts.tv_nsec
                );
            }
            restore_mask(saved_mask);
            disarm_sigusr1(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn sigtimedwait_returns_a_pending_blocked_signal() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let previous = arm_sigusr1();
            let saved_mask = block_sigusr1();
            // SAFETY: a zeroed set filled in place.
            let set: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR1);
                set
            };
            // SAFETY: this thread's own handle; SIGUSR1 is blocked here.
            let this = unsafe { libc::pthread_self() };
            // A blocked signal lands pending on this thread and is returned at
            // once through a long timeout.
            unsafe {
                libc::pthread_kill(this, libc::SIGUSR1);
            }
            let long = libc::timespec {
                tv_sec: 5,
                tv_nsec: 0,
            };
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, &mut info, &long));
            assert_eq!(
                (rc, errno),
                (libc::SIGUSR1, 0),
                "the pending signal is returned"
            );
            assert_eq!(info.si_signo, libc::SIGUSR1, "the siginfo names the signal");
            assert_eq!(
                info.si_code,
                libc::SI_USER,
                "glibc's SI_TKILL fix-up is applied"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "it did not wait for the timeout"
            );
            // A null timeout is the infinite wait; one signal sent a moment
            // later brings it back.
            let sender = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                // SAFETY: this thread's handle; SIGUSR1 is blocked while it arrives.
                unsafe {
                    libc::pthread_kill(this, libc::SIGUSR1);
                }
            });
            let (rc, errno) = errno_of(|| sigtimedwait_hook(&set, &mut info, std::ptr::null()));
            assert_eq!(
                (rc, errno),
                (libc::SIGUSR1, 0),
                "the null-timeout wait returns the signal"
            );
            assert_eq!(
                info.si_code,
                libc::SI_USER,
                "the fix-up applies to the null wait too"
            );
            sender.join().expect("sender");
            restore_mask(saved_mask);
            disarm_sigusr1(previous);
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
