//! Wait-group hook bodies (Linux x86_64): `nanosleep`, `usleep`, `sleep`,
//! `clock_nanosleep` and `clock_getres`, scaled by the one speed state the read
//! group in [`super::speed_clock`] owns (`clock_getres` passes through); plus
//! `scale-vdso-clock-getres`, the vDSO-ABI twin of `clock_getres` for the vDSO
//! entry hook (0 or a negative errno in the return, errno untouched).
//!
//! A wait of `d` of virtual time really lasts `d / factor` (never less than a
//! millisecond), so a program that sleeps and then reads its own clock sees the
//! sleep as having taken `d` while the wall clock moved `d / factor`: the two
//! groups agree, which is what makes a speed change look like time itself
//! running faster. The wait bodies call the raw `clock_nanosleep` syscall (`clock_getres`
//! its own raw syscall), never a libc entry the host might redirect back into
//! them, and allocate nothing. On `EINTR` the remaining real time is reported back in virtual time
//! (real remaining x factor). The multiplex group's `select` / `pselect` / `poll` / `ppoll`
//! timeouts are covered by [`super::speed_poll`] and the epoll group's
//! `epoll_wait` / `epoll_pwait` / `epoll_pwait2` by [`super::speed_epoll`], whose names
//! this module's `lookup` hands on.
//! `clock_nanosleep` keeps the C contract of leaving errno alone: the raw
//! syscall answers through errno, so its entry saves the caller's and puts it
//! back.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use speed_clock::NANOS;

    /// Resolve one wait hook body name to its entry address, or `None` for a
    /// name that is not a wait body either (the multiplex group answers next).
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-nanosleep" => Some(nanosleep_hook as *const () as usize as u64),
            "scale-usleep" => Some(usleep_hook as *const () as usize as u64),
            "scale-sleep" => Some(sleep_hook as *const () as usize as u64),
            "scale-clock-nanosleep" => Some(clock_nanosleep_hook as *const () as usize as u64),
            "scale-clock-getres" => Some(clock_getres_hook as *const () as usize as u64),
            "scale-vdso-clock-getres" => Some(vdso_clock_getres_hook as *const () as usize as u64),
            other => super::super::speed_poll::lookup(other),
        }
    }

    /// The real remaining time after an interrupted wait, reported to the caller
    /// in virtual time: real remaining x factor.
    ///
    /// mutate: M3 (the remainder is reported in real time).
    pub(crate) fn remaining_virtual_ns(real_remaining_ns: i64, factor: f64) -> i64 {
        (real_remaining_ns.max(0) as f64 * factor) as i64
    }

    /// One raw `clock_nanosleep(CLOCK_MONOTONIC, 0, ..)` round; `0` on completion,
    /// else the errno. `remaining` goes to the kernel as is: on `EINTR` the kernel
    /// writes the real remaining time through it, and a pointer it cannot write
    /// comes back as `EFAULT` instead of a fault in the body.
    fn sleep_round(request_ns: i64, remaining: *mut libc::timespec) -> Result<(), libc::c_int> {
        let (sec, nsec) = speed_clock::split_ns(request_ns.max(0));
        let request = libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        };
        // SAFETY: valid timespec pointers; the raw syscall returns -1 and sets errno.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_clock_nanosleep,
                libc::CLOCK_MONOTONIC,
                0,
                &request as *const libc::timespec,
                remaining,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            // SAFETY: errno location is valid on the calling thread.
            Err(unsafe { *libc::__errno_location() })
        }
    }
    /// A request in nanoseconds, or `None` when the timespec is malformed (negative
    /// field, or `tv_nsec` at or beyond a second). Saturating on the way: a request
    /// of centuries clamps to `i64::MAX` instead of panicking inside a body that
    /// cannot unwind.
    ///
    /// mutate: M8 (the request overflows instead of saturating).
    pub(crate) fn request_ns(req: &libc::timespec) -> Option<i64> {
        if req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= NANOS {
            return None;
        }
        Some(req.tv_sec.saturating_mul(NANOS).saturating_add(req.tv_nsec))
    }

    /// `int nanosleep(const struct timespec *req, struct timespec *rem)`: waits
    /// `req / factor` of real time. A null `req` is `EFAULT`; a negative or
    /// out-of-range request is `EINVAL`, checked before scaling so a negative
    /// duration cannot turn into a short sleep; on `EINTR` `rem` receives the
    /// remaining time in virtual units. `rem` itself goes to the kernel, so a
    /// pointer it cannot write is `EFAULT`, as it is with glibc.
    ///
    /// mutate: M2 (an invalid request is slept instead of refused).
    pub(crate) extern "C" fn nanosleep_hook(
        req: *const libc::timespec,
        rem: *mut libc::timespec,
    ) -> libc::c_int {
        if req.is_null() {
            speed_clock::set_errno(libc::EFAULT);
            return -1;
        }
        // SAFETY: non-null req pointer supplied by the caller.
        let requested = unsafe { *req };
        let Some(requested_ns) = request_ns(&requested) else {
            speed_clock::set_errno(libc::EINVAL);
            return -1;
        };
        // mutate: M19 (the kernel is handed a stack remainder instead of the caller's)
        match sleep_round(speed_clock::real_wait_ns(requested_ns), rem) {
            Ok(()) => 0,
            Err(errno) => {
                if errno == libc::EINTR && !rem.is_null() {
                    // SAFETY: non-null, and the kernel has just written the real
                    // remainder through it (a bad pointer came back as EFAULT).
                    let written = unsafe { *rem };
                    let real_remaining = written
                        .tv_sec
                        .saturating_mul(NANOS)
                        .saturating_add(written.tv_nsec);
                    let (sec, nsec) = speed_clock::split_ns(remaining_virtual_ns(
                        real_remaining,
                        speed_clock::current_factor(),
                    ));
                    // SAFETY: non-null rem pointer the kernel just wrote through.
                    unsafe {
                        (*rem).tv_sec = sec;
                        (*rem).tv_nsec = nsec;
                    }
                }
                speed_clock::set_errno(errno);
                -1
            }
        }
    }

    /// `int usleep(useconds_t usec)`: waits `usec / factor` of real time. Like
    /// glibc, any `usec` a `useconds_t` can hold is accepted (a second and more
    /// included) and a signal that interrupts the wait makes it answer `-1` with
    /// `EINTR` at once: no restart, no remainder.
    ///
    /// mutate: M4 (an interrupted usleep restarts instead of answering EINTR).
    pub(crate) extern "C" fn usleep_hook(usec: libc::useconds_t) -> libc::c_int {
        let requested = i64::from(usec) * 1000;
        let mut remaining = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match sleep_round(speed_clock::real_wait_ns(requested), &mut remaining) {
            Ok(()) => 0,
            Err(errno) => {
                speed_clock::set_errno(errno);
                -1
            }
        }
    }

    /// `unsigned int sleep(unsigned int seconds)`: waits `seconds / factor` of real
    /// time. Returns 0 when the whole wait passed; when a signal interrupts it,
    /// returns the whole seconds of the virtual remainder (like glibc's
    /// `rem.tv_sec`); any other wait failure returns the original request. `sleep(0)`
    /// returns at once.
    ///
    /// mutate: M9 (the sleep is not scaled) / M10 (an interrupted sleep returns the
    /// original request instead of the remainder) / M16 (a zero sleep is not short-cut).
    pub(crate) extern "C" fn sleep_hook(seconds: libc::c_uint) -> libc::c_uint {
        // mutate: M16 (a zero sleep is not short-cut)
        if seconds == 0 {
            return 0;
        }
        let requested_ns = i64::from(seconds).saturating_mul(NANOS);
        let mut remaining = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // mutate: M9 (the sleep is not scaled)
        match sleep_round(speed_clock::real_wait_ns(requested_ns), &mut remaining) {
            Ok(()) => 0,
            Err(errno) => {
                if errno == libc::EINTR {
                    let real_remaining = remaining
                        .tv_sec
                        .saturating_mul(NANOS)
                        .saturating_add(remaining.tv_nsec);
                    let virtual_remaining =
                        remaining_virtual_ns(real_remaining, speed_clock::current_factor());
                    // mutate: M10 (the original request is returned instead of the remainder)
                    (virtual_remaining / NANOS) as libc::c_uint
                } else {
                    seconds
                }
            }
        }
    }

    /// One raw `clock_nanosleep` with the caller's own arguments (the pass-through
    /// path). The syscall answers -1 with errno; this returns 0 or the errno value,
    /// which is what the C function returns.
    fn raw_clock_nanosleep(
        clockid: libc::clockid_t,
        flags: libc::c_int,
        req: *const libc::timespec,
        rem: *mut libc::timespec,
    ) -> libc::c_int {
        // SAFETY: the pointers are the caller's; the raw syscall reports EFAULT or
        // EINVAL instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_clock_nanosleep, clockid, flags, req, rem) };
        if rc == 0 {
            0
        } else {
            // SAFETY: errno location is valid on the calling thread.
            unsafe { *libc::__errno_location() }
        }
    }

    /// `int clock_nanosleep(clockid_t, int, const struct timespec *, struct timespec *)`:
    /// returns 0 or the errno value itself (never -1 with errno set) and, like
    /// the C function, leaves the caller's errno alone — the raw syscall inside
    /// answers through errno, so the entry saves it and puts it back.
    ///
    /// mutate: M17 (the errno is left changed by the raw syscall).
    pub(crate) extern "C" fn clock_nanosleep_hook(
        clockid: libc::clockid_t,
        flags: libc::c_int,
        req: *const libc::timespec,
        rem: *mut libc::timespec,
    ) -> libc::c_int {
        // SAFETY: errno location is valid on the calling thread.
        let saved = unsafe { *libc::__errno_location() };
        // mutate: M17 (the errno is left changed by the raw syscall)
        let answer = clock_nanosleep_scaled(clockid, flags, req, rem);
        speed_clock::set_errno(saved);
        answer
    }

    /// The scaled wait itself. A relative request on CLOCK_REALTIME /
    /// CLOCK_MONOTONIC waits `req / factor` of real time with the caller's `rem`
    /// handed to the kernel (a pointer it cannot write comes back as EFAULT,
    /// never a fault in here); an absolute request (TIMER_ABSTIME) names a
    /// virtual deadline and is mapped back to the real deadline of the same
    /// clock; any other clock id passes through untouched. A null request is
    /// EFAULT and a malformed one EINVAL, both returned as values. On EINTR a
    /// relative request's remainder is written back in virtual time.
    ///
    /// mutate: M11 (the return value is -1 with errno instead of the errno value) /
    /// M12 (the absolute deadline is not mapped back to real time) /
    /// M13 (a foreign clock id goes through the scaling branch) /
    /// M15 (the interrupted remainder is reported in real units).
    fn clock_nanosleep_scaled(
        clockid: libc::clockid_t,
        flags: libc::c_int,
        req: *const libc::timespec,
        rem: *mut libc::timespec,
    ) -> libc::c_int {
        // mutate: M13 (a foreign clock id goes through the scaling branch)
        if !(clockid == libc::CLOCK_REALTIME || clockid == libc::CLOCK_MONOTONIC) {
            return raw_clock_nanosleep(clockid, flags, req, rem);
        }
        if req.is_null() {
            return libc::EFAULT;
        }
        // SAFETY: non-null req pointer supplied by the caller.
        let requested = unsafe { *req };
        let Some(requested_ns) = request_ns(&requested) else {
            // mutate: M11 (the return value is -1 with errno instead of the errno value)
            return libc::EINVAL;
        };
        let factor = speed_clock::current_factor();
        if factor == 1.0 {
            return raw_clock_nanosleep(clockid, flags, req, rem);
        }
        if flags & libc::TIMER_ABSTIME != 0 {
            // mutate: M12 (the absolute deadline is not mapped back to real time)
            let real_deadline_ns = speed_clock::real_deadline_ns(clockid, requested_ns);
            let (sec, nsec) = speed_clock::split_ns(real_deadline_ns);
            let deadline = libc::timespec {
                tv_sec: sec,
                tv_nsec: nsec,
            };
            // SAFETY: valid timespec pointer; the kernel ignores rem for an
            // absolute request.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_clock_nanosleep,
                    clockid,
                    libc::TIMER_ABSTIME,
                    &deadline as *const libc::timespec,
                    std::ptr::null_mut::<libc::timespec>(),
                )
            };
            if rc == 0 {
                0
            } else {
                // SAFETY: errno location is valid on the calling thread.
                unsafe { *libc::__errno_location() }
            }
        } else {
            // mutate: M18 (the kernel is handed a stack remainder instead of the caller's)
            match sleep_round(speed_clock::real_wait_ns(requested_ns), rem) {
                Ok(()) => 0,
                Err(errno) => {
                    if errno == libc::EINTR && !rem.is_null() {
                        // SAFETY: non-null, and the kernel has just written the real
                        // remainder through it (a bad pointer came back as EFAULT).
                        let written = unsafe { *rem };
                        let real_remaining = written
                            .tv_sec
                            .saturating_mul(NANOS)
                            .saturating_add(written.tv_nsec);
                        // mutate: M15 (the interrupted remainder is reported in real units)
                        let virtual_remaining =
                            remaining_virtual_ns(real_remaining, speed_clock::current_factor());
                        let (sec, nsec) = speed_clock::split_ns(virtual_remaining);
                        // SAFETY: non-null rem pointer the kernel just wrote through.
                        unsafe {
                            (*rem).tv_sec = sec;
                            (*rem).tv_nsec = nsec;
                        }
                    }
                    errno
                }
            }
        }
    }

    /// `int clock_getres(clockid_t, struct timespec *)`: pass-through — the
    /// reported resolution is whatever the kernel says, never scaled. A null
    /// `res` is legal. Returns 0 or -1 with errno set, like the C function.
    ///
    /// mutate: M14 (the reported resolution is scaled by the factor).
    pub(crate) extern "C" fn clock_getres_hook(
        clockid: libc::clockid_t,
        res: *mut libc::timespec,
    ) -> libc::c_int {
        // mutate: M14 (the reported resolution is scaled by the factor)
        let rc = unsafe { libc::syscall(libc::SYS_clock_getres, clockid, res) };
        rc as libc::c_int
    }

    /// The vDSO clock_getres ABI: returns 0 or a negative errno, never touches
    /// errno. The resolution is passed through unscaled.
    // mutate: M42 (the vDSO clock_getres body answers -1 with errno instead of a negative errno) / M43 (the vDSO body leaves the caller's errno changed)
    pub(crate) extern "C" fn vdso_clock_getres_hook(
        clockid: libc::clockid_t,
        res: *mut libc::timespec,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        let rc = unsafe { libc::syscall(libc::SYS_clock_getres, clockid, res) };
        if rc == 0 {
            speed_clock::set_errno(saved);
            0
        } else {
            let errno = speed_clock::current_errno();
            speed_clock::set_errno(saved);
            -errno
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn elapsed_ns(run: impl FnOnce()) -> i64 {
            let before = speed_clock::raw_monotonic_ns();
            run();
            speed_clock::raw_monotonic_ns() - before
        }

        fn request(ns: i64) -> libc::timespec {
            let (tv_sec, tv_nsec) = speed_clock::split_ns(ns);
            libc::timespec { tv_sec, tv_nsec }
        }

        fn errno() -> libc::c_int {
            // SAFETY: errno location is valid on the calling thread.
            unsafe { *libc::__errno_location() }
        }

        #[test]
        fn the_wait_bodies_resolve_by_name() {
            // mutate: M5 (the two wait names are swapped).
            assert_eq!(
                lookup("scale-nanosleep"),
                Some(nanosleep_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-usleep"),
                Some(usleep_hook as *const () as usize as u64)
            );
            assert_eq!(lookup("no-such-body"), None);
            // The read group falls through to the wait group for its own names.
            assert_eq!(speed_clock::lookup("scale-usleep"), lookup("scale-usleep"));
            assert!(speed_clock::lookup("scale-time").is_some());
        }

        #[test]
        fn a_wait_is_divided_by_the_shared_factor() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            assert_eq!(speed_clock::real_wait_ns(200_000_000), 200_000_000);
            speed_clock::configure(2.0f64.to_bits()).expect("factor 2");
            assert_eq!(speed_clock::real_wait_ns(200_000_000), 100_000_000);
            speed_clock::configure(0.5f64.to_bits()).expect("factor 0.5");
            assert_eq!(speed_clock::real_wait_ns(200_000_000), 400_000_000);
            // A huge factor never yields a zero wait: the floor is a millisecond.
            speed_clock::configure(1.0e12f64.to_bits()).expect("huge factor");
            assert_eq!(speed_clock::real_wait_ns(1_000_000), 1_000_000);
            // mutate: M6 (the floor is dropped) / M7 (a negative wait is not clamped).
            assert_eq!(speed_clock::real_wait_ns(-5), 1_000_000);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
            assert_eq!(speed_clock::real_wait_ns(-5), 0);
        }
        #[test]
        fn nanosleep_sleeps_the_scaled_time_and_refuses_bad_requests() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(4.0f64.to_bits()).expect("factor 4");
            let mut rem = request(123);
            // 200 ms of virtual time is about 50 ms of wall time.
            let elapsed = elapsed_ns(|| {
                assert_eq!(nanosleep_hook(&request(200_000_000), &mut rem), 0);
            });
            assert!(
                (40_000_000..170_000_000).contains(&elapsed),
                "a 200 ms wait at factor 4 took {elapsed} ns"
            );
            assert_eq!(
                (rem.tv_sec, rem.tv_nsec),
                (0, 123),
                "rem is untouched on success"
            );

            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let elapsed = elapsed_ns(|| {
                assert_eq!(nanosleep_hook(&request(40_000_000), &mut rem), 0);
            });
            assert!(
                elapsed >= 40_000_000,
                "factor 1 waits the whole time: {elapsed}"
            );

            speed_clock::set_errno(0);
            assert_eq!(nanosleep_hook(std::ptr::null(), &mut rem), -1);
            assert_eq!(errno(), libc::EFAULT);
            // A tv_nsec at or beyond one second is malformed whatever tv_sec says.
            for (tv_sec, tv_nsec) in [(0, 1_000_000_000), (2, -1), (0, 2_000_000_005)] {
                speed_clock::set_errno(0);
                let bad = libc::timespec { tv_sec, tv_nsec };
                assert_eq!(nanosleep_hook(&bad, &mut rem), -1, "{bad:?}");
                assert_eq!(errno(), libc::EINVAL, "{bad:?}");
            }
            let negative = libc::timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
            speed_clock::set_errno(0);
            assert_eq!(nanosleep_hook(&negative, &mut rem), -1);
            assert_eq!(errno(), libc::EINVAL);
        }

        #[test]
        fn usleep_sleeps_the_scaled_time_and_accepts_a_second_or_more() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // 200 ms of virtual time is about 20 ms of wall time.
            let elapsed = elapsed_ns(|| {
                assert_eq!(usleep_hook(200_000), 0);
            });
            assert!(
                (10_000_000..120_000_000).contains(&elapsed),
                "a 200 ms usleep at factor 10 took {elapsed} ns"
            );
            // Like glibc, a second and more is a valid request: 1.5 s of virtual
            // time is about 150 ms of wall time at factor 10.
            let elapsed = elapsed_ns(|| {
                speed_clock::set_errno(0);
                assert_eq!(usleep_hook(1_500_000), 0);
            });
            assert_eq!(errno(), 0);
            assert!(
                (100_000_000..400_000_000).contains(&elapsed),
                "a 1.5 s usleep at factor 10 took {elapsed} ns"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }
        #[test]
        fn a_huge_request_saturates_instead_of_overflowing() {
            // mutate: M8 (the request overflows instead of saturating).
            let centuries = libc::timespec {
                tv_sec: i64::MAX,
                tv_nsec: 999_999_999,
            };
            assert_eq!(request_ns(&centuries), Some(i64::MAX));
            assert_eq!(request_ns(&request(1_500_000_000)), Some(1_500_000_000));
            for malformed in [(0, 1_000_000_000), (2, -1), (-1, 0), (0, 2_000_000_005)] {
                let bad = libc::timespec {
                    tv_sec: malformed.0,
                    tv_nsec: malformed.1,
                };
                assert_eq!(request_ns(&bad), None, "{bad:?}");
            }
        }

        /// Arms a one-shot `SIGALRM` in `after_ns`, aimed at the calling thread only
        /// (`pthread_kill` from a helper thread, so the signal cannot land in another
        /// test's wait) with a handler that does not ask for a restart: the wait under
        /// test is interrupted the way glibc documents it.
        fn arm_alarm(after_ns: i64) {
            extern "C" fn on_alarm(_: libc::c_int) {}
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_alarm as *const () as usize;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            };
            action.sa_flags = 0;
            // SAFETY: a plain handler; the previous disposition is not needed back.
            unsafe {
                libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut());
            }
            // SAFETY: pthread_self is always valid while this thread lives.
            let target = unsafe { libc::pthread_self() };
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_nanos(after_ns as u64));
                // SAFETY: the captured pthread_t is this test thread, still inside
                // the wait it armed the alarm for.
                unsafe {
                    libc::pthread_kill(target, libc::SIGALRM);
                }
            });
        }
        #[test]
        fn an_interrupted_nanosleep_answers_eintr_with_the_virtual_remainder() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(2.0f64.to_bits()).expect("factor 2");
            arm_alarm(100_000_000);
            let mut rem = request(0);
            let elapsed = elapsed_ns(|| {
                speed_clock::set_errno(0);
                assert_eq!(nanosleep_hook(&request(500_000_000), &mut rem), -1);
            });
            assert_eq!(errno(), libc::EINTR);
            assert!(
                (50_000_000..220_000_000).contains(&elapsed),
                "interrupted after about 100 ms: {elapsed}"
            );
            // 500 ms of virtual time is 250 ms of real time at factor 2; after the
            // 100 ms alarm about 150 ms remain, which is 300 ms of virtual time.
            let rem_ns = rem.tv_sec * NANOS + rem.tv_nsec;
            assert!(
                (200_000_000..400_000_000).contains(&rem_ns),
                "remainder in virtual time: {rem_ns}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn an_interrupted_usleep_answers_eintr_at_once() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            arm_alarm(100_000_000);
            let elapsed = elapsed_ns(|| {
                speed_clock::set_errno(0);
                assert_eq!(usleep_hook(500_000), -1);
            });
            assert_eq!(errno(), libc::EINTR);
            assert!(
                (50_000_000..300_000_000).contains(&elapsed),
                "interrupted after about 100 ms, not restarted: {elapsed}"
            );
        }

        #[test]
        fn sleep_sleeps_the_scaled_time_and_returns_the_remainder_on_eintr() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(sleep_hook(0), 0, "sleep(0) returns at once");
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // Under a factor sleep(0) still returns at once instead of paying
            // the millisecond floor the scaled path would add: fifty rounds
            // together stay far under the fifty milliseconds that floor would
            // cost (one round alone cannot tell 0 from 1 ms under preemption).
            let elapsed = elapsed_ns(|| {
                for _ in 0..50 {
                    assert_eq!(sleep_hook(0), 0);
                }
            });
            assert!(
                elapsed < 25_000_000,
                "fifty sleep(0) under factor 10 took {elapsed} ns"
            );
            // sleep() counts seconds: 2 virtual seconds are about 200 ms of wall
            // time at factor 10.
            let elapsed = elapsed_ns(|| assert_eq!(sleep_hook(2), 0));
            assert!(
                (150_000_000..600_000_000).contains(&elapsed),
                "a 2 s sleep at factor 10 took {elapsed} ns"
            );
            // Interrupted: 10 virtual seconds are 1 s of real time at factor 10;
            // the alarm lands after about 100 ms, so about 9.9 virtual seconds
            // remain and the whole seconds come back (truncated, like glibc).
            // The helper's pthread_kill may land several hundred milliseconds
            // late under load; the band holds while it lands within 500 ms and
            // never includes the original 10 or 0.
            arm_alarm(100_000_000);
            let elapsed = elapsed_ns(|| {
                let left = sleep_hook(10);
                assert!(
                    (5..=9).contains(&left),
                    "remainder in whole seconds: {left}"
                );
            });
            // The (5..=9) band above holds only while the alarm lands within
            // 500 ms; the same bound governs this elapsed check.
            assert!(
                (50_000_000..500_000_000).contains(&elapsed),
                "interrupted after about 100 ms: {elapsed}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
            assert_eq!(sleep_hook(1), 0);
        }

        #[test]
        fn clock_nanosleep_returns_the_errno_value_and_scales_relative_requests() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(4.0f64.to_bits()).expect("factor 4");
            let mut rem = request(123);
            // 200 ms of virtual time is about 50 ms of wall time.
            let elapsed = elapsed_ns(|| {
                assert_eq!(
                    clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, &request(200_000_000), &mut rem),
                    0
                );
            });
            assert!(
                (40_000_000..170_000_000).contains(&elapsed),
                "a 200 ms relative wait at factor 4 took {elapsed} ns"
            );
            assert_eq!(
                (rem.tv_sec, rem.tv_nsec),
                (0, 123),
                "rem untouched on success"
            );
            // A null request is EFAULT as the return value, never -1 with errno.
            speed_clock::set_errno(0);
            assert_eq!(
                clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, std::ptr::null(), &mut rem),
                libc::EFAULT
            );
            assert_eq!(errno(), 0, "the errno is not touched on this path");
            let bad = libc::timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            };
            assert_eq!(
                clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, &bad, &mut rem),
                libc::EINVAL
            );
            // Interrupted: 4 s of virtual time is 1 s of real time at factor 4;
            // the alarm lands after about 100 ms, so about 900 ms really remain,
            // which is about 3.6 s of virtual time. The errno value comes back.
            arm_alarm(100_000_000);
            let mut rem = request(0);
            assert_eq!(
                clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, &request(4_000_000_000), &mut rem),
                libc::EINTR
            );
            let rem_ns = rem.tv_sec * NANOS + rem.tv_nsec;
            // Real units would be about 0.9 s; virtual is 1.5-3.95 s while the
            // alarm lands within 625 ms.
            assert!(
                (1_500_000_000..3_950_000_000).contains(&rem_ns),
                "remainder in virtual time, not real: {rem_ns}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// An absolute deadline is a virtual time: the body maps it back to the
        /// real deadline of the same clock, so the wait ends when the program's
        /// own clock reaches it, not when the wall clock does.
        #[test]
        fn clock_nanosleep_maps_an_absolute_deadline_back_to_real_time() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // A deadline 200 ms ahead on the scaled monotonic clock: with factor 10
            // that is about 20 ms of real time, and 200 ms is far under the
            // 2 s a wall-clock reading of the same deadline would wait.
            let now = speed_clock::raw_monotonic_ns();
            let anchor = speed_clock::snapshot().mono0;
            let virtual_now = anchor as f64 + 10.0 * (now - anchor) as f64;
            let deadline_ns = (virtual_now + 200_000_000.0) as i64;
            let deadline = request(deadline_ns);
            let elapsed = elapsed_ns(|| {
                assert_eq!(
                    clock_nanosleep_hook(
                        libc::CLOCK_MONOTONIC,
                        libc::TIMER_ABSTIME,
                        &deadline,
                        std::ptr::null_mut()
                    ),
                    0
                );
            });
            // Under load the deadline may already have passed by the time the
            // body enters the syscall, so an immediate return is in band too.
            assert!(
                elapsed < 150_000_000,
                "an absolute deadline 200 ms ahead in virtual time took {elapsed} ns of wall time"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The C function never touches errno; the raw syscall inside answers
        /// through it, so every failed path — a relative wait's EINTR, an
        /// absolute wait's EINTR, a clock id the kernel refuses — must put the
        /// caller's errno back.
        #[test]
        fn clock_nanosleep_leaves_the_callers_errno_untouched() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let sentinel = libc::EDOM;
            let mut rem = request(0);
            // Interrupted relative wait: 10 s of virtual time is 1 s of real time
            // at factor 10; the alarm lands after about 100 ms.
            arm_alarm(100_000_000);
            speed_clock::set_errno(sentinel);
            assert_eq!(
                clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, &request(10_000_000_000), &mut rem),
                libc::EINTR
            );
            assert_eq!(
                errno(),
                sentinel,
                "a relative wait's EINTR left errno changed"
            );
            // Interrupted absolute wait: a deadline 20 s ahead in virtual time is
            // 2 s of real time.
            let now = speed_clock::raw_monotonic_ns();
            let anchor = speed_clock::snapshot().mono0;
            let deadline_ns =
                (anchor as f64 + 10.0 * (now - anchor) as f64 + 20_000_000_000.0) as i64;
            let deadline = request(deadline_ns);
            arm_alarm(100_000_000);
            speed_clock::set_errno(sentinel);
            assert_eq!(
                clock_nanosleep_hook(
                    libc::CLOCK_MONOTONIC,
                    libc::TIMER_ABSTIME,
                    &deadline,
                    std::ptr::null_mut()
                ),
                libc::EINTR
            );
            assert_eq!(
                errno(),
                sentinel,
                "an absolute wait's EINTR left errno changed"
            );
            // A clock id the kernel refuses goes through the pass-through path.
            speed_clock::set_errno(sentinel);
            assert_eq!(
                clock_nanosleep_hook(9999, 0, &request(1_000_000), &mut rem),
                libc::EINVAL
            );
            assert_eq!(errno(), sentinel, "a refused clock id left errno changed");
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The caller's `rem` goes to the kernel as is: a pointer it cannot
        /// write comes back as EFAULT when the wait is interrupted, never a
        /// fault inside the body — in `clock_nanosleep` and in `nanosleep`.
        #[test]
        fn a_bad_remainder_pointer_is_refused_by_the_kernel_not_dereferenced() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // Non-null and aligned, but in the first page: nothing is mapped there,
            // so the kernel's remainder write is refused.
            let bad_rem = std::ptr::dangling_mut::<libc::timespec>();
            // 10 s of virtual time is 1 s of real time at factor 10; the alarm
            // lands after about 100 ms.
            arm_alarm(100_000_000);
            assert_eq!(
                clock_nanosleep_hook(libc::CLOCK_MONOTONIC, 0, &request(10_000_000_000), bad_rem),
                libc::EFAULT
            );
            arm_alarm(100_000_000);
            speed_clock::set_errno(0);
            assert_eq!(nanosleep_hook(&request(10_000_000_000), bad_rem), -1);
            assert_eq!(errno(), libc::EFAULT);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// Under a factor below 1 a virtual deadline older than the anchor maps
        /// before the clock's origin: that is a deadline already past, answered
        /// at once the way the kernel answers {0, 0} — never EINVAL for a
        /// negative `tv_sec`.
        #[test]
        fn an_expired_deadline_under_a_slow_factor_returns_at_once() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(0.5f64.to_bits()).expect("factor 0.5");
            let elapsed = elapsed_ns(|| {
                assert_eq!(
                    clock_nanosleep_hook(
                        libc::CLOCK_MONOTONIC,
                        libc::TIMER_ABSTIME,
                        &request(0),
                        std::ptr::null_mut()
                    ),
                    0,
                    "a deadline before the anchor is already past"
                );
            });
            assert!(
                elapsed < 50_000_000,
                "an expired deadline took {elapsed} ns"
            );
            // A deadline 100 ms ahead in virtual time is about 200 ms of real
            // time when the clock runs at half speed.
            let now = speed_clock::raw_monotonic_ns();
            let anchor = speed_clock::snapshot().mono0;
            let deadline_ns = (anchor as f64 + 0.5 * (now - anchor) as f64 + 100_000_000.0) as i64;
            let deadline = request(deadline_ns);
            let elapsed = elapsed_ns(|| {
                assert_eq!(
                    clock_nanosleep_hook(
                        libc::CLOCK_MONOTONIC,
                        libc::TIMER_ABSTIME,
                        &deadline,
                        std::ptr::null_mut()
                    ),
                    0
                );
            });
            assert!(
                (120_000_000..450_000_000).contains(&elapsed),
                "a 100 ms virtual deadline at factor 0.5 took {elapsed} ns"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn clock_nanosleep_passes_foreign_clocks_through_and_getres_is_untouched() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            // CLOCK_BOOTTIME is outside the read group: a 40 ms wait on it really
            // takes 40 ms, not 4.
            let mut rem = request(0);
            let elapsed = elapsed_ns(|| {
                assert_eq!(
                    clock_nanosleep_hook(libc::CLOCK_BOOTTIME, 0, &request(40_000_000), &mut rem),
                    0
                );
            });
            assert!(
                elapsed >= 35_000_000,
                "a foreign clock id is not scaled: {elapsed} ns"
            );
            // clock_getres reports the kernel's resolution whatever the factor.
            let mut res = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(clock_getres_hook(libc::CLOCK_MONOTONIC, &mut res), 0);
            assert!(res.tv_sec == 0 && res.tv_nsec > 0, "{res:?}");
            assert_eq!(
                clock_getres_hook(libc::CLOCK_MONOTONIC, std::ptr::null_mut()),
                0,
                "a null res is legal"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
            let mut raw = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: valid timespec pointer.
            unsafe {
                libc::clock_getres(libc::CLOCK_MONOTONIC, &mut raw);
            }
            assert_eq!(
                (res.tv_sec, res.tv_nsec),
                (raw.tv_sec, raw.tv_nsec),
                "the resolution is the kernel's own"
            );
        }

        #[test]
        fn the_phase_two_bodies_resolve_by_name() {
            assert_eq!(
                lookup("scale-sleep"),
                Some(sleep_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-clock-nanosleep"),
                Some(clock_nanosleep_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-clock-getres"),
                Some(clock_getres_hook as *const () as usize as u64)
            );
        }

        /// The absolute mapping is the read group's inverse: a virtual deadline
        /// `anchor + factor × delta` maps back to `anchor + delta`.
        #[test]
        fn real_deadline_ns_inverts_the_read_group() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            speed_clock::configure(4.0f64.to_bits()).expect("factor 4");
            let snap = speed_clock::snapshot();
            let virtual_deadline = snap.mono0 + 4 * 7_000_000_000;
            assert_eq!(
                speed_clock::real_deadline_ns(libc::CLOCK_MONOTONIC, virtual_deadline),
                snap.mono0 + 7_000_000_000
            );
            let virtual_real = snap.real0 + 4 * 3_000_000_000;
            assert_eq!(
                speed_clock::real_deadline_ns(libc::CLOCK_REALTIME, virtual_real),
                snap.real0 + 3_000_000_000
            );
            // Under a factor below 1 a deadline older than the anchor maps before
            // the clock's origin: the floor makes it a past deadline (0) instead
            // of a negative tv_sec the kernel would refuse.
            speed_clock::configure(0.5f64.to_bits()).expect("factor 0.5");
            let snap = speed_clock::snapshot();
            assert_eq!(
                speed_clock::real_deadline_ns(libc::CLOCK_MONOTONIC, 0),
                0,
                "a deadline before the anchor is clamped to the clock's origin"
            );
            assert_eq!(
                speed_clock::real_deadline_ns(libc::CLOCK_MONOTONIC, snap.mono0 + 500_000_000),
                snap.mono0 + 1_000_000_000,
                "half speed: 500 ms of virtual time is a second of real time"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            assert_eq!(
                speed_clock::real_deadline_ns(libc::CLOCK_MONOTONIC, virtual_deadline),
                virtual_deadline
            );
        }

        #[test]
        fn an_interrupted_wait_reports_the_remainder_in_virtual_time() {
            assert_eq!(remaining_virtual_ns(10_000_000, 2.5), 25_000_000);
            assert_eq!(remaining_virtual_ns(0, 3.0), 0);
            assert_eq!(remaining_virtual_ns(-7, 3.0), 0);
        }

        #[test]
        fn the_vdso_clock_getres_body_answers_the_vdso_abi() {
            let _state = speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(
                lookup("scale-vdso-clock-getres"),
                Some(vdso_clock_getres_hook as *const () as usize as u64)
            );
            let mut res = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(vdso_clock_getres_hook(libc::CLOCK_MONOTONIC, &mut res), 0);
            assert!(res.tv_sec == 0 && res.tv_nsec > 0, "{res:?}");
            assert_eq!(
                vdso_clock_getres_hook(libc::CLOCK_MONOTONIC, std::ptr::null_mut()),
                0,
                "a null res is legal"
            );
            speed_clock::set_errno(44);
            assert_eq!(vdso_clock_getres_hook(99, &mut res), -libc::EINVAL);
            assert_eq!(speed_clock::current_errno(), 44);
            // The resolution is the kernel's own under any factor.
            speed_clock::configure(5.0f64.to_bits()).expect("factor 5");
            let mut scaled = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(
                vdso_clock_getres_hook(libc::CLOCK_MONOTONIC, &mut scaled),
                0
            );
            assert_eq!((scaled.tv_sec, scaled.tv_nsec), (res.tv_sec, res.tv_nsec));
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::lookup;
