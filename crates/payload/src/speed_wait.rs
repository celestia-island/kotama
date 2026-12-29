//! Wait-group hook bodies (Linux x86_64): `nanosleep` and `usleep`, scaled by
//! the one speed state the read group in [`super::speed_clock`] owns.
//!
//! A wait of `d` of virtual time really lasts `d / factor` (never less than a
//! millisecond), so a program that sleeps and then reads its own clock sees the
//! sleep as having taken `d` while the wall clock moved `d / factor`: the two
//! groups agree, which is what makes a speed change look like time itself
//! running faster. The bodies call the raw `clock_nanosleep` syscall, never a
//! libc entry the host might redirect back into them, and allocate nothing.
//! On `EINTR` the remaining real time is reported back in virtual time
//! (real remaining x factor). `select` / `poll` timeouts are not covered.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use speed_clock::NANOS;

    /// Resolve one wait hook body name to its entry address, or `None`.
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-nanosleep" => Some(nanosleep_hook as *const () as usize as u64),
            "scale-usleep" => Some(usleep_hook as *const () as usize as u64),
            _ => None,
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
    /// else the errno.
    fn sleep_round(request_ns: i64, remaining: &mut libc::timespec) -> Result<(), libc::c_int> {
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
                remaining as *mut libc::timespec,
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
    /// remaining time in virtual units.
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
        let mut remaining = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match sleep_round(speed_clock::real_wait_ns(requested_ns), &mut remaining) {
            Ok(()) => 0,
            Err(errno) => {
                if errno == libc::EINTR && !rem.is_null() {
                    let real_remaining = remaining
                        .tv_sec
                        .saturating_mul(NANOS)
                        .saturating_add(remaining.tv_nsec);
                    let (sec, nsec) = speed_clock::split_ns(remaining_virtual_ns(
                        real_remaining,
                        speed_clock::current_factor(),
                    ));
                    // SAFETY: non-null rem pointer supplied by the caller.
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
        fn an_interrupted_wait_reports_the_remainder_in_virtual_time() {
            assert_eq!(remaining_virtual_ns(10_000_000, 2.5), 25_000_000);
            assert_eq!(remaining_virtual_ns(0, 3.0), 0);
            assert_eq!(remaining_virtual_ns(-7, 3.0), 0);
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::lookup;
