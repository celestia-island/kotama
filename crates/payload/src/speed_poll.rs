//! Multiplex-timeout hook bodies (Linux x86_64): `select`, `pselect`, `poll`
//! and `ppoll`, scaled by the one speed state the read group in
//! [`super::speed_clock`] owns (K5, S2 slice B1).
//!
//! A timeout of `d` of virtual time waits at most `d / factor` of real time,
//! truncated to the call's own resolution (microseconds for `select`,
//! nanoseconds for `pselect` / `ppoll`, whole milliseconds for `poll`) and
//! never floored: the one-millisecond floor belongs to the sleep family only
//! (2026-12-30 ruling), so a one-millisecond poll under factor 10 becomes a
//! non-blocking poll. `select` takes its timeout in and out: the kernel writes
//! the real remaining time back on every exit that reached the wait (ready
//! descriptors, expiry, interruption), and the body converts it to virtual
//! units (real × factor). `pselect` / `ppoll` take a `const` timeout and get
//! no write-back. A negative timeout is refused by the kernel with `EINVAL`;
//! the body refuses it the same way and leaves the arguments alone. A null
//! timeout blocks forever and is passed as is.
//!
//! The bodies call the raw syscalls (`SYS_select`, `SYS_pselect6`,
//! `SYS_poll`, `SYS_ppoll`), never a libc entry the host might redirect back
//! into them, and allocate nothing. The kernel's sigset is 8 bytes on this
//! platform while glibc's `sigset_t` is 128: `pselect6` and `ppoll` are
//! handed the kernel size (glibc does the same; any other size is `EINVAL`),
//! and `pselect6` takes the sigmask through a two-word struct. glibc's
//! `select` / `poll` are cancellation points; the raw syscalls are not, so a
//! thread cancelled while parked in a hooked call is cancelled when it returns
//! instead of inside the call.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use speed_clock::NANOS;

    /// The kernel's `sigset_t` size in bytes on this platform (`_NSIG / 8`).
    const KERNEL_SIGSET_BYTES: usize = 8;

    /// Resolve one multiplex hook body name to its entry address, or `None`.
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-select" => Some(select_hook as *const () as usize as u64),
            "scale-pselect" => Some(pselect_hook as *const () as usize as u64),
            "scale-poll" => Some(poll_hook as *const () as usize as u64),
            "scale-ppoll" => Some(ppoll_hook as *const () as usize as u64),
            _ => None,
        }
    }

    /// Real nanoseconds a multiplex timeout of `requested_ns` virtual
    /// nanoseconds may wait: `requested / factor`, truncated, never floored.
    ///
    /// mutate: M50 (the timeout is not scaled) / M55 (the sleep family's one-millisecond floor is applied to multiplex timeouts)
    pub(crate) fn scaled_timeout_ns(requested_ns: i64, factor: f64) -> i64 {
        if factor == 1.0 {
            return requested_ns;
        }
        ((requested_ns.max(0) as f64 / factor) as i64).max(0)
    }

    /// Virtual nanoseconds corresponding to `real_remaining_ns` of real time
    /// the kernel handed back: real × factor, what `select` reports.
    ///
    /// mutate: M51 (the remaining time is reported in real time)
    pub(crate) fn virtual_remaining_ns(real_remaining_ns: i64, factor: f64) -> i64 {
        (real_remaining_ns.max(0) as f64 * factor) as i64
    }

    /// A `timeval` in nanoseconds, saturating; a `tv_usec` beyond its range
    /// (the kernel normalises it) counts as it reads.
    fn timeval_ns(tv: &libc::timeval) -> i64 {
        tv.tv_sec
            .saturating_mul(NANOS)
            .saturating_add(tv.tv_usec.saturating_mul(1000))
    }

    /// Nanoseconds split into a `timeval`; the negative part is clamped away.
    fn ns_to_timeval(ns: i64) -> libc::timeval {
        let ns = ns.max(0);
        libc::timeval {
            tv_sec: (ns / NANOS) as libc::time_t,
            tv_usec: ((ns % NANOS) / 1000) as libc::suseconds_t,
        }
    }

    /// A `timespec` in nanoseconds, or `None` when either field is negative
    /// (the kernel refuses those); saturating on the way.
    fn timespec_ns(ts: &libc::timespec) -> Option<i64> {
        if ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return None;
        }
        Some(ts.tv_sec.saturating_mul(NANOS).saturating_add(ts.tv_nsec))
    }

    /// The scaled timeout a `const timespec` argument becomes: the caller's
    /// pointer when there is nothing to scale (null, or negative the kernel
    /// must refuse), otherwise a scaled copy. `effective` outlives the call.
    fn scaled_timespec(
        timeout: *const libc::timespec,
        scaled: &mut libc::timespec,
    ) -> *const libc::timespec {
        if timeout.is_null() {
            return std::ptr::null();
        }
        // SAFETY: the caller's non-null pointer; a bad one faults here rather
        // than answering EFAULT (the same residue as the wait group).
        let requested = unsafe { *timeout };
        match timespec_ns(&requested) {
            None => timeout,
            Some(requested_ns) => {
                *scaled = libc::timespec {
                    tv_sec: (scaled_timeout_ns(requested_ns, speed_clock::current_factor()) / NANOS)
                        as libc::time_t,
                    tv_nsec: (scaled_timeout_ns(requested_ns, speed_clock::current_factor())
                        % NANOS) as libc::c_long,
                };
                scaled as *const libc::timespec
            }
        }
    }

    /// Turn the C library's raw-syscall return into the C contract: the value
    /// as is on success (with the caller's errno put back), -1 on failure with
    /// the errno the syscall wrapper already set.
    fn finish(rc: i64, saved: libc::c_int) -> libc::c_int {
        if rc >= 0 {
            speed_clock::set_errno(saved);
            rc as libc::c_int
        } else {
            -1
        }
    }

    /// `int select(int, fd_set *, fd_set *, fd_set *, struct timeval *)`: the
    /// timeout is scaled on the way in and the remaining time is written back
    /// in virtual units on every exit where the kernel updated it. A refusal
    /// that never reached the wait (negative timeout) leaves the caller's
    /// `timeval` exactly as it was.
    pub(crate) extern "C" fn select_hook(
        nfds: libc::c_int,
        readfds: *mut libc::fd_set,
        writefds: *mut libc::fd_set,
        exceptfds: *mut libc::fd_set,
        timeout: *mut libc::timeval,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        if timeout.is_null() {
            // SAFETY: the descriptor sets are the caller's pointers; the raw
            // syscall answers EFAULT instead of faulting.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_select,
                    nfds,
                    readfds,
                    writefds,
                    exceptfds,
                    std::ptr::null::<libc::timeval>(),
                )
            };
            return finish(rc, saved);
        }
        // SAFETY: the caller's non-null pointer; a bad one faults here rather
        // than answering EFAULT (the same residue as the wait group).
        let requested = unsafe { *timeout };
        // mutate: M54 (a negative timeout is scaled instead of refused)
        if requested.tv_sec < 0 || requested.tv_usec < 0 {
            speed_clock::set_errno(libc::EINVAL);
            return -1;
        }
        let factor = speed_clock::current_factor();
        let requested_ns = timeval_ns(&requested);
        // mutate: M56 (select's timeout is handed to the kernel in virtual units)
        let mut scaled = ns_to_timeval(scaled_timeout_ns(requested_ns, factor));
        // SAFETY: valid pointers; the raw syscall returns -1 and sets errno.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_select,
                nfds,
                readfds,
                writefds,
                exceptfds,
                &mut scaled as *mut libc::timeval,
            )
        };
        // Only the exits that reached the wait wrote the timeval back.
        if rc >= 0 || speed_clock::current_errno() == libc::EINTR {
            // The kernel wrote the real remaining time; report it in virtual time.
            let remaining = virtual_remaining_ns(timeval_ns(&scaled), factor);
            // SAFETY: the caller's non-null pointer, read above.
            unsafe {
                *timeout = ns_to_timeval(remaining);
            }
        }
        finish(rc, saved)
    }

    /// What `pselect6` takes in place of a sigmask pointer: the pointer and
    /// its size in bytes (0 when there is no mask).
    #[repr(C)]
    struct KernelSigmask {
        mask: *const libc::sigset_t,
        bytes: usize,
    }

    /// `int pselect(int, fd_set *, fd_set *, fd_set *, const struct timespec *,
    /// const sigset_t *)`: the timeout is scaled on the way in (const, no
    /// write-back) and the sigmask goes through the kernel's two-word struct
    /// with the kernel's sigset size.
    pub(crate) extern "C" fn pselect_hook(
        nfds: libc::c_int,
        readfds: *mut libc::fd_set,
        writefds: *mut libc::fd_set,
        exceptfds: *mut libc::fd_set,
        timeout: *const libc::timespec,
        sigmask: *const libc::sigset_t,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        let mut scaled = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let effective = scaled_timespec(timeout, &mut scaled);
        let mask_arg = KernelSigmask {
            mask: sigmask,
            // mutate: M53 (the sigmask is handed to the kernel with glibc's sigset size)
            bytes: if sigmask.is_null() {
                0
            } else {
                KERNEL_SIGSET_BYTES
            },
        };
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pselect6,
                nfds,
                readfds,
                writefds,
                exceptfds,
                effective,
                &mask_arg as *const KernelSigmask,
            )
        };
        finish(rc, saved)
    }

    /// `int poll(struct pollfd *, nfds_t, int)`: whole-millisecond timeout,
    /// scaled on the way in with no write-back; negative means infinity and is
    /// handed through.
    pub(crate) extern "C" fn poll_hook(
        fds: *mut libc::pollfd,
        nfds: libc::nfds_t,
        timeout: libc::c_int,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // mutate: M57 (an infinite poll timeout is scaled instead of handed through)
        let effective = if timeout < 0 {
            timeout
        } else {
            (scaled_timeout_ns(
                i64::from(timeout).saturating_mul(1_000_000),
                speed_clock::current_factor(),
            ) / 1_000_000) as libc::c_int
        };
        // SAFETY: the descriptor array is the caller's; the raw syscall
        // answers EFAULT instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_poll, fds, nfds, effective) };
        finish(rc, saved)
    }

    /// `int ppoll(struct pollfd *, nfds_t, const struct timespec *, const
    /// sigset_t *)`: nanosecond timeout scaled on the way in (const, no
    /// write-back); the sigmask is handed with the kernel's sigset size.
    pub(crate) extern "C" fn ppoll_hook(
        fds: *mut libc::pollfd,
        nfds: libc::nfds_t,
        timeout: *const libc::timespec,
        sigmask: *const libc::sigset_t,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        let mut scaled = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let effective = scaled_timespec(timeout, &mut scaled);
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_ppoll,
                fds,
                nfds,
                effective,
                sigmask,
                // mutate: M58 (ppoll's sigmask is handed with glibc's sigset size)
                KERNEL_SIGSET_BYTES,
            )
        };
        finish(rc, saved)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::io::{AsRawFd, RawFd};
        use std::time::{Duration, Instant};

        /// A descriptor that never becomes ready: the read end of a socket
        /// pair with nothing written to it. The peer is kept alive so the
        /// kernel does not report EOF.
        struct Idle {
            fd: RawFd,
            _read: std::os::unix::net::UnixStream,
            peer: std::os::unix::net::UnixStream,
        }

        impl Idle {
            fn new() -> Self {
                let (read, peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
                Self {
                    fd: read.as_raw_fd(),
                    _read: read,
                    peer,
                }
            }

            fn set(&self) -> libc::fd_set {
                let mut set: libc::fd_set = unsafe { std::mem::zeroed() };
                unsafe { libc::FD_SET(self.fd, &mut set) };
                set
            }

            fn pollfd(&self) -> libc::pollfd {
                libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLIN,
                    revents: 0,
                }
            }
        }

        fn errno_of(run: impl FnOnce() -> libc::c_int) -> (libc::c_int, libc::c_int) {
            speed_clock::set_errno(0);
            let rc = run();
            (rc, speed_clock::current_errno())
        }

        /// `select` on the idle descriptor; the timeval is read back so the
        /// caller can inspect what the body wrote.
        fn select_idle(idle: &Idle, tv: &mut libc::timeval) -> (libc::c_int, libc::c_int) {
            let mut set = idle.set();
            errno_of(|| {
                select_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    tv,
                )
            })
        }

        fn locked() -> std::sync::MutexGuard<'static, ()> {
            speed_clock::TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        /// mutate: M52 (the multiplex body names are swapped)
        #[test]
        fn the_multiplex_bodies_resolve_by_name() {
            assert_eq!(
                lookup("scale-select"),
                Some(select_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-pselect"),
                Some(pselect_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-poll"),
                Some(poll_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-ppoll"),
                Some(ppoll_hook as *const () as usize as u64)
            );
            assert_eq!(lookup("no-such-body"), None);
            assert_eq!(speed_clock::lookup("scale-poll"), lookup("scale-poll"));
        }

        #[test]
        fn a_timeout_is_scaled_without_the_sleep_floor() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            assert_eq!(scaled_timeout_ns(100_000_000, 1.0), 100_000_000);
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            assert_eq!(scaled_timeout_ns(100_000_000, 10.0), 10_000_000);
            assert_eq!(
                scaled_timeout_ns(1_000_000, 10.0),
                100_000,
                "one virtual millisecond is a tenth of a real one, not floored"
            );
            assert_eq!(
                (scaled_timeout_ns(5_000_000, 10.0) / 1_000_000) as libc::c_int,
                0,
                "half a real millisecond is a non-blocking poll"
            );
            assert_eq!(scaled_timeout_ns(-5, 10.0), 0);
            assert_eq!(virtual_remaining_ns(10_000_000, 10.0), 100_000_000);
            assert_eq!(virtual_remaining_ns(-1, 10.0), 0);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// factor 10: a 100 ms virtual timeout on an idle descriptor waits about
        /// 10 ms of real time for all four bodies, and the time the target then
        /// reads has moved about 100 ms.
        #[test]
        fn the_four_bodies_wait_the_scaled_timeout() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let idle = Idle::new();

            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 100_000,
            };
            let started = Instant::now();
            let (rc, errno) = select_idle(&idle, &mut tv);
            let elapsed = started.elapsed();
            assert_eq!(
                (rc, errno),
                (0, 0),
                "select times out on an idle descriptor"
            );
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "select: 100 ms virtual is about 10 ms real: {elapsed:?}"
            );
            assert!(
                timeval_ns(&tv) < 2_000_000,
                "an expired select reports almost no remaining time: {}us",
                tv.tv_usec
            );

            let started = Instant::now();
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                poll_hook(fds.as_mut_ptr(), 1, 100)
            });
            assert_eq!((rc, errno), (0, 0), "poll times out on an idle descriptor");
            assert!(
                started.elapsed() < Duration::from_millis(40),
                "poll: 100 ms virtual is about 10 ms real: {:?}",
                started.elapsed()
            );

            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            let started = Instant::now();
            let (rc, errno) = errno_of(|| {
                let mut set = idle.set();
                pselect_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &ts,
                    std::ptr::null(),
                )
            });
            assert_eq!(
                (rc, errno),
                (0, 0),
                "pselect times out on an idle descriptor"
            );
            assert!(started.elapsed() < Duration::from_millis(40));

            let started = Instant::now();
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                ppoll_hook(fds.as_mut_ptr(), 1, &ts, std::ptr::null())
            });
            assert_eq!((rc, errno), (0, 0), "ppoll times out on an idle descriptor");
            assert!(started.elapsed() < Duration::from_millis(40));
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A ready descriptor returns at once and `select` reports the time it
        /// did not wait in virtual units: the remainder is the whole request
        /// within tolerance, not the scaled real one.
        #[test]
        fn select_reports_the_remaining_time_in_virtual_units() {
            let _state = locked();
            speed_clock::configure(4.0f64.to_bits()).expect("factor 4");
            let mut idle = Idle::new();
            use std::io::Write;
            idle.peer
                .write_all(b"x")
                .expect("make the descriptor readable");
            let mut tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            let (rc, errno) = select_idle(&idle, &mut tv);
            assert_eq!((rc, errno), (1, 0), "the readable descriptor is reported");
            let remaining = timeval_ns(&tv);
            assert!(
                (900_000_000..=1_000_000_000).contains(&remaining),
                "the remainder is the virtual request, not the scaled real one: {remaining}ns"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        extern "C" fn on_sigusr1(_: libc::c_int) {}

        /// A signal interrupt answers -1 / EINTR like the libc wrappers and the
        /// remainder `select` reports stays within the request.
        #[test]
        fn an_interrupted_select_answers_eintr_with_a_virtual_remainder() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let idle = Idle::new();
            let mut set = idle.set();
            let mut tv = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            // A handler in place, or the signal would end the test process.
            // SAFETY: installing a handler is async-signal-safe enough here.
            unsafe {
                libc::signal(
                    libc::SIGUSR1,
                    on_sigusr1 as extern "C" fn(libc::c_int) as libc::sighandler_t,
                );
            }
            // SAFETY: this thread's own handle, handed to the killer.
            let blocked_thread = unsafe { libc::pthread_self() };
            let killer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                // SAFETY: a signal aimed at the thread parked in select.
                unsafe {
                    libc::pthread_kill(blocked_thread, libc::SIGUSR1);
                }
            });
            let (rc, errno) = errno_of(|| {
                select_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut tv,
                )
            });
            killer.join().expect("killer");
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "the interruption is reported"
            );
            let remaining = timeval_ns(&tv);
            assert!(
                (3_000_000_000..=5_000_000_000).contains(&remaining),
                "the remainder is the time not waited: {remaining}ns"
            );
        }

        /// Negative timeouts are refused and the caller's timeval is left
        /// exactly as it was; a zero timeout polls.
        #[test]
        fn negative_timeouts_are_refused_and_leave_the_timeval_alone() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let idle = Idle::new();
            let mut tv = libc::timeval {
                tv_sec: -1,
                tv_usec: 7,
            };
            let (rc, errno) = select_idle(&idle, &mut tv);
            assert_eq!(
                (rc, errno),
                (-1, libc::EINVAL),
                "a negative timeout is refused"
            );
            assert_eq!((tv.tv_sec, tv.tv_usec), (-1, 7), "the timeval is untouched");
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            let (rc, _) = select_idle(&idle, &mut tv);
            assert_eq!(rc, 0, "a zero timeout polls and reports no descriptor");
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A negative `poll` timeout is infinity: the body hands it through,
        /// so a signal interrupt is what ends the wait (-1 / EINTR), not an
        /// immediate scaled-to-zero return.
        #[test]
        fn an_infinite_poll_timeout_is_handed_through() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let idle = Idle::new();
            // SAFETY: a handler in place, or the signal would end the process.
            unsafe {
                libc::signal(
                    libc::SIGUSR1,
                    on_sigusr1 as extern "C" fn(libc::c_int) as libc::sighandler_t,
                );
            }
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
            let killer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                // SAFETY: a signal aimed at the thread parked in poll.
                unsafe {
                    libc::pthread_kill(parked_thread, libc::SIGUSR1);
                }
            });
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                poll_hook(fds.as_mut_ptr(), 1, -1)
            });
            killer.join().expect("killer");
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "an infinite poll parks until the signal, then answers EINTR"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The sigmask reaches the kernel with its own sigset size: a pselect
        /// / ppoll that blocks everything still times out normally instead of
        /// being refused with EINVAL.
        #[test]
        fn pselect_and_ppoll_hand_the_sigmask_to_the_kernel() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let idle = Idle::new();
            // SAFETY: a zeroed sigset filled in place.
            let full: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut set);
                set
            };
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            };
            let (rc, errno) = errno_of(|| {
                let mut set = idle.set();
                pselect_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &ts,
                    &full,
                )
            });
            assert_eq!(
                (rc, errno),
                (0, 0),
                "pselect with a full sigmask times out, not EINVAL"
            );
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                ppoll_hook(fds.as_mut_ptr(), 1, &ts, &full)
            });
            assert_eq!(
                (rc, errno),
                (0, 0),
                "ppoll with a full sigmask times out, not EINVAL"
            );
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
