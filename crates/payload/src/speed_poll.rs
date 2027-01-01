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
//! no write-back. A negative `timeval` / `timespec` is refused by the kernel
//! with `EINVAL`; the body answers the same way and leaves the arguments alone.
//! A null timeout blocks forever and is passed as is — and for `poll` a
//! negative timeout *is* the infinite wait, so it is passed through too.
//!
//! The bodies call the raw syscalls (`SYS_select`, `SYS_pselect6`,
//! `SYS_poll`, `SYS_ppoll`), never a libc entry the host might redirect back
//! into them, and allocate nothing. The kernel's sigset is 8 bytes on this
//! platform while glibc's `sigset_t` is 128: `pselect6` and `ppoll` are
//! handed the kernel size (glibc does the same; with a non-null mask any other size
//! is `EINVAL`),
//! and `pselect6` takes the sigmask through a two-word struct. glibc's four
//! wrappers are cancellation points; the raw syscalls are not, so a thread
//! cancelled while parked in a hooked call is cancelled when it returns
//! instead of inside the call. The epoll group ([`super::speed_epoll`]) and
//! the itimer group ([`super::speed_itimer`]) reuse the timeout arithmetic and
//! the sigset size from here.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use speed_clock::NANOS;

    /// The kernel's `sigset_t` size in bytes on this platform (`_NSIG / 8`).
    pub(crate) const KERNEL_SIGSET_BYTES: usize = 8;

    /// Resolve one multiplex hook body name to its entry address, or `None` for
    /// a name the epoll group does not answer either.
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-select" => Some(select_hook as *const () as usize as u64),
            "scale-pselect" => Some(pselect_hook as *const () as usize as u64),
            "scale-poll" => Some(poll_hook as *const () as usize as u64),
            "scale-ppoll" => Some(ppoll_hook as *const () as usize as u64),
            other => super::super::speed_epoll::lookup(other),
        }
    }

    /// Real nanoseconds a multiplex (or itimer) timeout of `requested_ns` virtual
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
    /// the kernel handed back: real × factor, what `select` and the itimer
    /// bodies report.
    ///
    /// mutate: M51 (the remaining time is reported in real time)
    pub(crate) fn virtual_remaining_ns(real_remaining_ns: i64, factor: f64) -> i64 {
        (real_remaining_ns.max(0) as f64 * factor) as i64
    }

    /// A `timeval` in nanoseconds, saturating; a `tv_usec` beyond its range
    /// (the kernel normalises it) counts as it reads.
    pub(crate) fn timeval_ns(tv: &libc::timeval) -> i64 {
        tv.tv_sec
            .saturating_mul(NANOS)
            .saturating_add(tv.tv_usec.saturating_mul(1000))
    }

    /// Nanoseconds split into a `timeval`; the negative part is clamped away.
    pub(crate) fn ns_to_timeval(ns: i64) -> libc::timeval {
        let ns = ns.max(0);
        libc::timeval {
            tv_sec: (ns / NANOS) as libc::time_t,
            tv_usec: ((ns % NANOS) / 1000) as libc::suseconds_t,
        }
    }

    /// A `timespec` in nanoseconds, or `None` when the kernel refuses it
    /// (a negative field, or a `tv_nsec` of a second or more — unlike `select`'s
    /// `timeval`, `pselect` / `ppoll` do not normalise but answer `EINVAL`);
    /// saturating on the way.
    fn timespec_ns(ts: &libc::timespec) -> Option<i64> {
        // mutate: M61 (an out-of-range tv_nsec is normalised instead of left for the kernel to refuse)
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= NANOS {
            return None;
        }
        Some(ts.tv_sec.saturating_mul(NANOS).saturating_add(ts.tv_nsec))
    }

    /// The scaled timeout a `const timespec` argument becomes: the caller's
    /// pointer when there is nothing to scale (null, or a timeout the kernel
    /// refuses — a negative field or an out-of-range `tv_nsec`), otherwise a
    /// scaled copy. `effective` outlives the call.
    pub(crate) fn scaled_timespec(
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
                // One read of the factor: two reads could straddle a reconfigure
                // and pair a second from one generation with a nanosecond from the next.
                let factor = speed_clock::current_factor();
                let scaled_ns = scaled_timeout_ns(requested_ns, factor);
                *scaled = libc::timespec {
                    tv_sec: (scaled_ns / NANOS) as libc::time_t,
                    tv_nsec: (scaled_ns % NANOS) as libc::c_long,
                };
                scaled as *const libc::timespec
            }
        }
    }

    /// Turn the C library's raw-syscall return into the C contract: the value
    /// as is on success (with the caller's errno put back), -1 on failure with
    /// the errno the syscall wrapper already set.
    pub(crate) fn finish(rc: i64, saved: libc::c_int) -> libc::c_int {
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
        // The kernel writes the remaining time back on the ready, expiry and
        // interruption exits; POSIX leaves a refused call's timeout unspecified,
        // so the body converts only those three.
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

    /// The `poll` / `epoll_wait` / `epoll_pwait` timeout after scaling: whole milliseconds, truncated, and
    /// clamped to the kernel's `int` — under a slowing factor (below 1) the
    /// scaled wait can exceed it, and an unclamped cast would wrap negative
    /// and turn a finite timeout into an infinite one.
    pub(crate) fn scaled_poll_ms(timeout: libc::c_int, factor: f64) -> libc::c_int {
        let scaled_ms =
            scaled_timeout_ns(i64::from(timeout).saturating_mul(1_000_000), factor) / 1_000_000;
        // mutate: M60 (a scaled poll timeout beyond the kernel's int is handed over unclamped)
        scaled_ms.clamp(0, i64::from(libc::c_int::MAX)) as libc::c_int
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
            scaled_poll_ms(timeout, speed_clock::current_factor())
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
    pub(crate) mod tests {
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

        /// Under a slowing factor the scaled `poll` timeout can exceed the
        /// kernel's `int`: it is clamped, never wrapped into a negative (infinite)
        /// wait.
        #[test]
        fn a_poll_timeout_beyond_the_kernel_int_is_clamped_not_wrapped() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            assert_eq!(scaled_poll_ms(100, 1.0), 100);
            speed_clock::configure(0.5f64.to_bits()).expect("factor 0.5 slows time down");
            assert_eq!(scaled_poll_ms(100, 0.5), 200);
            assert_eq!(
                scaled_poll_ms(libc::c_int::MAX, 0.5),
                libc::c_int::MAX,
                "twice INT_MAX milliseconds clamps to INT_MAX, not -2"
            );
            assert!(scaled_poll_ms(2_000_000_000, 0.5) > 0);
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            assert_eq!(scaled_poll_ms(100, 10.0), 10);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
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
        /// 10 ms of real time for all four bodies.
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
            let elapsed = started.elapsed();
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "poll: 100 ms virtual is about 10 ms real: {elapsed:?}"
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
            let elapsed = started.elapsed();
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "pselect: 100 ms virtual is about 10 ms real: {elapsed:?}"
            );

            let started = Instant::now();
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                ppoll_hook(fds.as_mut_ptr(), 1, &ts, std::ptr::null())
            });
            assert_eq!((rc, errno), (0, 0), "ppoll times out on an idle descriptor");
            let elapsed = started.elapsed();
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "ppoll: 100 ms virtual is about 10 ms real: {elapsed:?}"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A descriptor that becomes ready after a tenth of the (real) wait
        /// makes `select` return early and report the time it did not wait in
        /// virtual units: the remainder is well below the untouched request and
        /// still about four times the real time it did wait, not the real one.
        #[test]
        fn select_reports_the_remaining_time_in_virtual_units() {
            let _state = locked();
            speed_clock::configure(4.0f64.to_bits()).expect("factor 4");
            let idle = Idle::new();
            let mut peer = idle.peer.try_clone().expect("clone the peer");
            let writer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                use std::io::Write;
                peer.write_all(b"x").expect("make the descriptor readable");
            });
            let mut tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            let started = Instant::now();
            let (rc, errno) = select_idle(&idle, &mut tv);
            let waited = started.elapsed();
            writer.join().expect("writer");
            assert_eq!((rc, errno), (1, 0), "the readable descriptor is reported");
            // The scaled wait was 250 ms of real time; the ready came at 100 ms.
            assert!(
                waited < Duration::from_millis(240),
                "select returned when the descriptor became ready, not at expiry: {waited:?}"
            );
            let remaining = timeval_ns(&tv);
            assert!(
                (400_000_000..700_000_000).contains(&remaining),
                "the remainder is the virtual time not waited (about 150 ms real x 4), neither the untouched request nor the real remainder: {remaining}ns"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        pub(crate) static SIGUSR1_SEEN: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);

        extern "C" fn on_sigusr1(_: libc::c_int) {
            SIGUSR1_SEEN.store(true, std::sync::atomic::Ordering::Relaxed);
        }

        /// Install the SIGUSR1 handler with `sigaction` (no `SA_RESTART`) and
        /// return the previous disposition so the test can put it back.
        pub(crate) fn arm_sigusr1() -> libc::sigaction {
            // SAFETY: a zeroed sigaction filled in place; the handler is a plain C fn.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_sigusr1 as extern "C" fn(libc::c_int) as usize;
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: installing a handler for SIGUSR1 only.
            unsafe {
                libc::sigaction(libc::SIGUSR1, &action, &mut previous);
            }
            SIGUSR1_SEEN.store(false, std::sync::atomic::Ordering::Relaxed);
            previous
        }

        /// Put the caller's SIGUSR1 disposition back.
        pub(crate) fn disarm_sigusr1(previous: libc::sigaction) {
            // SAFETY: restoring a disposition that was in place before.
            unsafe {
                libc::sigaction(libc::SIGUSR1, &previous, std::ptr::null_mut());
            }
        }

        /// What the killer reports back: how many signals it sent.
        type Sent = std::sync::Arc<std::sync::atomic::AtomicUsize>;

        /// A helper that keeps signalling the parked thread every `interval`
        /// until the wait has returned: a signal that lands before the thread
        /// enters the syscall must not leave the wait running forever. The
        /// `done` flag is checked again after each sleep, so no signal is sent
        /// once the wait is over. The first signal goes out at once.
        pub(crate) fn spawn_killer(
            parked_thread: libc::pthread_t,
            done: std::sync::Arc<std::sync::atomic::AtomicBool>,
            interval: Duration,
        ) -> (std::thread::JoinHandle<()>, Sent) {
            let sent = Sent::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = sent.clone();
            let handle = std::thread::spawn(move || {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    // SAFETY: a signal aimed at the thread parked in the wait.
                    unsafe {
                        libc::pthread_kill(parked_thread, libc::SIGUSR1);
                    }
                    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    std::thread::sleep(interval);
                }
            });
            (handle, sent)
        }

        /// `pselect` / `ppoll` do not normalise an out-of-range `tv_nsec` like
        /// `select` does: the kernel refuses it with `EINVAL` and the body
        /// hands the original through, so a caller sees the same refusal with
        /// or without a sigmask.
        #[test]
        fn pselect_and_ppoll_refuse_an_out_of_range_tv_nsec() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let idle = Idle::new();
            // SAFETY: a zeroed sigset filled in place.
            let full: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut set);
                set
            };
            for tv_nsec in [NANOS, 2 * NANOS + 5] {
                let ts = libc::timespec { tv_sec: 0, tv_nsec };
                for sigmask in [std::ptr::null(), &full as *const libc::sigset_t] {
                    let (rc, errno) = errno_of(|| {
                        let mut set = idle.set();
                        pselect_hook(
                            idle.fd + 1,
                            &mut set,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            &ts,
                            sigmask,
                        )
                    });
                    assert_eq!(
                        (rc, errno),
                        (-1, libc::EINVAL),
                        "pselect refuses tv_nsec={tv_nsec}"
                    );
                    let (rc, errno) = errno_of(|| {
                        let mut fds = [idle.pollfd()];
                        ppoll_hook(fds.as_mut_ptr(), 1, &ts, sigmask)
                    });
                    assert_eq!(
                        (rc, errno),
                        (-1, libc::EINVAL),
                        "ppoll refuses tv_nsec={tv_nsec}"
                    );
                }
            }
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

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
            let previous = arm_sigusr1();
            // SAFETY: this thread's own handle, handed to the killer.
            let blocked_thread = unsafe { libc::pthread_self() };
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (killer, _sent) =
                spawn_killer(blocked_thread, done.clone(), Duration::from_millis(50));
            let (rc, errno) = errno_of(|| {
                select_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut tv,
                )
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            killer.join().expect("killer");
            disarm_sigusr1(previous);
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "the interruption is reported"
            );
            let remaining = timeval_ns(&tv);
            assert!(
                (3_000_000_000..5_000_000_000).contains(&remaining),
                "the remainder is the time not waited, strictly below the untouched request: {remaining}ns"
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
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: -1,
            };
            let (rc, errno) = select_idle(&idle, &mut tv);
            assert_eq!(
                (rc, errno),
                (-1, libc::EINVAL),
                "a negative tv_usec is refused too"
            );
            assert_eq!((tv.tv_sec, tv.tv_usec), (0, -1), "the timeval is untouched");
            let negative = libc::timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
            let (rc, errno) = errno_of(|| {
                let mut set = idle.set();
                pselect_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &negative,
                    std::ptr::null(),
                )
            });
            assert_eq!(
                (rc, errno),
                (-1, libc::EINVAL),
                "pselect hands a negative timespec to the kernel"
            );
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                ppoll_hook(fds.as_mut_ptr(), 1, &negative, std::ptr::null())
            });
            assert_eq!(
                (rc, errno),
                (-1, libc::EINVAL),
                "ppoll hands a negative timespec to the kernel"
            );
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
            let previous = arm_sigusr1();
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (killer, _sent) =
                spawn_killer(parked_thread, done.clone(), Duration::from_millis(50));
            let (rc, errno) = errno_of(|| {
                let mut fds = [idle.pollfd()];
                poll_hook(fds.as_mut_ptr(), 1, -1)
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            killer.join().expect("killer");
            disarm_sigusr1(previous);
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
            let previous = arm_sigusr1();
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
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
            // The mask is in force for the wait and lifted after it: signals
            // that land while parked are held, so the wait times out instead
            // of answering EINTR, and the handler runs once the mask is
            // restored. Factor 1 and a 150 ms wait give the killer (first
            // signal at once, then every 10 ms) time to land several signals
            // inside the window; the count proves at least one was sent before
            // the wait returned.
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let held = libc::timespec {
                tv_sec: 0,
                tv_nsec: 150_000_000,
            };
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (killer, sent) =
                spawn_killer(parked_thread, done.clone(), Duration::from_millis(10));
            let (rc, errno) = errno_of(|| {
                let mut set = idle.set();
                pselect_hook(
                    idle.fd + 1,
                    &mut set,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &held,
                    &full,
                )
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            killer.join().expect("killer");
            assert_eq!(
                (rc, errno),
                (0, 0),
                "a blocked SIGUSR1 does not interrupt the pselect"
            );
            assert!(
                sent.load(std::sync::atomic::Ordering::Relaxed) >= 3,
                "several signals landed inside the 150 ms wait: {}",
                sent.load(std::sync::atomic::Ordering::Relaxed)
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while !SIGUSR1_SEEN.load(std::sync::atomic::Ordering::Relaxed) {
                assert!(
                    Instant::now() < deadline,
                    "the held signal is delivered once the mask is restored"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
            disarm_sigusr1(previous);
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::{
    finish, lookup, ns_to_timeval, scaled_poll_ms, scaled_timeout_ns, scaled_timespec, timeval_ns,
    virtual_remaining_ns, KERNEL_SIGSET_BYTES,
};

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::tests::{arm_sigusr1, disarm_sigusr1, spawn_killer, SIGUSR1_SEEN};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn lookup(_name: &str) -> Option<u64> {
    None
}
