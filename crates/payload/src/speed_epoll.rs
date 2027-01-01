//! `epoll` wait hook bodies (Linux x86_64): `epoll_wait`, `epoll_pwait` and
//! `epoll_pwait2`, scaled by the one speed state the read group in
//! [`super::speed_clock`] owns (K5, S2 slice B2).
//!
//! The contract is the multiplex group's ([`super::speed_poll`]), whose
//! timeout arithmetic this module reuses: a timeout of `d` virtual time waits
//! at most `d / factor` of real time, truncated to the call's own resolution
//! and never floored. `epoll_wait` / `epoll_pwait` take whole milliseconds
//! like `poll` (the scaled value clamped to the kernel's `int`) and a
//! negative timeout *is* the infinite wait, handed through. `epoll_pwait2`
//! takes a `const timespec` like `ppoll`: null is the infinite wait, and a
//! negative field or a `tv_nsec` of a second or more is refused by the kernel
//! with `EINVAL` (it does not normalise), so the body hands the original
//! through. The sigmask of `epoll_pwait` / `epoll_pwait2` is handed with the
//! kernel's sigset size, as glibc does; nothing is written back.
//!
//! The bodies call the raw syscalls (`SYS_epoll_wait`, `SYS_epoll_pwait`,
//! `SYS_epoll_pwait2`), never a libc entry the host might redirect back into
//! them, and allocate nothing. glibc's three wrappers are cancellation
//! points; the raw syscalls are not.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::super::speed_clock;
    use super::super::speed_poll::{finish, scaled_poll_ms, scaled_timespec, KERNEL_SIGSET_BYTES};

    /// Resolve one `epoll` hook body name to its entry address, or `None` for a
    /// name the itimer group does not answer either.
    ///
    /// mutate: M70 (the epoll body names are swapped)
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-epoll-wait" => Some(epoll_wait_hook as *const () as usize as u64),
            "scale-epoll-pwait" => Some(epoll_pwait_hook as *const () as usize as u64),
            "scale-epoll-pwait2" => Some(epoll_pwait2_hook as *const () as usize as u64),
            other => super::super::speed_itimer::lookup(other),
        }
    }

    /// `int epoll_wait(int, struct epoll_event *, int, int)`: whole-millisecond
    /// timeout scaled on the way in with no write-back; negative means infinity
    /// and is handed through.
    pub(crate) extern "C" fn epoll_wait_hook(
        epfd: libc::c_int,
        events: *mut libc::epoll_event,
        maxevents: libc::c_int,
        timeout: libc::c_int,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // mutate: M71 (an infinite epoll_wait timeout is scaled instead of handed through)
        let effective = if timeout < 0 {
            timeout
        } else {
            scaled_poll_ms(timeout, speed_clock::current_factor())
        };
        // SAFETY: the event array is the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe { libc::syscall(libc::SYS_epoll_wait, epfd, events, maxevents, effective) };
        finish(rc, saved)
    }

    /// `int epoll_pwait(int, struct epoll_event *, int, int, const sigset_t *)`:
    /// the `epoll_wait` timeout plus a sigmask the kernel applies during the
    /// wait, handed with the kernel's sigset size (glibc passes `_NSIG / 8` as
    /// well; a non-null mask of any other size is `EINVAL`, a null mask is not
    /// size-checked).
    pub(crate) extern "C" fn epoll_pwait_hook(
        epfd: libc::c_int,
        events: *mut libc::epoll_event,
        maxevents: libc::c_int,
        timeout: libc::c_int,
        sigmask: *const libc::sigset_t,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        // mutate: M75 (an infinite epoll_pwait timeout is scaled instead of handed through)
        let effective = if timeout < 0 {
            timeout
        } else {
            scaled_poll_ms(timeout, speed_clock::current_factor())
        };
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_epoll_pwait,
                epfd,
                events,
                maxevents,
                effective,
                sigmask,
                // mutate: M72 (epoll_pwait's sigmask is handed with glibc's sigset size)
                KERNEL_SIGSET_BYTES,
            )
        };
        finish(rc, saved)
    }

    /// `int epoll_pwait2(int, struct epoll_event *, int, const struct timespec *,
    /// const sigset_t *)`: nanosecond timeout scaled on the way in (const, no
    /// write-back), null is the infinite wait, a timespec the kernel refuses is
    /// handed through; the sigmask as in `epoll_pwait`.
    pub(crate) extern "C" fn epoll_pwait2_hook(
        epfd: libc::c_int,
        events: *mut libc::epoll_event,
        maxevents: libc::c_int,
        timeout: *const libc::timespec,
        sigmask: *const libc::sigset_t,
    ) -> libc::c_int {
        let saved = speed_clock::current_errno();
        let mut scaled = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // mutate: M73 (epoll_pwait2's timeout is handed over unscaled)
        let effective = scaled_timespec(timeout, &mut scaled);
        // SAFETY: the pointers are the caller's; the raw syscall answers EFAULT
        // or EINVAL instead of faulting.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_epoll_pwait2,
                epfd,
                events,
                maxevents,
                effective,
                sigmask,
                // mutate: M74 (epoll_pwait2's sigmask is handed with glibc's sigset size)
                KERNEL_SIGSET_BYTES,
            )
        };
        finish(rc, saved)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::speed_poll::{arm_sigusr1, disarm_sigusr1, spawn_killer, SIGUSR1_SEEN};
        use std::io::Write;
        use std::os::unix::io::{AsRawFd, RawFd};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        /// An epoll instance with one registered descriptor that never becomes
        /// ready on its own: the read end of a socket pair with nothing written
        /// to it (the peer is kept alive so the kernel does not report EOF).
        struct Epoll {
            epfd: RawFd,
            _read: UnixStream,
            peer: UnixStream,
        }

        impl Epoll {
            fn new() -> Self {
                let (read, peer) = UnixStream::pair().expect("socket pair");
                // SAFETY: epoll_create1 only opens a descriptor.
                let epfd = unsafe { libc::epoll_create1(0) };
                assert!(epfd >= 0, "epoll_create1");
                let mut event = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: 0x5eed,
                };
                // SAFETY: adding our own descriptor to our own instance.
                let rc = unsafe {
                    libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, read.as_raw_fd(), &mut event)
                };
                assert_eq!(rc, 0, "epoll_ctl");
                Self {
                    epfd,
                    _read: read,
                    peer,
                }
            }

            /// Make the registered descriptor readable.
            fn wake(&mut self) {
                self.peer
                    .write_all(b"x")
                    .expect("make the descriptor readable");
            }
        }

        impl Drop for Epoll {
            fn drop(&mut self) {
                // SAFETY: closing the instance this test opened.
                unsafe {
                    libc::close(self.epfd);
                }
            }
        }

        /// One `epoll_wait` on the instance; the report is `(rc, errno)` plus
        /// the event bits and user data the kernel wrote.
        fn wait(ep: &Epoll, timeout: libc::c_int) -> (libc::c_int, libc::c_int, u32, u64) {
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) = errno_of(|| epoll_wait_hook(ep.epfd, &mut out, 1, timeout));
            (rc, errno, out.events, out.u64)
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

        /// A zero timeout polls without waiting, and a millisecond under
        /// factor 10 truncates to zero as well: the epoll family has no floor
        /// (like poll), and epoll_pwait2's {0, 0} is the same.
        #[test]
        fn zero_and_truncated_timeouts_return_at_once() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let ep = Epoll::new();
            // The millisecond helper itself has no floor: 0 and 1 ms virtual
            // under factor 10 both scale to zero milliseconds.
            assert_eq!(crate::speed_poll::scaled_poll_ms(0, 10.0), 0);
            assert_eq!(crate::speed_poll::scaled_poll_ms(1, 10.0), 0);
            let started = Instant::now();
            let (rc, errno, events, _) = wait(&ep, 0);
            assert_eq!(
                (rc, errno, events),
                (0, 0, 0),
                "epoll_wait(0) polls and returns"
            );
            let (rc, errno, events, _) = wait(&ep, 1);
            assert_eq!(
                (rc, errno, events),
                (0, 0, 0),
                "1 ms virtual under factor 10 truncates to zero"
            );
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) =
                errno_of(|| epoll_pwait_hook(ep.epfd, &mut out, 1, 0, std::ptr::null()));
            assert_eq!((rc, errno), (0, 0), "epoll_pwait(0) polls and returns");
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let (rc, errno) =
                errno_of(|| epoll_pwait2_hook(ep.epfd, &mut out, 1, &ts, std::ptr::null()));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "epoll_pwait2({{0, 0}}) polls and returns"
            );
            assert!(
                started.elapsed() < Duration::from_millis(100),
                "a zero timeout did not wait: {:?}",
                started.elapsed()
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// mutate: M70 (the epoll body names are swapped)
        #[test]
        fn the_epoll_bodies_resolve_by_name_and_through_the_chain() {
            let wait = epoll_wait_hook as *const () as usize as u64;
            let pwait = epoll_pwait_hook as *const () as usize as u64;
            let pwait2 = epoll_pwait2_hook as *const () as usize as u64;
            assert_eq!(lookup("scale-epoll-wait"), Some(wait));
            assert_eq!(lookup("scale-epoll-pwait"), Some(pwait));
            assert_eq!(lookup("scale-epoll-pwait2"), Some(pwait2));
            assert_eq!(
                lookup("scale-poll"),
                None,
                "the multiplex group is not answered here"
            );
            // The read group's lookup chain reaches this module for all three names.
            assert_eq!(speed_clock::lookup("scale-epoll-wait"), Some(wait));
            assert_eq!(speed_clock::lookup("scale-epoll-pwait"), Some(pwait));
            assert_eq!(speed_clock::lookup("scale-epoll-pwait2"), Some(pwait2));
            assert_eq!(speed_clock::lookup("scale-epoll-pwait3"), None);
        }

        fn about_ten_ms(elapsed: Duration, body: &str) {
            assert!(
                (Duration::from_millis(5)..Duration::from_millis(40)).contains(&elapsed),
                "{body}: 100 ms virtual is about 10 ms real: {elapsed:?}"
            );
        }

        /// mutate: M73 (epoll_pwait2's timeout is handed over unscaled)
        /// mutate: M76 (epoll_pwait's timeout is handed over unscaled)
        /// mutate: M77 (epoll_wait's timeout is handed over unscaled)
        #[test]
        fn the_three_bodies_wait_the_scaled_timeout() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let ep = Epoll::new();

            let started = Instant::now();
            let (rc, errno, events, _) = wait(&ep, 100);
            assert_eq!(
                (rc, errno, events),
                (0, 0, 0),
                "epoll_wait times out on an idle descriptor"
            );
            about_ten_ms(started.elapsed(), "epoll_wait");

            let started = Instant::now();
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) =
                errno_of(|| epoll_pwait_hook(ep.epfd, &mut out, 1, 100, std::ptr::null()));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "epoll_pwait times out on an idle descriptor"
            );
            about_ten_ms(started.elapsed(), "epoll_pwait");

            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            let started = Instant::now();
            let (rc, errno) =
                errno_of(|| epoll_pwait2_hook(ep.epfd, &mut out, 1, &ts, std::ptr::null()));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "epoll_pwait2 times out on an idle descriptor"
            );
            about_ten_ms(started.elapsed(), "epoll_pwait2");
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// A negative `epoll_wait` / `epoll_pwait` timeout and a null
        /// `epoll_pwait2` timespec are the infinite wait: nothing scales them,
        /// and only the signal brings each call back.
        ///
        /// mutate: M71 (an infinite epoll_wait timeout is scaled instead of handed through)
        /// mutate: M75 (an infinite epoll_pwait timeout is scaled instead of handed through)
        #[test]
        fn infinite_waits_park_until_the_signal() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let ep = Epoll::new();
            let previous = arm_sigusr1();
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
            let done = Arc::new(AtomicBool::new(false));
            let (killer, sent) =
                spawn_killer(parked_thread, done.clone(), Duration::from_millis(10));

            let (rc, errno, events, _) = wait(&ep, -1);
            assert_eq!(
                (rc, errno, events),
                (-1, libc::EINTR, 0),
                "an infinite epoll_wait parks until the signal"
            );

            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) =
                errno_of(|| epoll_pwait_hook(ep.epfd, &mut out, 1, -1, std::ptr::null()));
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "an infinite epoll_pwait parks until the signal"
            );

            let (rc, errno) = errno_of(|| {
                epoll_pwait2_hook(ep.epfd, &mut out, 1, std::ptr::null(), std::ptr::null())
            });
            assert_eq!(
                (rc, errno),
                (-1, libc::EINTR),
                "a null epoll_pwait2 timespec parks until the signal"
            );

            done.store(true, Ordering::Relaxed);
            killer.join().expect("killer");
            assert!(
                sent.load(Ordering::Relaxed) >= 3,
                "the killer kept signalling: {}",
                sent.load(Ordering::Relaxed)
            );
            disarm_sigusr1(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// `epoll_pwait2` shares `ppoll`'s timespec handling: the kernel does
        /// not normalise an out-of-range `tv_nsec` and refuses a negative field,
        /// and the body hands the original through so the caller sees the same
        /// refusal with or without a sigmask, the timespec untouched.
        #[test]
        fn epoll_pwait2_refuses_a_bad_timespec() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let ep = Epoll::new();
            // SAFETY: a zeroed sigset filled in place.
            let full: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut set);
                set
            };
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
                for mask in [std::ptr::null(), &full] {
                    let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
                    let before = (ts.tv_sec, ts.tv_nsec);
                    let (rc, errno) =
                        errno_of(|| epoll_pwait2_hook(ep.epfd, &mut out, 1, &ts, mask));
                    assert_eq!(
                        (rc, errno),
                        (-1, libc::EINVAL),
                        "tv_sec={} tv_nsec={} mask_null={}",
                        ts.tv_sec,
                        ts.tv_nsec,
                        mask.is_null()
                    );
                    assert_eq!(
                        (ts.tv_sec, ts.tv_nsec),
                        before,
                        "the timespec is left alone"
                    );
                }
            }
            // The kernel's own refusals come through unchanged too.
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) = errno_of(|| epoll_wait_hook(ep.epfd, &mut out, 0, 100));
            assert_eq!(
                (rc, errno),
                (-1, libc::EINVAL),
                "a zero maxevents is refused"
            );
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        /// The sigmask is not merely accepted: held across the wait, it keeps
        /// the killer's signals pending, so the wait still times out (no
        /// EINTR) while the signals are delivered only once the mask is gone.
        ///
        /// mutate: M72 (epoll_pwait's sigmask is handed with glibc's sigset size)
        /// mutate: M74 (epoll_pwait2's sigmask is handed with glibc's sigset size)
        #[test]
        fn epoll_pwait_and_pwait2_hold_the_sigmask_during_the_wait() {
            let _state = locked();
            speed_clock::configure(1.0f64.to_bits()).expect("factor 1");
            let ep = Epoll::new();
            let previous = arm_sigusr1();
            // SAFETY: a zeroed sigset filled in place.
            let full: libc::sigset_t = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut set);
                set
            };
            // SAFETY: this thread's own handle, handed to the killer.
            let parked_thread = unsafe { libc::pthread_self() };
            let done = Arc::new(AtomicBool::new(false));
            let (killer, sent) =
                spawn_killer(parked_thread, done.clone(), Duration::from_millis(10));

            let started = Instant::now();
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) = errno_of(|| epoll_pwait_hook(ep.epfd, &mut out, 1, 150, &full));
            let elapsed = started.elapsed();
            assert_eq!(
                (rc, errno),
                (0, 0),
                "epoll_pwait with a full sigmask times out, not EINTR or EINVAL"
            );
            assert!(
                elapsed >= Duration::from_millis(140),
                "the wait lasted its 150 ms: {elapsed:?}"
            );

            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 150_000_000,
            };
            let (rc, errno) = errno_of(|| epoll_pwait2_hook(ep.epfd, &mut out, 1, &ts, &full));
            assert_eq!(
                (rc, errno),
                (0, 0),
                "epoll_pwait2 with a full sigmask times out, not EINTR or EINVAL"
            );

            done.store(true, Ordering::Relaxed);
            killer.join().expect("killer");
            let sent = sent.load(Ordering::Relaxed);
            assert!(sent >= 3, "signals kept arriving during the waits: {sent}");
            // The signals held during the waits are delivered once the mask is
            // restored: the handler runs before the test looks.
            let deadline = Instant::now() + Duration::from_secs(2);
            while !SIGUSR1_SEEN.load(Ordering::Relaxed) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                SIGUSR1_SEEN.load(Ordering::Relaxed),
                "the held signal is delivered after the wait"
            );
            disarm_sigusr1(previous);
            speed_clock::configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn a_ready_descriptor_returns_at_once_with_its_event() {
            let _state = locked();
            speed_clock::configure(10.0f64.to_bits()).expect("factor 10");
            let mut ep = Epoll::new();
            ep.wake();
            let started = Instant::now();
            let (rc, errno, events, data) = wait(&ep, -1);
            assert_eq!(
                (rc, errno),
                (1, 0),
                "the infinite wait returns the ready descriptor"
            );
            assert_ne!(events & libc::EPOLLIN as u32, 0);
            assert_eq!(data, 0x5eed, "the registered user data comes back");
            assert!(started.elapsed() < Duration::from_millis(100));
            // Level-triggered and never read: a null epoll_pwait2 timespec
            // returns at once as well.
            let mut out: libc::epoll_event = unsafe { std::mem::zeroed() };
            let (rc, errno) = errno_of(|| {
                epoll_pwait2_hook(ep.epfd, &mut out, 1, std::ptr::null(), std::ptr::null())
            });
            assert_eq!((rc, errno), (1, 0));
            let data = out.u64;
            assert_eq!(data, 0x5eed);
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
