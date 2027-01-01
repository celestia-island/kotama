//! Read-group clock hook bodies and the one scale state they share (Linux x86_64).
//!
//! Three libc-ABI bodies (`time`, `gettimeofday`, `clock_gettime`) read one state: a
//! positive finite factor and the anchors sampled when it is configured (the real
//! monotonic value and the real realtime value). Virtual time is anchor + factor x
//! (real monotonic - anchor); the realtime APIs and the monotonic API both derive
//! from the same monotonic elapsed, so they agree and stay monotonic within one
//! configuration (calling ScaleClock again re-anchors, so the virtual clocks jump
//! back to the real ones by design); factor 1 takes the real path unchanged. The
//! bodies call the raw syscall, never the hooked libc/vDSO entry, and allocate
//! nothing. Only CLOCK_REALTIME and CLOCK_MONOTONIC are scaled; any other clock id
//! passes through to the real syscall. The state is read through a seq-lock so a body
//! running during a reconfigure never mixes fields from two generations.
//!
//! Three more bodies speak the **vDSO ABI** for the vDSO entry hooks (K4 slice 4,
//! `scale-vdso-clock-gettime` / `scale-vdso-gettimeofday` / `scale-vdso-time`): the
//! kernel's vDSO answers 0 or a negative errno in the return and never touches
//! errno (`__vdso_time` answers `time_t`, -1 on failure) — measured against the live
//! vDSO, and different from the libc ABI of the three bodies above. They share the
//! same state and scaling; the wait group's `scale-vdso-clock-getres` is the fourth.
//!
//! Only Linux x86_64 has these bodies; other targets declare no `Hook` capability.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use std::sync::atomic::{fence, AtomicI64, AtomicU64, Ordering};
    use std::sync::Mutex;

    pub(crate) const NANOS: i64 = 1_000_000_000;
    const ONE: u64 = 0x3ff0_0000_0000_0000; // 1.0 f64 bits

    static STATE_LOCK: Mutex<()> = Mutex::new(());
    static SEQ: AtomicU64 = AtomicU64::new(0);
    static FACTOR_BITS: AtomicU64 = AtomicU64::new(ONE);
    static ANCHOR_MONO_NS: AtomicI64 = AtomicI64::new(0);
    static ANCHOR_REAL_NS: AtomicI64 = AtomicI64::new(0);

    #[derive(Clone, Copy)]
    pub(crate) struct Snapshot {
        pub(crate) factor: f64,
        pub(crate) mono0: i64,
        pub(crate) real0: i64,
    }

    pub(crate) fn set_errno(errno: libc::c_int) {
        // SAFETY: libc's errno location is valid on the calling thread.
        unsafe {
            *libc::__errno_location() = errno;
        }
    }

    pub(crate) fn current_errno() -> libc::c_int {
        // SAFETY: libc's errno location is valid on the calling thread.
        unsafe { *libc::__errno_location() }
    }

    pub(crate) fn real_ns(clockid: libc::clockid_t) -> Result<i64, libc::c_int> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid timespec pointer; the raw syscall returns -1 and sets errno.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_clock_gettime,
                clockid,
                &mut ts as *mut libc::timespec,
            )
        };
        if rc == 0 {
            Ok(ts.tv_sec * NANOS + ts.tv_nsec)
        } else {
            // SAFETY: errno location is valid on the calling thread.
            Err(unsafe { *libc::__errno_location() })
        }
    }

    /// Split nanoseconds into whole seconds and the remainder below a second.
    ///
    /// mutate: M24 (the remainder is dropped instead of carried).
    pub(crate) fn split_ns(ns: i64) -> (i64, i64) {
        (ns.div_euclid(NANOS), ns.rem_euclid(NANOS))
    }

    /// How long a wait of `requested_ns` of virtual time really lasts under the
    /// current factor: `requested / factor`, never below a millisecond so a
    /// zero-length result still yields the CPU once. The wait group shares the
    /// read group's one state, so a loop that sleeps and reads its own clock sees
    /// consistent time.
    ///
    /// mutate: M1 (the wait is not scaled) / M6 (the floor is dropped) / M7 (a negative
    /// wait is not clamped).
    pub(crate) fn real_wait_ns(requested_ns: i64) -> i64 {
        let factor = snapshot().factor;
        if factor == 1.0 {
            return requested_ns.max(0);
        }
        let scaled = (requested_ns.max(0) as f64 / factor) as i64;
        scaled.max(1_000_000)
    }

    /// The real absolute time that corresponds to a virtual absolute time
    /// `virtual_ns` on `clockid`: the inverse of the read group's mapping, for
    /// `clock_nanosleep(..., TIMER_ABSTIME, ...)`. Only CLOCK_REALTIME and
    /// CLOCK_MONOTONIC are mapped (a realtime deadline is anchored on `real0`,
    /// a monotonic one on `mono0`; a foreign clock id never reaches it); factor 1
    /// returns the time untouched.
    /// The answer is never negative: under a factor below 1 a virtual deadline
    /// older than the anchor maps before the clock's origin, which is a
    /// deadline already past — 0 is the origin, always in the past, so the
    /// kernel answers at once instead of refusing a negative `tv_sec`.
    ///
    /// mutate: M40 (the absolute deadline is not inverted: the factor is applied
    /// the same way round as the read group instead of divided out) / M41 (the
    /// floor is dropped).
    pub(crate) fn real_deadline_ns(clockid: libc::clockid_t, virtual_ns: i64) -> i64 {
        let snap = snapshot();
        if snap.factor == 1.0 {
            return virtual_ns;
        }
        let anchor = if clockid == libc::CLOCK_REALTIME {
            snap.real0
        } else {
            snap.mono0
        };
        let delta = (virtual_ns.saturating_sub(anchor) as f64) / snap.factor;
        // mutate: M41 (the floor is dropped)
        anchor.saturating_add(delta as i64).max(0)
    }

    /// One consistent (factor, anchors) generation. The writer holds `STATE_LOCK`
    /// and flips `SEQ` to odd before its stores and back to even after; a reader
    /// retries if the sequence changed under it.
    pub(crate) fn snapshot() -> Snapshot {
        loop {
            let seq = SEQ.load(Ordering::SeqCst);
            if seq & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let factor = f64::from_bits(FACTOR_BITS.load(Ordering::Relaxed));
            let mono0 = ANCHOR_MONO_NS.load(Ordering::Relaxed);
            let real0 = ANCHOR_REAL_NS.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            // mutate: M25 (a snapshot torn by a concurrent reconfigure is returned).
            if SEQ.load(Ordering::SeqCst) == seq {
                return Snapshot {
                    factor,
                    mono0,
                    real0,
                };
            }
        }
    }

    /// The virtual monotonic reading for a test that needs the virtual "now"
    /// the read group's body answers (the S4 POSIX timer tests arm absolute
    /// deadlines against it).
    #[cfg(test)]
    pub(crate) fn virtual_now_ns() -> Result<i64, libc::c_int> {
        virtual_monotonic_ns(snapshot())
    }

    /// The virtual "now" on either wall clock, for tests that arm a
    /// deadline on the realtime clock through the same mapping.
    #[cfg(test)]
    pub(crate) fn virtual_now_on(clockid: libc::clockid_t) -> Result<i64, libc::c_int> {
        let snap = snapshot();
        if clockid == libc::CLOCK_REALTIME {
            virtual_realtime_ns(snap)
        } else {
            virtual_monotonic_ns(snap)
        }
    }

    fn virtual_monotonic_ns(snap: Snapshot) -> Result<i64, libc::c_int> {
        let current = real_ns(libc::CLOCK_MONOTONIC)?;
        if snap.factor == 1.0 {
            return Ok(current);
        }
        // mutate: M20 (the monotonic reading is not scaled) / M21 (the monotonic
        // reading is scaled from the realtime anchor).
        let anchor = snap.mono0 as f64;
        Ok((anchor + snap.factor * (current as f64 - anchor)) as i64)
    }

    fn virtual_realtime_ns(snap: Snapshot) -> Result<i64, libc::c_int> {
        if snap.factor == 1.0 {
            return real_ns(libc::CLOCK_REALTIME);
        }
        let current = real_ns(libc::CLOCK_MONOTONIC)?;
        // mutate: M22 (the realtime reading is scaled from the monotonic anchor).
        let mono0 = snap.mono0 as f64;
        let real0 = snap.real0 as f64;
        Ok((real0 + snap.factor * (current as f64 - mono0)) as i64)
    }

    /// Set the factor and sample the anchors; a non-positive or non-finite factor
    /// leaves the state untouched. Writers serialize on `STATE_LOCK` and publish
    /// atomically through `SEQ`.
    pub(crate) fn configure(factor_bits: u64) -> Result<(), String> {
        let factor = f64::from_bits(factor_bits);
        if !factor.is_finite() || factor <= 0.0 {
            return Err(format!(
                "scale-clock factor must be positive and finite, got {factor}"
            ));
        }
        let mono = real_ns(libc::CLOCK_MONOTONIC)
            .map_err(|errno| format!("clock_gettime(CLOCK_MONOTONIC): errno {errno}"))?;
        let real = real_ns(libc::CLOCK_REALTIME)
            .map_err(|errno| format!("clock_gettime(CLOCK_REALTIME): errno {errno}"))?;
        let _writer = STATE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        SEQ.fetch_add(1, Ordering::SeqCst);
        ANCHOR_MONO_NS.store(mono, Ordering::Relaxed);
        ANCHOR_REAL_NS.store(real, Ordering::Relaxed);
        FACTOR_BITS.store(factor_bits, Ordering::Relaxed);
        SEQ.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Resolve one speed hook body name to its entry address, or `None`.
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-clock-gettime" => Some(clock_gettime_hook as *const () as usize as u64),
            "scale-gettimeofday" => Some(gettimeofday_hook as *const () as usize as u64),
            "scale-time" => Some(time_hook as *const () as usize as u64),
            "scale-vdso-clock-gettime" => {
                Some(vdso_clock_gettime_hook as *const () as usize as u64)
            }
            "scale-vdso-gettimeofday" => Some(vdso_gettimeofday_hook as *const () as usize as u64),
            "scale-vdso-time" => Some(vdso_time_hook as *const () as usize as u64),
            other => super::super::speed_wait::lookup(other),
        }
    }

    pub(crate) extern "C" fn clock_gettime_hook(
        clockid: libc::clockid_t,
        out: *mut libc::timespec,
    ) -> libc::c_int {
        if out.is_null() {
            set_errno(libc::EFAULT);
            return -1;
        }
        let snap = snapshot();
        let ns = match clockid {
            // mutate: M23 (a foreign clock id is scaled like the monotonic one).
            libc::CLOCK_REALTIME => virtual_realtime_ns(snap),
            libc::CLOCK_MONOTONIC => virtual_monotonic_ns(snap),
            other => real_ns(other),
        };
        match ns {
            Ok(ns) => {
                let (sec, nsec) = split_ns(ns);
                // SAFETY: non-null out pointer supplied by the caller.
                unsafe {
                    (*out).tv_sec = sec;
                    (*out).tv_nsec = nsec;
                }
                0
            }
            Err(errno) => {
                set_errno(errno);
                -1
            }
        }
    }

    pub(crate) extern "C" fn gettimeofday_hook(
        tv: *mut libc::timeval,
        tz: *mut libc::c_void,
    ) -> libc::c_int {
        let snap = snapshot();
        let ns = match virtual_realtime_ns(snap) {
            Ok(ns) => ns,
            Err(errno) => {
                set_errno(errno);
                return -1;
            }
        };
        if !tv.is_null() {
            let (sec, nsec) = split_ns(ns);
            // SAFETY: non-null timeval pointer supplied by the caller.
            unsafe {
                (*tv).tv_sec = sec;
                (*tv).tv_usec = nsec / 1000;
            }
        }
        if !tz.is_null() {
            // The timezone argument is obsolete: zero it so a non-null pointer still
            // receives a deterministic value (two c_ints on this platform ABI).
            // SAFETY: pointer supplied by the caller; size_of two c_ints.
            unsafe {
                std::ptr::write_bytes(tz as *mut u8, 0, 8);
            }
        }
        0
    }

    pub(crate) extern "C" fn time_hook(out: *mut libc::time_t) -> libc::time_t {
        let snap = snapshot();
        let ns = match virtual_realtime_ns(snap) {
            Ok(ns) => ns,
            Err(errno) => {
                set_errno(errno);
                return -1;
            }
        };
        let sec = ns.div_euclid(NANOS);
        if !out.is_null() {
            // SAFETY: non-null time_t pointer supplied by the caller.
            unsafe {
                *out = sec;
            }
        }
        sec
    }

    /// vDSO clock_gettime ABI: returns 0 or a negative errno, never touches
    /// errno. The shared scale state and the foreign-clock passthrough are the
    /// same as the libc body.
    // mutate: M26 (the vDSO clock_gettime body answers -1 instead of -errno) / M27 (the vDSO body leaves the caller's errno changed)
    pub(crate) extern "C" fn vdso_clock_gettime_hook(
        clockid: libc::clockid_t,
        out: *mut libc::timespec,
    ) -> libc::c_int {
        let saved = current_errno();
        if out.is_null() {
            return -libc::EFAULT;
        }
        let snap = snapshot();
        let ns = match clockid {
            libc::CLOCK_REALTIME => virtual_realtime_ns(snap),
            libc::CLOCK_MONOTONIC => virtual_monotonic_ns(snap),
            other => real_ns(other),
        };
        match ns {
            Ok(ns) => {
                let (sec, nsec) = split_ns(ns);
                // SAFETY: non-null out pointer supplied by the caller.
                unsafe {
                    (*out).tv_sec = sec;
                    (*out).tv_nsec = nsec;
                }
                set_errno(saved);
                0
            }
            Err(errno) => {
                set_errno(saved);
                -errno
            }
        }
    }

    /// vDSO gettimeofday ABI: returns 0 or a negative errno and leaves errno
    /// alone. A null tv is accepted, and a non-null obsolete timezone is zeroed.
    pub(crate) extern "C" fn vdso_gettimeofday_hook(
        tv: *mut libc::timeval,
        tz: *mut libc::c_void,
    ) -> libc::c_int {
        let saved = current_errno();
        let snap = snapshot();
        let ns = match virtual_realtime_ns(snap) {
            Ok(ns) => ns,
            Err(errno) => {
                set_errno(saved);
                return -errno;
            }
        };
        if !tv.is_null() {
            let (sec, nsec) = split_ns(ns);
            // SAFETY: non-null timeval pointer supplied by the caller.
            unsafe {
                (*tv).tv_sec = sec;
                (*tv).tv_usec = nsec / 1000;
            }
        }
        if !tz.is_null() {
            // SAFETY: pointer supplied by the caller; size_of two c_ints.
            unsafe {
                std::ptr::write_bytes(tz as *mut u8, 0, 8);
            }
        }
        set_errno(saved);
        0
    }

    /// vDSO time ABI: returns time_t; -1 when the clock cannot be read, with
    /// errno left as the caller had it. A non-null out pointer receives the same
    /// value as the return.
    // mutate: M28 (the vDSO time body ignores the caller's out pointer)
    pub(crate) extern "C" fn vdso_time_hook(out: *mut libc::time_t) -> libc::time_t {
        let saved = current_errno();
        let snap = snapshot();
        let ns = match virtual_realtime_ns(snap) {
            Ok(ns) => ns,
            Err(_errno) => {
                set_errno(saved);
                return -1;
            }
        };
        let sec = ns.div_euclid(NANOS);
        if !out.is_null() {
            // SAFETY: non-null time_t pointer supplied by the caller.
            unsafe {
                *out = sec;
            }
        }
        set_errno(saved);
        sec
    }

    /// Serializes the tests that reconfigure the one global speed state.
    #[cfg(test)]
    pub(crate) static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(test)]
    mod tests {
        use super::*;

        fn clock(clockid: libc::clockid_t) -> libc::timespec {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(clock_gettime_hook(clockid, &mut ts), 0);
            ts
        }

        fn ns(value: libc::timespec) -> i64 {
            value.tv_sec * NANOS + value.tv_nsec
        }

        fn gtod() -> libc::timeval {
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            assert_eq!(gettimeofday_hook(&mut tv, std::ptr::null_mut()), 0);
            tv
        }

        fn time_val() -> (libc::time_t, libc::time_t) {
            let mut out: libc::time_t = 0;
            let ret = time_hook(&mut out);
            (ret, out)
        }

        #[test]
        fn the_three_bodies_share_one_scale_and_restore() {
            // The speed state is global: the wait-group tests configure it too.
            let _state = TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Each ABI name maps to its own body (rotating the names would break the call).
            let gettime = lookup("scale-clock-gettime").expect("gettime body");
            let gtod_body = lookup("scale-gettimeofday").expect("gettimeofday body");
            let time_body = lookup("scale-time").expect("time body");
            assert_eq!(gettime, clock_gettime_hook as *const () as u64);
            assert_eq!(gtod_body, gettimeofday_hook as *const () as u64);
            assert_eq!(time_body, time_hook as *const () as u64);
            assert_ne!(gettime, gtod_body);
            assert_ne!(gtod_body, time_body);
            assert!(lookup("no-such-body").is_none());

            // Default state (no configure): factor 1 answers the real clocks.
            let real_now = real_ns(libc::CLOCK_REALTIME).expect("raw realtime");
            let mono_now = real_ns(libc::CLOCK_MONOTONIC).expect("raw monotonic");
            assert!((ns(clock(libc::CLOCK_REALTIME)) - real_now).abs() <= 5_000_000);
            assert!((ns(clock(libc::CLOCK_MONOTONIC)) - mono_now).abs() <= 5_000_000);
            let (t_ret, t_out) = time_val();
            assert!((t_ret - real_now / NANOS).abs() <= 1);
            assert_eq!(t_out, t_ret);
            let tv = gtod();
            let gtod_now = tv.tv_sec * NANOS + tv.tv_usec * 1000;
            assert!((gtod_now - real_now).abs() <= 5_000_000);

            // An invalid clock id surfaces the real errno (EINVAL), not errno=1.
            let mut bad = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(clock_gettime_hook(9999, &mut bad), -1);
            assert_eq!(unsafe { *libc::__errno_location() }, libc::EINVAL);

            // Configure 2.0: the anchors start the virtual clocks at the real ones.
            configure(2.0f64.to_bits()).expect("factor 2 accepted");
            let snap = snapshot();
            assert_eq!(snap.factor, 2.0);
            let mono_at = real_ns(libc::CLOCK_MONOTONIC).expect("raw monotonic");
            let real_at = real_ns(libc::CLOCK_REALTIME).expect("raw realtime");
            let expected_mono = snap.mono0 as f64 + 2.0 * (mono_at as f64 - snap.mono0 as f64);
            let expected_real = snap.real0 as f64 + 2.0 * (mono_at as f64 - snap.mono0 as f64);
            let virt_mono = ns(clock(libc::CLOCK_MONOTONIC));
            let virt_real = ns(clock(libc::CLOCK_REALTIME));
            assert!(
                (virt_mono as f64 - expected_mono).abs() <= 5_000_000.0,
                "{virt_mono} vs {expected_mono}"
            );
            assert!(
                (virt_real as f64 - expected_real).abs() <= 5_000_000.0,
                "{virt_real} vs {expected_real}"
            );
            // The anchors keep the reported wall clock near the real one (deleting them
            // would answer factor x uptime as the wall clock).
            assert!(
                (virt_real - real_at).abs() <= 100_000_000,
                "{virt_real} vs {real_at}"
            );
            assert!(
                (virt_mono - mono_at).abs() <= 100_000_000,
                "{virt_mono} vs {mono_at}"
            );
            let (t_after, t_out_after) = time_val();
            assert!((t_after - virt_real / NANOS).abs() <= 1);
            assert_eq!(t_out_after, t_after);
            let tv2 = gtod();
            let gtod_after = tv2.tv_sec * NANOS + tv2.tv_usec * 1000;
            assert!((gtod_after - virt_real).abs() <= 5_000_000);
            let before_v = virt_mono;
            let raw_before = mono_at;
            std::thread::sleep(std::time::Duration::from_millis(20));
            let raw_after = real_ns(libc::CLOCK_MONOTONIC).expect("raw monotonic");
            let after_v = ns(clock(libc::CLOCK_MONOTONIC));
            let elapsed = (raw_after - raw_before) as f64;
            assert!(elapsed >= 5_000_000.0, "the sleep elapsed: {elapsed}");
            assert!(
                ((after_v - before_v) as f64 - 2.0 * elapsed).abs() <= 5_000_000.0,
                "the scaled elapsed is twice the wall elapsed"
            );
            // An invalid factor rejects before touching the state.
            configure(0.0f64.to_bits()).expect_err("zero factor refused");
            configure(f64::NAN.to_bits()).expect_err("NaN factor refused");
            let after_bad = snapshot();
            assert_eq!(after_bad.factor, snap.factor);
            assert_eq!(after_bad.mono0, snap.mono0);
            assert_eq!(after_bad.real0, snap.real0);
            // 1.0 restores the real path.
            configure(1.0f64.to_bits()).expect("restore factor 1");
            let raw_restore = real_ns(libc::CLOCK_REALTIME).expect("raw realtime");
            assert!((ns(clock(libc::CLOCK_REALTIME)) - raw_restore).abs() <= 5_000_000);
            let raw_mono_restore = real_ns(libc::CLOCK_MONOTONIC).expect("raw monotonic");
            assert!((ns(clock(libc::CLOCK_MONOTONIC)) - raw_mono_restore).abs() <= 5_000_000);
        }

        #[test]
        fn the_hook_bodies_take_only_scaled_clocks_and_split_cleanly() {
            let _state = TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            configure(3.0f64.to_bits()).expect("factor 3");
            // Let the scaled clocks run ahead of the real ones first: right after
            // a configure the two agree to within microseconds, so a foreign
            // clock scaled by mistake would still pass the band below. After
            // 20 ms of real time under factor 3 they differ by about 40 ms.
            std::thread::sleep(std::time::Duration::from_millis(20));
            // A clock id outside the read group passes through unscaled.
            let raw = real_ns(libc::CLOCK_BOOTTIME).expect("raw boottime");
            let mut boot = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(clock_gettime_hook(libc::CLOCK_BOOTTIME, &mut boot), 0);
            assert!(
                (ns(boot) - raw).abs() <= 5_000_000,
                "CLOCK_BOOTTIME passes through: {} vs {raw}",
                ns(boot)
            );
            // A null out pointer is EFAULT before any clock is read.
            set_errno(0);
            assert_eq!(
                clock_gettime_hook(libc::CLOCK_REALTIME, std::ptr::null_mut()),
                -1
            );
            assert_eq!(unsafe { *libc::__errno_location() }, libc::EFAULT);
            // The timeval split keeps microseconds below one second.
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            assert_eq!(gettimeofday_hook(&mut tv, std::ptr::null_mut()), 0);
            assert!(tv.tv_usec >= 0 && tv.tv_usec < 1_000_000, "{}", tv.tv_usec);
            let real = real_ns(libc::CLOCK_REALTIME).expect("raw realtime");
            assert!(
                ((tv.tv_sec * NANOS + tv.tv_usec * 1000) as i128 - real as i128).abs()
                    < 120_000_000,
                "gettimeofday stays near the wall clock under factor 3"
            );
            configure(1.0f64.to_bits()).expect("restore");
        }

        #[test]
        fn a_reconfigure_never_leaks_a_mixed_generation() {
            let _state = TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // A reader that races a writer sees the old (factor, anchors) or the
            // new one; the seq-lock retry is what keeps the pair whole. Readers
            // only record what they saw. The writer brackets every configure
            // with the monotonic and realtime values read just before and just
            // after it, so each published generation owns one interval on both
            // clocks, and consecutive intervals do not overlap. The check runs
            // once the writer has stopped, when every generation a reader can
            // have seen is on record: a snapshot is whole when its factor names
            // a generation whose intervals contain both of its anchors.
            fn publish(factor: f64, out: &mut Vec<(f64, i64, i64, i64, i64)>) {
                let mono_lo = real_ns(libc::CLOCK_MONOTONIC).expect("mono before");
                let real_lo = real_ns(libc::CLOCK_REALTIME).expect("real before");
                configure(factor.to_bits()).expect("configure");
                let mono_hi = real_ns(libc::CLOCK_MONOTONIC).expect("mono after");
                let real_hi = real_ns(libc::CLOCK_REALTIME).expect("real after");
                out.push((factor, mono_lo, mono_hi, real_lo, real_hi));
            }
            type Seen = std::collections::HashSet<(u64, i64, i64)>;
            let mut published = Vec::new();
            publish(2.0, &mut published);
            let done = std::sync::atomic::AtomicBool::new(false);
            let seen: Vec<Seen> = std::thread::scope(|scope| {
                // Readers stop when `done` rises. The guard borrows `done` and
                // lives inside the scope: a panicking writer drops it on the
                // way out, before the scope joins the readers and re-raises, so
                // a failed writer is a failed test and not a hang. (A guard that
                // *owned* the flag would not do: the readers' borrow lives for
                // the whole `scope` call, so the owner could never drop inside.)
                struct Stop<'a>(&'a std::sync::atomic::AtomicBool);
                impl Drop for Stop<'_> {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::Relaxed);
                    }
                }
                let _stop = Stop(&done);
                let readers: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            let mut seen = Seen::new();
                            while !done.load(Ordering::Relaxed) {
                                let s = snapshot();
                                seen.insert((s.factor.to_bits(), s.mono0, s.real0));
                            }
                            seen
                        })
                    })
                    .collect();
                for _ in 0..1500 {
                    publish(4.0, &mut published);
                    publish(2.0, &mut published);
                }
                done.store(true, Ordering::Relaxed);
                readers
                    .into_iter()
                    .map(|handle| handle.join().expect("reader"))
                    .collect()
            });
            configure(1.0f64.to_bits()).expect("restore");
            for (bits, mono0, real0) in seen.into_iter().flatten() {
                let factor = f64::from_bits(bits);
                assert!(
                    published
                        .iter()
                        .any(|&(f, mono_lo, mono_hi, real_lo, real_hi)| {
                            f == factor
                                && mono_lo <= mono0
                                && mono0 <= mono_hi
                                && real_lo <= real0
                                && real0 <= real_hi
                        }),
                    "a snapshot mixed two generations: ({factor}, {mono0}, {real0})"
                );
            }
        }

        #[test]
        fn the_vdso_bodies_answer_the_vdso_abi() {
            let _state = TEST_STATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(
                lookup("scale-vdso-clock-gettime"),
                Some(vdso_clock_gettime_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-vdso-gettimeofday"),
                Some(vdso_gettimeofday_hook as *const () as usize as u64)
            );
            assert_eq!(
                lookup("scale-vdso-time"),
                Some(vdso_time_hook as *const () as usize as u64)
            );
            assert_ne!(
                lookup("scale-vdso-clock-gettime"),
                Some(clock_gettime_hook as *const () as usize as u64)
            );
            // Invalid clock id: negative errno, and errno itself untouched.
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            set_errno(123);
            assert_eq!(vdso_clock_gettime_hook(99, &mut ts), -libc::EINVAL);
            assert_eq!(current_errno(), 123);
            // The libc body uses the other ABI on the same input.
            set_errno(123);
            assert_eq!(clock_gettime_hook(99, &mut ts), -1);
            assert_eq!(current_errno(), libc::EINVAL);
            // Null out pointer: -EFAULT without touching errno.
            set_errno(77);
            assert_eq!(
                vdso_clock_gettime_hook(libc::CLOCK_MONOTONIC, std::ptr::null_mut()),
                -libc::EFAULT
            );
            assert_eq!(current_errno(), 77);
            // gettimeofday: scaled read, zeroed timezone, errno untouched.
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            let mut tz: [libc::c_int; 2] = [7, 8];
            set_errno(55);
            assert_eq!(
                vdso_gettimeofday_hook(&mut tv, tz.as_mut_ptr() as *mut libc::c_void),
                0
            );
            assert_eq!(current_errno(), 55);
            assert_eq!(tz, [0, 0]);
            assert_eq!(
                vdso_gettimeofday_hook(std::ptr::null_mut(), std::ptr::null_mut()),
                0
            );
            // time: return value and out pointer agree; errno untouched.
            let mut out: libc::time_t = -9;
            set_errno(91);
            let answer = vdso_time_hook(&mut out);
            assert_eq!(current_errno(), 91);
            assert_eq!(answer, out);
            assert_eq!(answer, tv.tv_sec);
            // factor 3: monotonic and realtime read about 3x the wall step.
            configure(3.0f64.to_bits()).expect("factor 3");
            let before = real_ns(libc::CLOCK_MONOTONIC).expect("raw mono before");
            let raw_ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let mut start = raw_ts;
            assert_eq!(
                vdso_clock_gettime_hook(libc::CLOCK_MONOTONIC, &mut start),
                0
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
            let mut end = raw_ts;
            assert_eq!(vdso_clock_gettime_hook(libc::CLOCK_MONOTONIC, &mut end), 0);
            let scaled = ns(end) - ns(start);
            let real = real_ns(libc::CLOCK_MONOTONIC).expect("raw mono after") - before;
            assert!(
                (scaled as i128 - 3 * real as i128).abs() < 30_000_000,
                "vDSO monotonic is scaled 3x: {scaled} vs {real}"
            );
            let mut vt = raw_ts;
            assert_eq!(vdso_clock_gettime_hook(libc::CLOCK_REALTIME, &mut vt), 0);
            let mut gt = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            assert_eq!(vdso_gettimeofday_hook(&mut gt, std::ptr::null_mut()), 0);
            assert!((vt.tv_sec - gt.tv_sec).abs() <= 1);
            let mut out2: libc::time_t = 0;
            assert_eq!(vdso_time_hook(&mut out2), gt.tv_sec);
            configure(1.0f64.to_bits()).expect("restore");
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::{configure, lookup};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn configure(_factor_bits: u64) -> Result<(), String> {
    Err("clock scaling is a Linux x86_64 payload capability".into())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn lookup(_name: &str) -> Option<u64> {
    None
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn real_wait_ns(requested_ns: i64) -> i64 {
    imp::real_wait_ns(requested_ns)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn real_deadline_ns(clockid: libc::clockid_t, virtual_ns: i64) -> i64 {
    imp::real_deadline_ns(clockid, virtual_ns)
}

/// One consistent (factor, anchors) generation, for the wait group's tests.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn snapshot() -> imp::Snapshot {
    imp::snapshot()
}

/// The virtual monotonic clock as the read group's body answers it (tests only).
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn virtual_now_ns() -> Result<i64, libc::c_int> {
    imp::virtual_now_ns()
}

/// The virtual "now" on either wall clock (tests only).
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn virtual_now_on(clockid: libc::clockid_t) -> Result<i64, libc::c_int> {
    imp::virtual_now_on(clockid)
}

/// The factor the one speed state currently holds (1.0 until configured).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn current_factor() -> f64 {
    imp::snapshot().factor
}

/// The raw monotonic clock in nanoseconds, read through the syscall (never
/// through a hooked entry): the wait bodies' tests time with it.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn raw_monotonic_ns() -> i64 {
    imp::real_ns(libc::CLOCK_MONOTONIC).unwrap_or(0)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn split_ns(ns: i64) -> (i64, i64) {
    imp::split_ns(ns)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn set_errno(errno: libc::c_int) {
    imp::set_errno(errno)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn current_errno() -> libc::c_int {
    imp::current_errno()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::NANOS;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) use imp::TEST_STATE_LOCK;
