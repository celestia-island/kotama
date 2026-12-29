//! Read-group clock hook bodies and the one scale state they share (Linux x86_64).
//!
//! Three C ABI bodies (`time`, `gettimeofday`, `clock_gettime`) read one state: a
//! positive finite factor and the anchors sampled when it is configured (the real
//! monotonic value and the real realtime value). Virtual time is anchor + factor x
//! (real monotonic - anchor); the realtime APIs and the monotonic API both derive
//! from the same monotonic elapsed, so they agree and stay monotonic; factor 1
//! takes the real path unchanged. The bodies call the raw syscall, never the
//! hooked libc/vDSO entry, and allocate nothing.
//!
//! Only Linux x86_64 has these bodies; other targets declare no `Hook` capability.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    const NANOS: i64 = 1_000_000_000;
    const ONE: u64 = 0x3ff0_0000_0000_0000; // 1.0 f64 bits

    static FACTOR_BITS: AtomicU64 = AtomicU64::new(ONE);
    static ANCHOR_MONO_NS: AtomicI64 = AtomicI64::new(0);
    static ANCHOR_REAL_NS: AtomicI64 = AtomicI64::new(0);

    fn set_errno(errno: libc::c_int) {
        // SAFETY: libc's errno location is valid on the calling thread.
        unsafe {
            *libc::__errno_location() = errno;
        }
    }

    fn real_ns(clockid: libc::clockid_t) -> Result<i64, libc::c_int> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid timespec pointer; the raw syscall bypasses any hooked entry.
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
            Err((-rc) as libc::c_int)
        }
    }

    fn split_ns(ns: i64) -> (i64, i64) {
        (ns.div_euclid(NANOS), ns.rem_euclid(NANOS))
    }

    fn factor() -> f64 {
        f64::from_bits(FACTOR_BITS.load(Ordering::Acquire))
    }

    fn virtual_monotonic_ns() -> Result<i64, libc::c_int> {
        let current = real_ns(libc::CLOCK_MONOTONIC)?;
        let factor = factor();
        if factor == 1.0 {
            return Ok(current);
        }
        let anchor = ANCHOR_MONO_NS.load(Ordering::Relaxed) as f64;
        Ok((anchor + factor * (current as f64 - anchor)) as i64)
    }

    fn virtual_realtime_ns() -> Result<i64, libc::c_int> {
        let factor = factor();
        if factor == 1.0 {
            return real_ns(libc::CLOCK_REALTIME);
        }
        let current = real_ns(libc::CLOCK_MONOTONIC)?;
        let mono0 = ANCHOR_MONO_NS.load(Ordering::Relaxed) as f64;
        let real0 = ANCHOR_REAL_NS.load(Ordering::Relaxed) as f64;
        Ok((real0 + factor * (current as f64 - mono0)) as i64)
    }

    /// Set the factor and sample the anchors; a non-positive or non-finite factor
    /// leaves the state untouched.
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
        ANCHOR_MONO_NS.store(mono, Ordering::Relaxed);
        ANCHOR_REAL_NS.store(real, Ordering::Relaxed);
        FACTOR_BITS.store(factor_bits, Ordering::Release);
        Ok(())
    }

    /// Resolve one speed hook body name to its entry address, or `None`.
    pub(crate) fn lookup(name: &str) -> Option<u64> {
        match name {
            "scale-clock-gettime" => Some(clock_gettime_hook as *const () as usize as u64),
            "scale-gettimeofday" => Some(gettimeofday_hook as *const () as usize as u64),
            "scale-time" => Some(time_hook as *const () as usize as u64),
            _ => None,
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
        let ns = match clockid {
            libc::CLOCK_REALTIME => virtual_realtime_ns(),
            libc::CLOCK_MONOTONIC => virtual_monotonic_ns(),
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
        let ns = match virtual_realtime_ns() {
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
            // receives a deterministic value (two c_ints on this ABI).
            // SAFETY: pointer supplied by the caller; size_of two c_ints.
            unsafe {
                std::ptr::write_bytes(tz as *mut u8, 0, 8);
            }
        }
        0
    }

    pub(crate) extern "C" fn time_hook(out: *mut libc::time_t) -> libc::time_t {
        let ns = match virtual_realtime_ns() {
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

        #[test]
        fn the_three_bodies_share_one_scale_and_restore() {
            assert!(lookup("scale-clock-gettime").is_some());
            assert!(lookup("scale-gettimeofday").is_some());
            assert!(lookup("scale-time").is_some());
            assert!(lookup("no-such-body").is_none());
            assert_eq!(factor(), 1.0);
            configure(0.0f64.to_bits()).expect_err("zero factor refused");
            configure(f64::NAN.to_bits()).expect_err("NaN factor refused");
            configure(2.0f64.to_bits()).expect("factor 2 accepted");
            let real_before = ns(clock(libc::CLOCK_REALTIME));
            let mono_before = ns(clock(libc::CLOCK_MONOTONIC));
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            assert_eq!(gettimeofday_hook(&mut tv, std::ptr::null_mut()), 0);
            let mut t_out: libc::time_t = 0;
            let t_before = time_hook(&mut t_out);
            assert_eq!(t_out, t_before);
            std::thread::sleep(std::time::Duration::from_millis(30));
            let real_after = ns(clock(libc::CLOCK_REALTIME));
            let mono_after = ns(clock(libc::CLOCK_MONOTONIC));
            let mut tv2 = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            assert_eq!(gettimeofday_hook(&mut tv2, std::ptr::null_mut()), 0);
            let mut t_out2: libc::time_t = 0;
            let t_after = time_hook(&mut t_out2);
            assert_eq!(t_out2, t_after);
            let real_delta = (real_after - real_before) as f64;
            let mono_delta = (mono_after - mono_before) as f64;
            assert!(
                mono_delta >= 20_000_000.0,
                "monotonic advanced under scale: {mono_delta}"
            );
            // Elapsed is scaled: about 30ms real -> about 60ms virtual.
            assert!(
                (mono_delta / 30_000_000.0 - 2.0).abs() < 0.6,
                "scale ratio {mono_delta}"
            );
            assert!(
                (real_delta - mono_delta).abs() < 5_000_000.0,
                "{real_delta} vs {mono_delta}"
            );
            let gtod_after = tv2.tv_sec * NANOS + tv2.tv_usec * 1000;
            assert!(
                (gtod_after - real_after).abs() <= 1_000_000,
                "gettimeofday {gtod_after} vs {real_after}"
            );
            assert!((t_after - real_after / NANOS).abs() <= 1);
            // 1.0 restores the real path (the calls are separate, so allow a tick).
            configure(1.0f64.to_bits()).expect("restore factor 1");
            assert!(
                (ns(clock(libc::CLOCK_REALTIME)) - real_ns(libc::CLOCK_REALTIME).expect("raw"))
                    .abs()
                    <= 1_000_000
            );
            assert!(
                (ns(clock(libc::CLOCK_MONOTONIC)) - real_ns(libc::CLOCK_MONOTONIC).expect("raw"))
                    .abs()
                    <= 1_000_000
            );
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
