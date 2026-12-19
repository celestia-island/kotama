//! `TargetProcess::boot_token` is the one producer of the token that tells a
//! recycled PID apart. It must be non-empty, stable for a live process, and
//! accepted by `TargetRef::new` — the seam the session model was waiting on.

#[cfg(target_os = "linux")]
mod linux {
    use kotama_host::TargetProcess;
    use kotama_proto::TargetRef;

    fn self_process() -> TargetProcess {
        // `/proc/self/mem` is readable by the process itself.
        TargetProcess::open(std::process::id() as i32).expect("open self")
    }

    /// The token is the process's starttime as written by the kernel, and it
    /// is not empty — an empty one is what `TargetRef` refuses.
    ///
    /// MUT: token-empty (`linux_start_time` returning `""` leaves every target
    /// indistinguishable from a recycled PID).
    #[test]
    fn the_boot_token_is_the_kernel_start_time_and_not_empty() {
        let process = self_process();
        let token = process.boot_token();
        assert!(!token.is_empty());
        assert!(
            token.bytes().all(|byte| byte.is_ascii_digit()),
            "starttime is a decimal tick count, got {token:?}"
        );
    }

    /// Opening the same process twice yields the same token: it identifies the
    /// process, not the handle.
    ///
    /// MUT: token-per-open (a fresh value per `open` makes two references to
    /// one target compare unequal).
    #[test]
    fn the_boot_token_is_stable_for_one_process() {
        let first = self_process().boot_token().to_string();
        let second = self_process().boot_token().to_string();
        assert_eq!(first, second);
    }

    /// The token is accepted where it is meant to go: `TargetRef::new` builds
    /// a reference from a live process without error.
    ///
    /// MUT: token-not-plumbable (a token `TargetRef` rejects leaves the session
    /// model without a producer — the gap this crate closed).
    #[test]
    fn the_boot_token_is_accepted_by_the_session_model() {
        let process = self_process();
        let reference = TargetRef::new(process.pid(), process.boot_token().to_string())
            .expect("a live process yields a usable token");
        assert_eq!(reference.pid(), process.pid());
        assert_eq!(reference.boot_token(), process.boot_token());
    }

    /// `/proc/<pid>/stat`'s comm field can contain spaces and parentheses; the
    /// starttime is read from after the *last* `)`, not by counting from the
    /// front. The parser is called directly — a copy of its logic here would
    /// test the copy, not the code.
    ///
    /// MUT: stat-split-from-front (splitting the whole line mis-reads starttime
    /// for any process whose comm contains a space).
    #[test]
    fn a_comm_with_spaces_does_not_move_the_start_time() {
        // After `)` the kernel writes exactly: state ppid pgrp session tty_nr
        // tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime
        // priority nice num_threads itrealvalue starttime — index 19.
        let after_comm = [
            "S", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
            "16", "17", "18", "12345", "0",
        ]
        .join(" ");
        let line = format!("4242 (a name with spaces) {after_comm}");

        assert_eq!(kotama_host::parse_start_time(&line), Some("12345"));

        // A naive front split is shifted by the words inside the comm.
        let naive = line
            .split_whitespace()
            .nth(21)
            .expect("field 22 by front split");
        assert_ne!(naive, "12345", "the front split lands on a different field");
    }
}
