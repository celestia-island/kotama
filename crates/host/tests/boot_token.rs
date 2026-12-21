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

    /// The token is the process's starttime as written by the kernel.
    ///
    /// The oracle is read independently here — straight from the stat bytes,
    /// not through the parser under test — so a constant token, or one read
    /// from the wrong PID, cannot pass. Two children started a tick apart are
    /// also compared: their tokens differ.
    ///
    /// MUT: token-constant (`linux_start_time` returning `"12345"` passes every
    /// check that only asks for non-empty digits); MUT: stat-read-from-self
    /// (reading `/proc/self/stat` instead of the target's gives every target
    /// the host's token).
    #[test]
    fn the_boot_token_is_the_kernel_start_time_and_not_empty() {
        let process = self_process();
        let token = process.boot_token();
        assert!(!token.is_empty());
        assert!(
            token.bytes().all(|byte| byte.is_ascii_digit()),
            "starttime is a decimal tick count, got {token:?}"
        );
        // Independent oracle: the bytes, the last ')', the 20th token after it.
        let stat = std::fs::read(format!("/proc/{}/stat", process.pid())).expect("stat");
        let close = stat.iter().rposition(|byte| *byte == b')').expect("comm");
        let after = std::str::from_utf8(&stat[close + 1..]).expect("ascii tail");
        let oracle = after.split_whitespace().nth(19).expect("starttime");
        assert_eq!(token, oracle, "the token is the target's own starttime");
    }

    /// Opening the same process twice yields the same token: it identifies the
    /// process, not the handle or the moment of opening.
    ///
    /// MUT: token-per-open (a value that changes per `open` makes two references
    /// to one target compare unequal).
    #[test]
    fn two_opens_of_one_process_agree() {
        let first = self_process().boot_token().to_string();
        let second = self_process().boot_token().to_string();
        assert_eq!(first, second);
    }
    /// Two children started a tick apart get different tokens: the token
    /// identifies the process, not just the PID number.
    ///
    /// MUT: token-constant / stat-read-from-self (both make every process share
    /// one token).
    #[test]
    fn two_processes_get_different_tokens() {
        let first = spawn_child();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let second = spawn_child();
        let first_token = first.1.boot_token().to_string();
        let second_token = second.1.boot_token().to_string();
        for (mut child, _) in [first, second] {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert_ne!(
            first_token, second_token,
            "two processes a tick apart must not share a token"
        );
    }

    /// A freshly spawned child, opened as a target. The `Child` is returned
    /// so the caller can reap it.
    ///
    /// `/bin/sleep` stays here, unlike the time-API tests that build their own
    /// target - not because the probe would not do, but because this is an
    /// integration test and cannot reach `test_support`, which is `cfg(test)`
    /// inside the crate. `sleep` is coreutils on every Linux this runs on, and
    /// it is never asked to import anything. The
    /// target has to still be a *live* process at `open` - a zombie left by a
    /// child that exited and was never reaped keeps its `/proc` entry and opens
    /// fine, so "exits at once" does not catch anything here; "reaped before
    /// the open" does.
    ///
    /// MUT: target-reaped-before-open (reaping the child before `open` makes
    /// `two_processes_get_different_tokens` fail on the open, not on the tokens).
    fn spawn_child() -> (std::process::Child, TargetProcess) {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = i32::try_from(child.id()).expect("pid fits i32");
        let target = TargetProcess::open(pid).expect("open child");
        (child, target)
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

    /// A comm that contains `)` is closed by the *last* one, so the first `)`
    /// inside the comm does not end it.
    ///
    /// MUT: comm-closed-at-first-paren (`split_once` instead of the last `)`
    /// reads the wrong tail).
    #[test]
    fn a_comm_with_a_closing_paren_still_finds_the_tail() {
        let line = b"4242 (a) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345 0";
        assert_eq!(
            kotama_host::parse_start_time(line).as_deref(),
            Some("12345"),
            "the comm is `a) b`; the last ) closes it"
        );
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
        let line = format!("4242 (a name with spaces) {after_comm}").into_bytes();

        assert_eq!(
            kotama_host::parse_start_time(&line).as_deref(),
            Some("12345")
        );

        // A naive front split is shifted by the words inside the comm.
        let line_text = String::from_utf8_lossy(&line).into_owned();
        let naive = line_text
            .split_whitespace()
            .nth(21)
            .expect("field 22 by front split");
        assert_ne!(naive, "12345", "the front split lands on a different field");
    }
    /// A stat line with no closing paren, or too few fields after it, yields no
    /// token — and `open` turns that into an error rather than a token of
    /// nothing.
    ///
    /// MUT: parse-failure-as-token (the `None` branch returning `Some(String::new())`
    /// would hand back an empty token that `TargetRef` only catches downstream).
    #[test]
    fn a_malformed_stat_line_yields_no_token() {
        assert_eq!(kotama_host::parse_start_time(b"no parens here"), None);
        assert_eq!(kotama_host::parse_start_time(b"4242 (comm) S 1 2"), None);
    }
}
