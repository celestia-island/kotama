#!/usr/bin/env python3
"""Lint hook bodies against the contract: no allocation, no locking, no I/O.

The crate rule is stated once and enforced in pieces. Allocation is counted at
run time by `payload::hook_guard`; the C forwarding runtime's three functions
were pinned by slicing their source in #180. This is the same slicing, made
declarative: a table names each hook body by file and function, and the calls
it must not make. A new hook body is a row in the table, not a new test.

The lock-free ring and the interlocked ops are allowed by omission: the table
lists what is forbidden, and a hook body that stays inside the allowed set is
clean. When a body needs something not on either list, the table is the place
the decision is recorded.

Run by `just hook-body-lint`; in `gate`.
"""

from __future__ import annotations
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent

# file, function, forbidden calls. The function body is sliced from its
# signature to the first line that is a bare closing brace at the same indent.
HOOK_BODIES = [
    # The forwarding mirror's hook body: runs on the caller's thread inside its
    # lock hierarchy. #180 pinned it by hand; the row is the same assertion.
    (
        "crates/cli/src/proxy.rs",
        "void kotama_log_entry(",
        ["WriteFile", "CreateFile", "LoadLibrary", "InitOnceExecuteOnce", "malloc", "HeapAlloc", "EnterCriticalSection", "WaitFor", "snprintf"],
    ),
]

# The crate rule for a hook body (AGENTS.md, payload section): no allocation,
# no locking, no I/O, no blocking, and nothing that unwinds across the C ABI.
# The payload's speed hook bodies (#330 read group, #336 / #340 wait groups,
# #349 vDSO ABI bodies, #350 multiplex group, #351 epoll group, #352 itimer
# group, #353 POSIX timer group, #354 semaphore group) run
# on the target's own threads inside the hooked call, so the list below spells
# that rule out: a `String`, a `Mutex` or a `panic!` sneaking into one of the
# rows is a red row, not a review memory.
HOOK_BODY_FORBIDDEN = [
    "String", "Vec", "vec!", "Box", "format!", "to_string", "to_owned", "to_vec", "collect",
    "malloc", "realloc", "free",
    "Mutex", "RwLock", "Condvar", "mpsc", "lock(", "AtomicBool", "pthread_mutex",
    "read(", "write(", "write!", "writeln!", "open(", "printf", "fprintf", "println!", "eprintln!", "dbg!",
    "File", "std::io", "thread::", "spawn(",
    "sleep(", "pause(", "nanosleep(", "wait(", "join(", "recv(", "send(",
    "panic!", "unreachable!", "todo!", "unimplemented!", "unwrap(", "expect(",
    "assert", "assert_eq!", "assert_ne!", "debug_assert", "debug_assert_eq!", "debug_assert_ne!",
]

SPEED_HOOKS = [
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn clock_gettime_hook('),
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn gettimeofday_hook('),
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn time_hook('),
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn vdso_clock_gettime_hook('),
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn vdso_gettimeofday_hook('),
    ("crates/payload/src/speed_clock.rs", 'pub(crate) extern "C" fn vdso_time_hook('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn nanosleep_hook('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn usleep_hook('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn sleep_hook('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn clock_nanosleep_hook('),
    ("crates/payload/src/speed_wait.rs", 'fn clock_nanosleep_scaled('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn clock_getres_hook('),
    ("crates/payload/src/speed_wait.rs", 'pub(crate) extern "C" fn vdso_clock_getres_hook('),
    ("crates/payload/src/speed_poll.rs", 'pub(crate) extern "C" fn select_hook('),
    ("crates/payload/src/speed_poll.rs", 'pub(crate) extern "C" fn pselect_hook('),
    ("crates/payload/src/speed_poll.rs", 'pub(crate) extern "C" fn poll_hook('),
    ("crates/payload/src/speed_poll.rs", 'pub(crate) extern "C" fn ppoll_hook('),
    ("crates/payload/src/speed_epoll.rs", 'pub(crate) extern "C" fn epoll_wait_hook('),
    ("crates/payload/src/speed_epoll.rs", 'pub(crate) extern "C" fn epoll_pwait_hook('),
    ("crates/payload/src/speed_epoll.rs", 'pub(crate) extern "C" fn epoll_pwait2_hook('),
    ("crates/payload/src/speed_itimer.rs", 'pub(crate) extern "C" fn setitimer_hook('),
    ("crates/payload/src/speed_itimer.rs", 'pub(crate) extern "C" fn getitimer_hook('),
    ("crates/payload/src/speed_itimer.rs", 'pub(crate) extern "C" fn alarm_hook('),
    ("crates/payload/src/speed_itimer.rs", 'pub(crate) extern "C" fn sigtimedwait_hook('),
    ("crates/payload/src/speed_posixtimer.rs", 'pub(crate) extern "C" fn timer_create_hook('),
    ("crates/payload/src/speed_posixtimer.rs", 'pub(crate) extern "C" fn timer_settime_hook('),
    ("crates/payload/src/speed_posixtimer.rs", 'pub(crate) extern "C" fn timer_gettime_hook('),
    ("crates/payload/src/speed_posixtimer.rs", 'pub(crate) extern "C" fn timer_getoverrun_hook('),
    ("crates/payload/src/speed_posixtimer.rs", 'pub(crate) extern "C" fn timer_delete_hook('),
    ("crates/payload/src/speed_sem.rs", 'pub(crate) extern "C" fn sem_timedwait_hook('),
    ("crates/payload/src/speed_sem.rs", 'pub(crate) extern "C" fn sem_clockwait_hook('),
]
HOOK_BODIES += [(rel, sig, HOOK_BODY_FORBIDDEN) for rel, sig in SPEED_HOOKS]


def slice_body(text: str, signature: str) -> str | None:
    start = text.find(signature)
    if start == -1:
        return None
    # The body ends at the first closing brace that sits at the signature's own
    # indentation (a module-level C body closes at column 0, a Rust `impl` or
    # `mod` body at its indent); a nested `}` at a deeper indent does not end it.
    line_start = text.rfind("\n", 0, start) + 1
    indent = text[line_start:start]
    closer = "\n" + indent + "}\n"
    end = text.find(closer, start)
    return None if end == -1 else text[start:end]


def forbidden_pattern(call: str) -> str:
    # `\\b<call>\\b` never bit on a call written with its punctuation: `format!(`
    # has no word boundary between `!` and `(`. A call that ends in `(`, `!` or
    # `::` is already a whole token (`thread::` must match `thread::spawn`, and
    # an identifier lookahead would refuse it); any other call must simply not
    # run on into a longer identifier (`Strings`).
    tail = "" if call.endswith(("(", "!", "::")) else r"(?![A-Za-z0-9_])"
    return r"\b" + re.escape(call) + tail


def main() -> int:
    violations = 0
    for rel, signature, forbidden in HOOK_BODIES:
        path = REPO / rel
        text = path.read_text(encoding="utf-8")
        body = slice_body(text, signature)
        if body is None:
            print(f"FAIL {rel}: cannot slice {signature!r} — the row is stale")
            violations += 1
            continue
        hits = [call for call in forbidden if re.search(forbidden_pattern(call), body)]
        if hits:
            print(f"FAIL {rel} {signature!r}: forbidden {hits}")
            violations += 1
        else:
            print(f"ok   {rel} {signature!r}: clean against {len(forbidden)} calls")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
