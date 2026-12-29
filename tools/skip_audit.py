#!/usr/bin/env python3
"""Audit which tests skipped under the gate's environment, and why.

A test that skips is a test that passed without checking anything. Some skips
are deliberate — the live-injection e2e needs a real process, the Ghidra oracle
needs Ghidra — and are named below so they are an accounted exception. Every
other skip reason is a test that was meant to run and did not: a fixture the
builder should have produced, a toolchain a fallback should have found.

Run by `just skip-audit` after `just gate`. It reads the test output with
`--nocapture` so the `skip:` lines are visible, groups them by reason, and
fails if any reason is outside the allow-list. The allow-list is the contract:
adding a line to it is a decision that the skip is intended, not a fix for red.

The run itself is judged too (2026-12-25): a non-zero exit status; a
`test result: FAILED` summary; `error: <lane> failed` (test / doctest / bench),
which is how cargo reports a binary that died before its summary; a `FAILED.`
summary whose prefix another binary's concurrent output ate; or a run that
executed no tests - any of these is a red audit, whatever the skips say. The audit used to read only the skip lines, so a red
binary whose skips were all allowed - or a shim that ran nothing - came out ok.
"""

from __future__ import annotations
import collections
import contextlib
import io
import os
import re
import subprocess
import sys
from types import SimpleNamespace

# A skip whose whole reason is "a named Windows system library is not on this machine":
# `kernel32.dll not on this machine`, `none of ["ws2_32.dll"] on this machine`. Those
# tests read `C:/Windows/System32/<dll>` by name, so on a Linux workstation every one of
# them skips (2026-11-29, the first time the audit ran there). The reason has to be
# exactly that: the bare phrase "not on this machine" would also excuse a fixture or a
# toolchain that went missing, which is what this audit exists to catch.
WINDOWS_SYSTEM_LIBRARY = re.compile(
    r"""^(?:[\w.-]+\.dll|none of \[(?:"[\w.-]+\.dll"(?:, )?)+\]) (?:not )?on this machine$"""
)

# Deliberate skips. Each needs an external resource the gate does not have. An entry is
# (label, matcher): the label is what the report prints, the matcher a substring or a
# regular expression that has to match the whole reason.
ALLOWED = (
    ("KOTAMA_LIVE_E2E", "KOTAMA_LIVE_E2E"),         # a live target process to inject into
    ("KOTAMA_PAYLOAD_SO", re.compile(r"^set KOTAMA_PAYLOAD_SO=")),  # a built libkotama_payload.so (the CLI live speed e2e)
    ("KOTAMA_GHIDRA_E2E", "KOTAMA_GHIDRA_E2E"),     # the Ghidra install
    ("KOTAMA_PACK_E2E", "KOTAMA_PACK_E2E"),         # the packaging lane's toolchain
    ("KOTAMA_WINE_E2E", "KOTAMA_WINE_E2E"),         # a wine prefix to launch the payload in
    ("Windows system library", WINDOWS_SYSTEM_LIBRARY),
    ("no system libraries readable", "no system libraries readable"),  # the proxy tests, when every library is absent
    ("VM library not on this machine", "VM library not on this machine"),  # a JDK's jvm.dll, by a machine-local path
    # The Mach-O function-starts lane needs two tools the gate does not have. Each
    # absence is named, and the lane's outputs are removed with it, so the skip is
    # the honest state rather than a green.
    ("Mach-O lane: no ld64.lld", "no standalone ld64.lld on this machine"),
    ("Mach-O lane: no llvm-strip", "no llvm-strip on this machine"),
    ("Cross lane: no llvm-objdump for the reference", "no llvm-objdump that knows this target"),
    # The module-mapping lane reads a large-page-aligned binary off the system: not
    # every machine has one, and some of the tools that do exit before their maps
    # can be read. Both absences are named rather than passed over.
    ("Mapping lane: no large-page binary", "no large-page binary on this system"),
    ("Mapping lane: the sample exited", "exited before its maps could be read"),
    # The module-facts lane builds an RX-first shared object with cc and preloads
    # it into a child, to cover the layout whose executable load sits at the
    # image base; the compiler is a machine tool, not a package.
    ("Facts lane: no cc to build an RX-first probe", "no cc to build an RX-first probe"),
    ("Facts lane: no libc to read", "no libc.so.6 on this machine"),
)
SKIP_LINE = re.compile(r"^skip[: ]\s*(.+)$", re.M)


def accounted(reason: str) -> str | None:
    """The label of the first allow-list entry that covers `reason`, else None."""
    for label, matcher in ALLOWED:
        if matcher.search(reason) if isinstance(matcher, re.Pattern) else matcher in reason:
            return label
    return None


def selftest() -> int:
    """The allow-list admits the skips it names, refuses everything near them, and
    the run itself is judged.

    `--selftest`; `just skip-audit-selftest` runs it in the gate. Every line in the
    second group would have passed under an earlier, broader entry ("on this machine").
    The third group feeds `audit()` runs that are red in each of the ways it must
    catch - and checks that the guard named in the check is the one that refused,
    so a fixture that parses to nothing cannot pass for the wrong reason.
    """
    failures = 0

    def check(name: str, condition: bool) -> None:
        nonlocal failures
        print(f"ok   {name}" if condition else f"FAIL {name}")
        failures += 0 if condition else 1

    for reason in (
        "set KOTAMA_LIVE_E2E=1 to run the live e2e",
        "set KOTAMA_PAYLOAD_SO=<libkotama_payload.so> to run the live speed e2e",
        "set KOTAMA_WINE_E2E=1 to run the wine payload e2e",
        "kernel32.dll not on this machine",
        'none of ["kernel32.dll", "msvcrt.dll"] on this machine',
        'none of ["d3d11.dll", "gdi32.dll", "opengl32.dll"] on this machine',
        "no system libraries readable",
        "VM library not on this machine",
        "no standalone ld64.lld on this machine",
        "no llvm-strip on this machine",
    ):
        check(f"accounted: {reason}", accounted(reason) is not None)
    for reason in (
        "fixtures not built on this machine",
        "msvc-rtti fixture not built on this machine",
        "kernel32.dll fixture not built on this machine",
        "zig not on this machine",
        "wine prefix not on this machine",
        "MSVC toolchain not on this machine",
        "test disabled on this machine pending a fix",
        'none of ["fixtures"] on this machine',
        "no standalone ld64 on this machine",
        "no llvm-strip binary on this machine",
        "KOTAMA_PAYLOAD_SO is a directory not a file",
    ):
        check(f"refused: {reason}", accounted(reason) is None)

    # The run itself is judged too (2026-12-25): the audit used to read only the
    # skip lines, so a red binary whose skips were all allowed - or a shim that
    # ran no tests at all - came out `ok`. Each run below is one such case, and
    # each check names the guard that must refuse it - not just `not ok`, which
    # the zero-tests guard would satisfy for any fixture that parsed to nothing.
    # (The first version of these fixtures indexed a string as if it were a list
    # of lines, so every one of them parsed to nothing and that is exactly what
    # happened.)
    ok_line = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    accounted_skip = "skip: set KOTAMA_LIVE_E2E=1 to run the live e2e\n"
    green = ok_line + accounted_skip

    def refuses(name: str, text: str, returncode: int, guard: str) -> None:
        lines, ok = audit(text, returncode)
        report = "\n".join(lines)
        check(f"{name}: refused by `{guard}`", (not ok) and (guard in report))

    _, ok = audit(green, 0)
    check("green run with an accounted skip: ok", ok)
    refuses("red exit status", green, 101, "cargo exited 101")
    refuses(
        "a FAILED line under a zero status (a wrapper that swallowed it)",
        ok_line + "test result: FAILED. 39 passed; 2 failed; 0 ignored; 0 measured\n" + accounted_skip,
        0,
        "1 summary(ies) with failures, 0 dead lane(s), 0 split summaries (2 failed test(s))",
    )
    refuses(
        "a binary that died before its summary (rc swallowed)",
        ok_line + "error: test failed, to rerun pass `-p foo --lib`\n",
        0,
        "1 dead lane(s)",
    )
    refuses(
        "a summary split mid-line by concurrent output",
        # The summary's `test result: ` prefix was eaten by another binary's
        # line; the `FAILED.` tail still starts a line of its own.
        # Two split summaries with passed and failed deliberately unequal, so a
        # count that reads the wrong field, or drops the split ones, shows.
        green + "FAILED. 2 passed; 1 failed; 0 ignored; 0 measured\nFAILED. 0 passed; 3 failed\n",
        0,
        "2 split summaries (4 failed test(s))",
    )
    refuses("a run that executed no tests", accounted_skip, 0, "no test passed")
    refuses("green run with an unaccounted skip", ok_line + "skip: fixtures not built\n", 0, "outside the allow-list")
    lines, ok = audit(green, 0)
    check(
        "a green run reports ok",
        ok and any("every skip is an accounted exception" in line for line in lines),
    )
    # A red run must not say ok, and a negative status is as red as a positive
    # one (a signal-killed binary is `-9`, not `101`).
    for name, text, returncode in (
        ("a red run does not print ok", green, 101),
        ("a negative exit status is red", green, -9),
    ):
        lines, ok = audit(text, returncode)
        check(name, (not ok) and not any("every skip is an accounted exception" in line for line in lines))

    # `main()` wires the run into the audit: the status it saw is the status it
    # passes on, and the exit code follows the verdict. A stub stands in for
    # cargo, so the gate's own selftest covers the wiring it runs.
    real_run = subprocess.run

    calls: list[tuple[list[str], dict[str, str]]] = []

    def stubbed(stdout: str, stderr: str, returncode: int):
        def run(args, **kwargs):
            calls.append((list(args), dict(kwargs.get("env") or {})))
            return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)

        return run

    try:
        for name, stdout, stderr, returncode, expected in (
            ("main passes a red status through", green, "", 101, 1),
            ("main passes a FAILED line through", ok_line + "test result: FAILED. 39 passed; 2 failed\n", "", 0, 1),
            ("main exits 0 on a green run", green, "", 0, 0),
            ("main refuses a run with no tests", accounted_skip, "", 0, 1),
            # cargo prints `error: <lane> failed` on stderr: a binary that died
            # before its summary is visible there and nowhere else, so the
            # stderr half of the wiring is what this guard stands on.
            (
                "main reads cargo's stderr, where a dead binary says so",
                ok_line,
                "error: test failed, to rerun pass `-p foo --lib`\n",
                0,
                1,
            ),
            # The doc-tests are a lane of their own and run by default; a dead
            # one is reported as `doctest failed`, not `test failed`.
            (
                "main reads a dead doc-test lane off stderr",
                ok_line,
                "error: doctest failed, to rerun pass `-p foo --doc`\n",
                0,
                1,
            ),
        ):
            calls.clear()
            subprocess.run = stubbed(stdout, stderr, returncode)
            # `main()` prints its report; keep it out of the selftest's own output.
            with contextlib.redirect_stdout(io.StringIO()):
                verdict = main()
            check(name, verdict == expected)
        # What `main()` asks cargo for is half of what makes the audit honest:
        # `--nocapture` is why the `skip:` lines are visible at all (without it
        # libtest swallows the output of passing tests, the audit sees no skips
        # and is vacuously green), and `KOTAMA_REQUIRE_FIXTURES=1` is what turns
        # a missing fixture into a failure instead of a skip.
        argv, env = calls[-1]
        check(
            "main runs cargo with --nocapture and --no-fail-fast over the workspace",
            argv[:2] == ["cargo", "test"]
            and "--workspace" in argv
            and "--all-features" in argv
            and "--no-fail-fast" in argv
            and "--nocapture" in argv,
        )
        check("main asks for fixtures to be required", env.get("KOTAMA_REQUIRE_FIXTURES") == "1")
    finally:
        subprocess.run = real_run
    # A dead lane is named in the report, so the reader knows what to rerun.
    # Six lanes, in no order on purpose: `dead_lanes` is a set, and a set's
    # iteration order over strings changes with the process hash seed, so a
    # sort dropped in front of it passes a two-lane fixture about half the
    # time. Six distinct lanes leave the sort about one chance in 720, and one
    # of them is reported twice so a dropped dedup shows too.
    lines, _ = audit(
        ok_line
        + "error: test failed, to rerun pass `-p zeta --lib`\n"
        + "error: doctest failed, to rerun pass `-p alpha --doc`\n"
        + "error: test failed, to rerun pass `-p mu --lib`\n"
        + "error: bench failed, to rerun pass `--bench theta`\n"
        + "error: doctest failed, to rerun pass `-p epsilon --doc`\n"
        + "error: test failed, to rerun pass `-p beta --lib`\n"
        # one lane reported twice is one rerun
        + "error: test failed, to rerun pass `-p zeta --lib`\n",
        0,
    )
    check(
        "a red audit names the lanes to rerun, sorted",
        any(
            line == (
                "  rerun: cargo test --bench theta, cargo test -p alpha --doc, "
                "cargo test -p beta --lib, cargo test -p epsilon --doc, "
                "cargo test -p mu --lib, cargo test -p zeta --lib"
            )
            for line in lines
        ),
    )
    return failures


def audit(text: str, returncode: int) -> tuple[list[str], bool]:
    """Judge one test run's output: the report lines, and whether the run is green.

    Three things make a run red, and only the first is about skips: a skip reason
    outside the allow-list; a test binary that failed (the run's exit status; any
    `test result: FAILED` summary - the status alone is what a wrapper that
    swallowed a failure would hide; `error: <lane> failed` (test / doctest / bench), which is how
    cargo reports a binary that died before its summary; and a `FAILED.` summary whose
    prefix another binary's concurrent output ate); and a run that executed no
    tests at all, which is what a broken shim or an empty workspace looks like.
    """
    reasons = collections.Counter(m.group(1).strip() for m in SKIP_LINE.finditer(text))
    passed = sum(int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed", text))
    failed = sum(int(m.group(2)) for m in re.finditer(r"test result: FAILED\. (\d+) passed; (\d+) failed", text))
    failed_lines = len(re.findall(r"^test result: FAILED", text, re.M))
    # cargo names the lane that died: `test failed` for the lib/bins (and for
    # bench targets under `cargo test`), `doctest failed` for the doc-tests (run
    # by default); `bench failed` is the name `cargo bench` uses, taken here so
    # the pattern is a safe superset rather than a guess about the lane.
    error_failed = len(re.findall(r"^error: (?:test|doctest|bench) failed", text, re.M))
    # cargo names the lane to rerun on the same line; keep the names so a red
    # audit says which crate to look at, not just how many.
    dead_lanes = sorted(set(re.findall(r"^error: (?:test|doctest|bench) failed, to rerun pass `([^`]+)`", text, re.M)))
    split_summaries = len(re.findall(r"^FAILED\. \d+ passed; \d+ failed", text, re.M))
    bare_failed = sum(int(m.group(1)) for m in re.finditer(r"^FAILED\. \d+ passed; (\d+) failed", text, re.M))
    lines = [f"skips under gate env: {sum(reasons.values())} across {passed} passing tests"]
    unaccounted = {}
    for reason, count in reasons.most_common():
        allowed = accounted(reason)
        mark = f"allowed ({allowed})" if allowed else "UNACCOUNTED"
        lines.append(f"  {count:3}x [{mark}] {reason}")
        if not allowed:
            unaccounted[reason] = count
    ok = True
    if unaccounted:
        lines.append(f"\nFAIL {len(unaccounted)} skip reason(s) outside the allow-list")
        ok = False
    # The run itself. `--no-fail-fast` keeps going past a failing binary, so the
    # status is non-zero for any failure - but the FAILED markers are counted on
    # their own, so a wrapper that reports success cannot pass a red binary through.
    # Two shapes a summary-line count alone would miss: a binary that dies before
    # printing its summary (cargo prints `error: <lane> failed` for it), and a
    # summary split mid-line by another binary's concurrent output (the bare
    # `FAILED. N passed; N failed` tail still starts a line).
    if returncode != 0 or failed_lines or error_failed or split_summaries:
        lines.append(
            f"\nFAIL the test run is not green: cargo exited {returncode}, "
            f"{failed_lines} summary(ies) with failures, {error_failed} dead lane(s), "
            f"{split_summaries} split summar{'y' if split_summaries == 1 else 'ies'} "
            f"({failed + bare_failed} failed test(s))"
        )
        if dead_lanes:
            lines.append("  rerun: " + ", ".join(f"cargo test {lane}" for lane in dead_lanes))
        ok = False
    if passed == 0:
        lines.append("\nFAIL no test passed: the run executed nothing that counts")
        ok = False
    if ok:
        lines.append("\nok   every skip is an accounted exception")
    return lines, ok


def main() -> int:
    env = dict(os.environ, KOTAMA_REQUIRE_FIXTURES="1")
    proc = subprocess.run(
        ["cargo", "test", "--workspace", "--all-features", "--no-fail-fast", "--", "--nocapture"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )
    lines, ok = audit(proc.stdout + proc.stderr, proc.returncode)
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(selftest() if sys.argv[1:] == ["--selftest"] else main())
