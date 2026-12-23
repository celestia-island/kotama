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
"""

from __future__ import annotations
import collections
import os
import re
import subprocess
import sys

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
    """The allow-list admits the skips it names and refuses everything near them.

    `--selftest`; `just skip-audit-selftest` runs it in the gate. Every line in the
    second group would have passed under an earlier, broader entry ("on this machine").
    """
    failures = 0

    def check(name: str, condition: bool) -> None:
        nonlocal failures
        print(f"ok   {name}" if condition else f"FAIL {name}")
        failures += 0 if condition else 1

    for reason in (
        "set KOTAMA_LIVE_E2E=1 to run the live e2e",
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
    ):
        check(f"refused: {reason}", accounted(reason) is None)
    return failures


def main() -> int:
    env = dict(os.environ, KOTAMA_REQUIRE_FIXTURES="1")
    proc = subprocess.run(
        ["cargo", "test", "--workspace", "--all-features", "--no-fail-fast", "--", "--nocapture"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )
    text = proc.stdout + proc.stderr
    reasons = collections.Counter(m.group(1).strip() for m in SKIP_LINE.finditer(text))
    passed = sum(int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed", text))
    print(f"skips under gate env: {sum(reasons.values())} across {passed} passing tests")
    unaccounted = {}
    for reason, count in reasons.most_common():
        allowed = accounted(reason)
        mark = f"allowed ({allowed})" if allowed else "UNACCOUNTED"
        print(f"  {count:3d}x [{mark}] {reason}")
        if not allowed:
            unaccounted[reason] = count
    if unaccounted:
        print(f"\nFAIL {len(unaccounted)} skip reason(s) outside the allow-list")
        return 1
    print("\nok   every skip is an accounted exception")
    return 0


if __name__ == "__main__":
    sys.exit(selftest() if sys.argv[1:] == ["--selftest"] else main())
