#!/usr/bin/env python3
"""One-token mutation runner: apply each mutation, run the tests, expect red.

Every mutation is the same shape and differs only in which files, which tests,
and what to replace. This is that shape, written once, driven by a JSON spec:

    {
      "test": ["-p", "kotama-proxy"],
      "files": {"plan": "crates/proxy/src/hook_plan.rs"},
      "mutations": [
        {"name": "...", "file": "plan", "find": "...", "repl": "..."}
      ]
    }

"root" is optional and defaults to the repository this script lives in; an
explicit root is only for a worktree outside the tree.

Rules the engine enforces, each learned from a mistake that produced a wrong
number before the rule existed:

  - The baseline must be green AND run at least one test. A broken baseline makes
    every mutant look CAUGHT (reported as 4/4 twice), and a selection that
    matches nothing makes every mutant look MISSED (cargo exits 0). A broken
    *mutant* is the same wrong number from the other side, and gets its own
    verdict: BUILD-FAIL.
  - Every anchor must match exactly once. A silent no-op makes a mutant look
    MISSED when it never applied.
  - ANCHOR and MISSED are different verdicts, so an equivalence claim can only
    be made about a mutant that actually ran.
  - A mutant that does not compile is BUILD-FAIL, not CAUGHT. cargo exits 101 for
    a compile error and for an assertion alike; only "could not compile" in the
    output tells them apart, and a mutant nobody ran tests against has not been
    shown to be caught. The run fails on it.
  - Files are restored after each mutant and the tree is re-verified green.

Exit code: 0 when every mutant that ran was caught and the tree is green;
1 when some mutant that ran survived; 3 or 4 when the baseline is refused;
5 when an anchor matched nothing (a mutant that never ran is not a pass);
6 when a named mutant has no `mutate: M<n>` comment in the files it mutates.
7 when a mutant did not compile (BUILD-FAIL); it was never tested.
8 when a run hit the timeout and was killed - a mutant, the baseline, or the
restore check - because it never reached a verdict. A run that does not
finish is not a pass, for the same reason a compile error is not.
2 when the arguments are unusable, 130 when the run is interrupted; a spec file
that cannot be read raises instead, which is a bug in the spec rather than a verdict.
Anchors outrank build failures, which outrank timeouts: 5, then 7, then 8. A
mutant that never applied has nothing to compile, and one that would not
compile never reached a run that could hang. The summary prints all three
counts, so no verdict is hidden by the exit code.
"""

from __future__ import annotations
import json
import os
import pathlib
import re
import signal
import subprocess
import sys


DEFAULT_TIMEOUT_SECONDS = 900
# How long to wait for output after the kill before abandoning it.
POST_KILL_TIMEOUT_SECONDS = 5
# A day. Longer than that is a mistake, not a request.
MAX_TIMEOUT_SECONDS = 86_400


# The run in flight, if any. A signal handler runs between frames where the
# local `proc` is out of reach; without this a Ctrl-C would restore the file and
# leave cargo - in its own session, deaf to the terminal - running as an orphan.
_ACTIVE: tuple[subprocess.Popen, int | None] | None = None


def _kill_run(proc: subprocess.Popen, child_pgid: int | None) -> None:
    """Stop a run and, where the platform has them, its whole process group."""
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if killpg is not None and sigkill is not None and child_pgid is not None:
        try:
            killpg(child_pgid, sigkill)
            return
        except (ProcessLookupError, PermissionError):
            pass
    proc.kill()


def _abandon_output(proc: subprocess.Popen) -> str:
    """Collect what a killed run still has to say, then stop waiting for it."""
    try:
        stdout, _ = proc.communicate(timeout=POST_KILL_TIMEOUT_SECONDS)
        return stdout or ""
    except subprocess.TimeoutExpired:
        pass
    # The kill can miss: a child may have moved into a new session, and the
    # no-group fallback only stops the one process we own. Reading without a
    # bound would hang the run on a pipe nobody is going to close, which is the
    # failure the timeout exists to prevent. Give up on the output; the verdict
    # does not depend on it.
    if proc.stdout is not None:
        proc.stdout.close()
    try:
        proc.wait(timeout=POST_KILL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    return ""


def run_tests(
    root: pathlib.Path,
    test_args: list[str],
    env: dict[str, str],
    timeout: float,
) -> tuple[int, int, bool, bool]:
    """Run the selection; return (exit code, tests that passed, built, timed out).

    `built` is false when cargo stopped at a compile error. The exit code alone
    cannot tell that from an assertion failure - both are 101 - and a mutant that
    does not compile has not been shown to be caught by anything.

    `timeout` is not a nicety. A mutant can make a test hang, and a hanging test
    can leak a child of its own: the run then blocks on reading a pipe that the
    grandchild still holds, long after cargo itself is a zombie. The whole run is
    started in its own session so the kill reaches that grandchild too - killing
    only `cargo` leaves the pipe open and the read never returns."""
    proc = subprocess.Popen(
        # `--color never`: with colour on, cargo paints the word `error`, so a
        # line-anchored match on the diagnostic misses it and a compile failure
        # looks like a catch. The whole-run text is parsed here, so it must not
        # depend on the terminal. `CARGO_TERM_COLOR` can also turn it on by
        # environment, hence the explicit flag rather than relying on a pipe.
        ["cargo", "test", "-q", "--color", "never", *test_args],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        start_new_session=True,
    )
    global _ACTIVE
    # Remember the group while the child is certainly alive: once it exits,
    # `getpgid` fails and the grandchild holding the pipe would escape. Both the
    # lookup and the call are POSIX-only; Windows has neither, so the group is
    # simply unknown there and the kill falls back to the one process we own.
    getpgid = getattr(os, "getpgid", None)
    try:
        child_pgid = getpgid(proc.pid) if getpgid is not None else None
    except OSError:
        child_pgid = None
    _ACTIVE = (proc, child_pgid)
    timed_out = False
    try:
        stdout, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        # Kill the session, not the process: the child that holds the pipe is
        # usually a grandchild, and it is the one keeping the read from ending.
        _kill_run(proc, child_pgid)
        stdout = _abandon_output(proc)
    finally:
        _ACTIVE = None
    output = stdout or ""
    ran = sum(int(n) for n in re.findall(r"(\d+) passed", output))
    if timed_out:
        # `built` is not consulted on this path - TIMEOUT pre-empts the
        # build verdict - so it is reported as unknown (False) rather than
        # asserted True; a caller reading the tuple must not be told the
        # build succeeded when nobody looked.
        return proc.returncode if proc.returncode is not None else -1, ran, False, True
    failed_to_build = (
        re.search(r"^error: could not compile", output, re.MULTILINE) is not None
        # Match libtest's own line, not the phrase: a compile error echoes the
        # offending source line, and that line can contain the words.
        and re.search(r"^test result: (?:ok|FAILED)\.", output, re.MULTILINE) is None
    )
    return proc.returncode, ran, not failed_to_build, False

def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    spec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    root = (
        pathlib.Path(spec["root"])
        if "root" in spec
        else pathlib.Path(__file__).resolve().parent.parent
    )
    env = dict(os.environ, KOTAMA_REQUIRE_FIXTURES="1")
    # Keep the original bytes, not the decoded text: a restore that re-encodes
    # changes line endings and leaves the worktree dirty after a clean run.
    originals = {key: (root / rel).read_bytes() for key, rel in spec["files"].items()}


    # A mutant is on disk between apply and restore. If the process dies there —
    # a timeout, a Ctrl-C — the mutant stays, and the next `git add` commits it.
    # Restore on every signal we can catch; SIGKILL is beyond reach, so a run
    # that was killed hard still deserves a `git diff` before committing.
    def restore_all() -> None:
        for key, rel in spec["files"].items():
            (root / rel).write_bytes(originals[key])

    def on_signal(signum: int, _frame: object) -> None:
        # Stop the run before restoring: the tree is not clean while a test
        # compiled from the mutant is still running against it.
        if _ACTIVE is not None:
            _kill_run(*_ACTIVE)
        restore_all()
        print(f"restored on signal {signum}; the tree is clean, the run is not a result")
        sys.exit(130)

    # By name: SIGHUP does not exist on Windows, and an unconditional attribute
    # lookup here would stop the engine before its first run, so none of the
    # group-kill fallbacks above would ever be reached.
    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, on_signal)

    # A per-run ceiling, so a mutant that makes a test hang ends as TIMEOUT
    # instead of holding the whole run open. Generous by default: a slow but
    # healthy spec should never hit it. A non-positive or absurd value is a spec
    # bug, not a request for "no timeout" - zero would otherwise mean every run
    # times out immediately, which reads as the opposite of what it says.
    raw_timeout = spec.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    # `True` is an int in Python and would read as 1 second; a bool here is a
    # spec mistake like any other non-number.
    if isinstance(raw_timeout, bool):
        print(f"timeout_seconds must be a number, got {raw_timeout!r}")
        return 2
    try:
        timeout = float(raw_timeout)
    except (TypeError, ValueError):
        print(f"timeout_seconds must be a number, got {raw_timeout!r}")
        return 2
    if not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        print(f"timeout_seconds must be above 0 and at most {MAX_TIMEOUT_SECONDS}, got {timeout:g}")
        return 2
    baseline, ran, _, baseline_timed_out = run_tests(root, spec["test"], env, timeout)
    print(f"baseline: {baseline} ({ran} tests)")
    if baseline_timed_out:
        print(f"baseline timed out after {timeout:g}s")
        return 8
    if baseline != 0:
        print("REFUSED: baseline is not green; a red build makes every mutant look caught")
        return 3
    if ran == 0:
        print("REFUSED: the selection ran zero tests; a mutant cannot be caught by nothing")
        return 4

    # A `mutate: M<n>` comment in the source is the claim that this mutant is
    # the one a named test catches. Before any mutant runs, every `M<n>` this
    # spec names must have such a comment in the files it mutates: a mutant
    # with no comment is a claim nobody can trace back to a test's intent.
    # The reverse (a comment naming an `M` this spec does not have) is not an
    # error, because one source file is shared by several specs: `lib.rs` carries
    # both this spec's M1-M16 and `proxy-built-table.json`'s M1-M13, which are
    # two unrelated numbering. Several specs may opt in on the same source file
    # (registry `lib.rs` has eight): the anchor scan reads every `mutate:` block in
    # the files a spec lists, so an id is only safe while one number names one
    # mutation across the specs that share the file. Opt-in is per spec
    # (`"anchor_comments": true`): the existing specs were written before comments
    # carried ids, and refusing them all would be a gate rejecting what it was
    # never asked to check.
    ids = {
        match.group(1)
        for mutation in spec["mutations"]
        if (match := re.match(r"^M(\d+)\b", mutation["name"]))
    }
    if spec.get("anchor_comments", False):
        # A `mutate:` doc line anchors every `M<n>` written on it, and `M10-M14`
        # covers the whole range, not just its ends. Only doc comments count:
        # the mutation names themselves live in the spec, not the source.
        anchored: set[str] = set()
        for key, rel in spec["files"].items():
            source = originals[key].decode("utf-8")
            commented: set[str] = set()
            # A `mutate:` line and the `///` lines that continue it are one block.
            in_block = False
            for line in source.splitlines():
                stripped = line.lstrip()
                if not stripped.startswith("///") and not stripped.startswith("//"):
                    in_block = False
                    continue
                if "mutate:" in stripped:
                    in_block = True
                if not in_block:
                    continue
                for start, end in re.findall(r"\bM(\d+)(?:-M(\d+))?\b", stripped):
                    commented |= {str(n) for n in range(int(start), int(end or start) + 1)}
            anchored |= commented
        files = ", ".join(spec["files"].values())
        for missing in sorted(ids - anchored, key=int):
            print(f"  ORPHAN      M{missing} has no `mutate: M{missing}` comment in {files}")
        if ids - anchored:
            print("REFUSED: a mutant without its comment anchor is a claim nobody can trace")
            return 6

    results: list[tuple[str, str]] = []
    for mutation in spec["mutations"]:
        key = mutation.get("file") or next(iter(spec["files"]))
        path = root / spec["files"][key]
        raw = originals[key]
        source = raw.decode("utf-8")
        eol = "\r\n" if "\r\n" in source else "\n"
        find = mutation["find"].replace("\n", eol)
        repl = mutation["repl"].replace("\n", eol)
        count = source.count(find)
        if count != 1:
            results.append((mutation["name"], f"ANCHOR n={count}"))
            continue
        # Write the mutant with the file's own line endings so only the mutation differs.
        mutated = source.replace(find, repl)
        path.write_bytes(mutated.encode("utf-8"))
        try:
            code, _, built, timed_out = run_tests(root, spec["test"], env, timeout)
        finally:
            path.write_bytes(raw)
        if timed_out:
            # The run never finished. Tests that already reported may have
            # shown something, but the run as a whole did not reach a verdict.
            results.append((mutation["name"], "TIMEOUT"))
        elif not built:
            # A mutant that does not compile was not caught by a test; cargo
            # stopped before any ran. Report it as what it is, and fail the run:
            # two review rounds in a row passed a build failure off as a catch.
            results.append((mutation["name"], "BUILD-FAIL"))
        else:
            results.append((mutation["name"], "CAUGHT" if code != 0 else "MISSED"))

    for name, verdict in results:
        print(f"  {verdict:<12} {name}")
    caught = sum(1 for _, v in results if v == "CAUGHT")
    build_failed = sum(1 for _, v in results if v == "BUILD-FAIL")
    timed_out_count = sum(1 for _, v in results if v == "TIMEOUT")
    ran = sum(1 for _, v in results if v in ("CAUGHT", "MISSED"))
    print(f"caught {caught}/{ran} ran, {build_failed} build failure(s), "
          f"{timed_out_count} timeout(s), "
          f"{len(results) - ran - build_failed - timed_out_count} anchor failure(s)")
    restored, _, _, restored_timed_out = run_tests(root, spec["test"], env, timeout)
    print(
        f"restored: {restored}"
        + (" (timed out)" if restored_timed_out else "")
    )
    anchor_failures = len(results) - ran - build_failed - timed_out_count
    if restored != 0 or restored_timed_out or anchor_failures or build_failed or timed_out_count:
        # An anchor that matched nothing means a mutant never ran; a build
        # failure or a timeout means it never got as far as a verdict.
        # None of the three is a pass.
        if anchor_failures:
            return 5
        if build_failed:
            return 7
        if timed_out_count:
            return 8
        if restored_timed_out:
            return 8
        return 1
    return 0 if caught == ran else 1


if __name__ == "__main__":
    sys.exit(main())
