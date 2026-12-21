#!/usr/bin/env python3
"""Self-test for mutate.py: every guard must fire on the shape it exists for.

The engine's guards each answer to a wrong number that was once reported as
a right one. This builds a throwaway cargo project — one function, one test —
and drives the engine through each guard against it, so a broken guard cannot
pass silently. Run by `just mutate-selftest`.
"""

from __future__ import annotations
import os
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ENGINE = HERE / "mutate.py"

LIB_RS = """pub fn double(x: u32) -> u32 {
    x * 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubles() {
        assert_eq!(super::double(21), 42);
    }
}
"""

CARGO_TOML = """[package]
name = "mutate-selftest-probe"
version = "0.1.0"
edition = "2021"
"""


def make_project(root: pathlib.Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (root / "src" / "lib.rs").write_text(LIB_RS, encoding="utf-8", newline="\n")


def write_spec(root: pathlib.Path, test: list[str], mutations: list[dict]) -> pathlib.Path:
    # root must be explicit: the probe project is not the one the engine lives in.
    spec = {"root": str(root), "test": test, "files": {"lib": "src/lib.rs"}, "mutations": mutations}
    path = root / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def run(spec: pathlib.Path, env: dict[str, str] | None = None) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(ENGINE), str(spec)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, **(env or {})},
    )
    return proc.returncode, proc.stdout


def main() -> int:
    failures = 0

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        if condition:
            print(f"ok   {name}")
        else:
            failures += 1
            print(f"FAIL {name} {detail}")

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="kotama-mutate-"))
    try:
        make_project(tmp)
        lib = tmp / "src" / "lib.rs"
        original = lib.read_bytes()

        # A mutation the test must catch.
        caught = write_spec(tmp, [], [{"name": "double becomes identity", "find": "    x * 2", "repl": "    x"}])
        code, out = run(caught)
        check("a caught mutant exits 0 and reports CAUGHT", code == 0 and "CAUGHT" in out, f"{code} {out}")
        check("the summary reports the caught count", "caught 1/1 ran" in out, f"{code} {out}")

        check("the file is restored byte for byte", lib.read_bytes() == original)

        # A mutation the test cannot see: the engine must say MISSED and exit 1.
        survived = write_spec(tmp, [], [{"name": "unobserved change", "find": "pub fn double", "repl": "pub fn doubled"}])
        lib.write_text(LIB_RS.replace("assert_eq!(super::double(21), 42);", "assert_eq!(1, 1);"), encoding="utf-8")
        code, out = run(survived)
        check("a surviving mutant exits 1 and reports MISSED", code == 1 and "MISSED" in out, f"{code} {out}")
        lib.write_bytes(original)

        # An anchor that is not there: ANCHOR, not MISSED, and never exit 0.
        missing = write_spec(tmp, [], [{"name": "no such anchor", "find": "THIS IS NOT IN THE FILE", "repl": ""}])
        code, out = run(missing)
        check("a missing anchor reports ANCHOR and does not exit 0", code != 0 and "ANCHOR n=0" in out, f"{code} {out}")

        # A red baseline: the engine must refuse before mutating anything.
        broken = write_spec(tmp, [], [{"name": "never applied", "find": "    x * 2", "repl": "    x"}])
        lib.write_text(LIB_RS.replace("x * 2", "x * 2 +"), encoding="utf-8")
        code, out = run(broken)
        check("a red baseline is refused with exit 3", code == 3, f"{code} {out}")
        lib.write_bytes(original)

        # A selection that matches no test: cargo exits 0, so the engine must
        # count tests rather than trust the exit code.
        zero = write_spec(tmp, ["--", "no_such_test_anywhere"], [{"name": "never applied", "find": "    x * 2", "repl": "    x"}])
        code, out = run(zero)
        check("a zero-test baseline is refused with exit 4", code == 4, f"{code} {out}")
        check("a refused baseline leaves the file untouched", lib.read_bytes() == original)


        # A mutant that does not compile. cargo exits 101 for a compile error and
        # for a failing assertion alike, so the exit code alone called this CAUGHT
        # — twice in a row, a mutant with a typo in its replacement was reported
        # as caught and the gap it was meant to pin stayed open. The engine must
        # tell the two apart by the output, name it, and fail the run.
        unbuilt = write_spec(tmp, [], [{"name": "does not compile", "find": "    x * 2", "repl": "    x * "}])
        code, out = run(unbuilt)

        check(
            "a non-compiling mutant reports BUILD-FAIL and exits 7",
            code == 7 and "BUILD-FAIL" in out and "CAUGHT" not in out,
            f"{code} {out}",
        )
        check("a non-compiling mutant is restored byte for byte", lib.read_bytes() == original)

        check(
            "the summary reports no caught mutants for a build failure",
            "caught 0/0 ran" in out,
            f"{code} {out}",
        )

        # The summary line is what a reviewer reads, so it is pinned separately
        # from the exit code: swapping the two counts left this file green while
        # the run that prints rc 7 said "0 build failure(s), 1 anchor failure(s)".
        check(
            "the summary counts the build failure, not an anchor failure",
            "1 build failure(s)" in out and "0 anchor failure(s)" in out,
            f"{code} {out}",
        )

        # Colour on: cargo paints the word `error`, so a line-anchored match on the
        # diagnostic would miss it and a compile failure would look like a catch.
        # The runner passes `--color never`, so the verdict must not depend on the
        # terminal. `ci.yml` sets CARGO_TERM_COLOR=always, so this is a real shape.
        ccode, cout = run(unbuilt, {"CARGO_TERM_COLOR": "always"})
        check(
            "a compile failure is still BUILD-FAIL with colour forced on",
            ccode == 7 and "BUILD-FAIL" in cout,
            f"{ccode} {cout}",
        )
        check("the coloured run is restored", lib.read_bytes() == original)

        # A failing assertion whose message happens to contain the diagnostic
        # phrase. The mutant compiled and its test ran, so it was caught; a
        # substring search over the whole output would call it a build failure.
        # This is what the line anchor exists for, so it is pinned here.
        noisy = write_spec(tmp, [], [
            {"name": "message mentions the phrase", "find": "assert_eq!(super::double(21), 42);",
             "repl": "assert_eq!(super::double(21), 41, \"error: could not compile\");"},
        ])
        code, out = run(noisy)
        check(
            "a passing compile whose message mentions the phrase is still caught",
            code == 0 and "CAUGHT" in out and "BUILD-FAIL" not in out,
            f"{code} {out}",
        )

        # A mutant that makes the test hang. The run must end as TIMEOUT, not hold
        # the whole thing open, and the file must still be restored.
        hung = {"root": str(tmp), "test": [], "timeout_seconds": 2,
                "files": {"lib": "src/lib.rs"},
                "mutations": [{"name": "spins forever", "file": "lib",
                                "find": "    x * 2", "repl": "    loop { std::hint::spin_loop() }"}]}
        (tmp / "hang.json").write_text(json.dumps(hung), encoding="utf-8")
        code, out = run(tmp / "hang.json")
        check(
            "a hanging mutant reports TIMEOUT and exits 8",
            code == 8 and "TIMEOUT" in out and "1 timeout(s)" in out,
            f"{code} {out}",
        )
        check("a hanging run is restored", lib.read_bytes() == original)

        # The phrase at the start of a line, printed by a test that compiled and
        # ran. libtest prints a `test result:` line when tests ran and a build
        # failure runs none, so the guard is the absent result line, not the
        # anchor's position.
        forged = write_spec(tmp, [], [
            {"name": "forged build failure", "find": "assert_eq!(super::double(21), 42);",
             "repl": "assert_eq!(super::double(21), 41, \"\\nerror: could not compile forged by a test\");"},
        ])
        fcode, fout = run(forged)
        check(
            "a test that prints the phrase at line start is still caught",
            fcode == 0 and "CAUGHT" in fout and "BUILD-FAIL" not in fout,
            f"{fcode} {fout}",
        )

        # A timeout that cannot mean what it says: zero or negative would make
        # every run time out at once, which reads as the opposite of "no limit".
        for label, raw in [("zero", "0"), ("negative", "-5"), ("text", '"soon"')]:
            bad = {"root": str(tmp), "test": [], "files": {"lib": "src/lib.rs"},
                   "mutations": [], "timeout_seconds": json.loads(raw)}
            (tmp / f"bad-{label}.json").write_text(json.dumps(bad), encoding="utf-8")
            code, out = run(tmp / f"bad-{label}.json")
            check(
                f"a {label} timeout is refused with exit 2",
                code == 2 and "timeout_seconds" in out,
                f"{code} {out}",
            )

        # A compile error whose offending source line happens to contain the
        # words. rustc echoes that line, so a plain search for the phrase would
        # find it and suppress the build-failure verdict; only libtest's own
        # `test result:` line should count, and no test ran here.
        echo = write_spec(tmp, [], [
            {"name": "source echoes the words", "find": "    x * 2",
             "repl": "    let _: u32 = \"test result:\";"},
        ])
        ecode, eout = run(echo)
        check(
            "a source echo containing the words is still BUILD-FAIL",
            ecode == 7 and "BUILD-FAIL" in eout,
            f"{ecode} {eout}",
        )


        # Anchor failure and build failure in the same run: the anchor wins (a
        # mutant that never applied has nothing to compile), and the summary still
        # shows both counts so neither is hidden by the exit code.
        mixed = write_spec(tmp, [], [
            {"name": "M2 anchor gone", "find": "THIS IS NOT HERE", "repl": "x"},
            {"name": "M9 broken", "find": "    x * 2", "repl": "    x * "},
        ])
        anchored_mixed = json.loads(mixed.read_text(encoding="utf-8"))
        anchored_mixed["anchor_comments"] = False
        mixed.write_text(json.dumps(anchored_mixed), encoding="utf-8")
        code, out = run(mixed)
        check(
            "an anchor failure outranks a build failure (exit 5)",
            code == 5 and "1 build failure(s)" in out and "1 anchor failure(s)" in out,
            f"{code} {out}",
        )
        check("a mixed run leaves the file untouched", lib.read_bytes() == original)

        check("the noisy run is restored", lib.read_bytes() == original)
        # Comment anchors, opt-in. A spec named `M<n>` that sets `anchor_comments`
        # must find a `mutate: M<n>` comment for every mutant it names; without the
        # opt-in the same spec is not checked at all, so the existing specs — which
        # predate comment ids — are not refused by a gate they never asked for.
        named = [{"name": "M1 double becomes identity", "find": "    x * 2", "repl": "    x"}]

        def anchored(spec_path: pathlib.Path, on: bool) -> tuple[int, str]:
            spec = json.loads(spec_path.read_text(encoding="utf-8"))
            spec["anchor_comments"] = on
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            return run(spec_path)

        # With no comment in the source, the opt-in refuses with exit 6 and names M1.
        spec_path = write_spec(tmp, [], named)
        code, out = anchored(spec_path, True)
        check(
            "an opted-in mutant with no comment is refused with exit 6",
            code == 6 and "ORPHAN" in out and "M1" in out,
            f"{code} {out}",
        )

        # The refusal must come before any mutant runs. "The file is untouched"
        # does not show that — the engine restores after every mutant, so an
        # untouched file is true even when the mutants ran first. What shows it
        # is the absence of a verdict line: a mutant that ran prints CAUGHT or
        # MISSED before the refusal.
        check(
            "the refusal runs before any mutant (no verdict line printed)",
            "CAUGHT" not in out and "MISSED" not in out,
            f"{code} {out}",
        )
        check("the refusal leaves the file untouched", lib.read_bytes() == original)

        # Without the opt-in the same spec runs as before: caught, exit 0.
        code, out = anchored(spec_path, False)
        check("without the opt-in the same spec is not checked", code == 0 and "CAUGHT" in out, f"{code} {out}")

        # With the comment present the opt-in passes and the mutant is still caught.
        lib.write_text(LIB_RS.replace("pub fn double", "/// mutate: M1\npub fn double"), encoding="utf-8")
        commented = lib.read_bytes()
        code, out = anchored(spec_path, True)
        check(
            "an opted-in mutant with its comment is caught, exit 0",
            code == 0 and "CAUGHT" in out and "ORPHAN" not in out,
            f"{code} {out}",
        )
        check("the commented file is restored byte for byte", lib.read_bytes() == commented)

        # A range `M1-M2` on one comment line covers both ends.
        lib.write_text(LIB_RS.replace("pub fn double", "/// mutate: M1-M2\npub fn double"), encoding="utf-8")
        two = write_spec(tmp, [], named + [{"name": "M2 unobserved", "find": "pub fn double", "repl": "pub fn doubled"}])
        code, out = anchored(two, True)
        check("a range comment covers both ids", "ORPHAN" not in out, f"{code} {out}")
        lib.write_bytes(original)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
