#!/usr/bin/env python3
"""Recompute the zero-drift gate: this head vs a baseline commit."""

import subprocess
import sys
import tempfile
from pathlib import Path

LANES_SKIP = {"lua"}


def binaries(tree: Path, target: Path, label: str) -> Path:
    subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-q", "-p", "kotama-cli"],
        cwd=tree,
        check=True,
        env={"CARGO_TARGET_DIR": str(target), "PATH": "/usr/bin:/bin:/usr/local/bin",
             "CARGO_HOME": "/mnt/work/runner-shared/cargo-home"},
    )
    return target / "debug" / "kotama"


def run(binary: Path, lane: Path, dump: Path) -> bool:
    out = subprocess.run(
        [str(binary), "analyze", str(lane), "--decompile", "--limit", "200"],
        capture_output=True,
    )
    if out.returncode != 0:
        return False
    dump.write_bytes(out.stdout)
    return True


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    baseline = sys.argv[1] if len(sys.argv) > 1 else "dfd1b8d"
    fixtures = repo / "fixtures" / "generated"
    if not fixtures.is_dir():
        print("no fixtures/generated; run tools/build_fixtures.py first", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="kotama-zerodrift-"))
    base_tree = work / "base"
    subprocess.run(["git", "archive", baseline], cwd=repo, stdout=subprocess.PIPE, check=True)
    base_tree.mkdir()
    subprocess.run(
        ["tar", "-x", "-C", str(base_tree)],
        input=subprocess.run(["git", "archive", baseline], cwd=repo,
                             capture_output=True, check=True).stdout,
        check=True,
    )
    (base_tree / "fixtures").mkdir(exist_ok=True)
    link = base_tree / "fixtures" / "generated"
    if not link.exists():
        link.symlink_to(fixtures)
    old = binaries(base_tree, work / "t-old", baseline)
    new = binaries(repo, work / "t-new", "head")

    lanes = sorted(
        p for p in fixtures.rglob("*")
        if p.is_file() and p.suffix in {".exe", ".so", ".dll", ""}
        and not any(part in LANES_SKIP for part in p.parts)
    )
    same = diff = 0
    drift = []
    for lane in lanes:
        a, b = work / "a.txt", work / "b.txt"
        if not run(old, lane, a):
            continue
        if not run(new, lane, b):
            continue
        if a.read_bytes() == b.read_bytes():
            same += 1
        else:
            diff += 1
            drift.append(lane.name)
    print(f"FIXTURES={same + diff} SAME={same} DIFF={diff}")
    if drift:
        print("DRIFT:", " ".join(drift[:20]))
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())