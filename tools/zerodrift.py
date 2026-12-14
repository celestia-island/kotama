#!/usr/bin/env python3
"""Recompute the zero-drift gate: this head versus a baseline commit.

Every fixture under fixtures/generated that is an executable container (ELF,
PE, Mach-O -- decided by magic bytes, not by filename) is decompiled by both
binaries and the outputs are compared byte for byte.

A fixture where *either* side fails is a hard failure: a gate that silently
drops the cases it cannot run is a gate that reports green when the tool itself
is broken. Only when both sides fail the same way is the lane skipped, and the
skip is printed and counted.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Both sides must be able to decompile this many functions. Raised from 200 to a
# value that covers every fixture in the corpus, so the comparison is over whole
# functions rather than each module's first 200.
DECOMPILE_LIMIT = 2000

# 夹具数断言：语料缩水必须可见，所以计数是**硬编码**的。
#
# 114 是 **Linux 台架**的语料（`build_fixtures.py --host-samples` 那一套）。Windows 台架
# 的夹具集不同，在那里跑要用 `--expect-fixtures N` 覆盖，或先按该台的语料重订这个数。
EXPECTED_FIXTURES = 114

MAGICS = (
    b"\x7fELF",  # ELF
    b"MZ",  # PE
    b"\xfe\xed\xfa\xce",  # Mach-O 32 LE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 BE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 BE
    b"\xca\xfe\xba\xbe",  # Mach-O universal
)


def is_executable_container(path: Path) -> bool:
    """Decide by magic bytes; filenames lie (a `.so` may be a linker script)."""
    try:
        head = path.open("rb").read(4)
    except OSError:
        return False
    return any(head.startswith(m) for m in MAGICS)


def build(tree: Path, target: Path) -> Path:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target)
    # 不猜 CARGO_HOME：没设就用调用者的默认。写死一个工作区路径会让脚本在别处不可复现。
    subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-q", "-p", "kotama-cli"],
        cwd=tree,
        check=True,
        env=env,
    )
    return target / "debug" / "kotama"


def decompile(binary: Path, lane: Path) -> tuple[bool, bytes]:
    out = subprocess.run(
        [str(binary), "analyze", str(lane), "--decompile", "--limit", str(DECOMPILE_LIMIT)],
        capture_output=True,
    )
    return out.returncode == 0, out.stdout


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    baseline = sys.argv[1] if len(sys.argv) > 1 else "dfd1b8d"
    # `--expect-fixtures N`：别的台架（Windows 等）语料不同，用它重订口径。
    expect = EXPECTED_FIXTURES
    for arg in sys.argv[1:]:
        if arg.startswith("--expect-fixtures="):
            try:
                expect = int(arg.split("=", 1)[1])
            except ValueError:
                print(f"{arg} is not a number", file=sys.stderr)
                return 2
    fixtures = repo / "fixtures" / "generated"
    if not fixtures.is_dir():
        print("no fixtures/generated; run tools/build_fixtures.py first", file=sys.stderr)
        return 2

    work = Path(tempfile.mkdtemp(prefix="kotama-zerodrift-"))
    try:
        base_tree = work / "base"
        # `--baseline-tree` 逃生口：在 linked worktree 里 `git archive` 会失败，因为
        # `.git` 是指向主仓 `.git/worktrees/...` 的文件，而 `--src` 容器车道只挂 src。
        # 传一个已检出的基线树即可绕开。
        #
        # **位置参数仍被强制校验**：那棵树必须是该 commit 的检出。否则这个逃生口会把
        # 整个门的证据换成「任意目录 vs 本头」——传 HEAD 自身就能 100% 自证 DIFF=0，
        # 而输出仍宣称在比 `baseline`。宁可拒绝运行，也不给一条静默失效的通道。
        #
        # 比较必须是**两个完整 40 位 SHA 的相等**：前缀/子串比对放过了 `a`（HEAD 首字符）
        # 与空串 `''`，两者都能把证据换成自证。
        supplied = [a for a in sys.argv[1:] if a.startswith("--baseline-tree=")]
        if supplied:
            src = Path(supplied[0].split("=", 1)[1]).resolve()
            if not (src / "Cargo.toml").is_file():
                print(f"--baseline-tree={src} is not a kotama checkout", file=sys.stderr)
                return 2
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True
            )
            if head.returncode != 0:
                print(
                    f"--baseline-tree={src} is not a git checkout; cannot verify it is "
                    f"{baseline}",
                    file=sys.stderr,
                )
                return 2
            actual = head.stdout.strip()
            # 把位置参数解析成完整 commit SHA（`rev-parse <x>^{commit}` 拒绝空串与
            # 歧义缩写），再与树侧 SHA 做**相等**比较。
            want = subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"{baseline}^{{commit}}"],
                cwd=repo,
                capture_output=True,
                text=True,
            )
            if want.returncode != 0:
                print(
                    f"the positional commit {baseline!r} is not a resolvable commit; "
                    "pass a full SHA or a ref",
                    file=sys.stderr,
                )
                return 2
            want_sha = want.stdout.strip()
            if want_sha != actual:
                print(
                    f"--baseline-tree={src} is at {actual}, not {want_sha} "
                    f"({baseline}); the positional commit must name the tree you pass",
                    file=sys.stderr,
                )
                return 2
            base_tree = src
        else:
            base_tree.mkdir()
            archive = subprocess.run(
                ["git", "archive", baseline], cwd=repo, capture_output=True
            )
            if archive.returncode != 0:
                print(
                    "git archive failed (linked worktree? pass --baseline-tree=<checkout>):\n"
                    + archive.stderr.decode(errors="replace"),
                    file=sys.stderr,
                )
                return 2
            subprocess.run(["tar", "-x", "-C", str(base_tree)], input=archive.stdout, check=True)
        # 基线侧只需要 `cargo build`，不读夹具；只有从 `git archive` 解出来时才补链接。
        # 逃生口（supplied）分支跳过这段：那棵树的 fixtures 可能已有指向别处（容器内路径）
        # 的软链，`Path.exists()` 对悬空链返回 False，再 symlink 会 FileExistsError。
        if not supplied and (base_tree / "fixtures").is_dir():
            link = base_tree / "fixtures" / "generated"
            if not link.is_symlink() and not link.exists():
                link.symlink_to(fixtures)

        old = build(base_tree, work / "t-old")
        new = build(repo, work / "t-new")

        lanes = sorted(p for p in fixtures.rglob("*") if p.is_file() and is_executable_container(p))
        same = diff = skipped = 0
        failures: list[str] = []
        drift: list[str] = []
        for lane in lanes:
            ok_old, a = decompile(old, lane)
            ok_new, b = decompile(new, lane)
            rel = lane.relative_to(fixtures)
            if not ok_old and not ok_new:
                skipped += 1
                print(f"SKIP both sides failed: {rel}")
                continue
            if not ok_old:
                failures.append(f"{rel}: baseline failed, head succeeded")
                continue
            if not ok_new:
                failures.append(f"{rel}: head failed, baseline succeeded")
                continue
            if a == b:
                same += 1
            else:
                diff += 1
                drift.append(str(rel))

        compared = same + diff
        print(f"FIXTURES={compared} SAME={same} DIFF={diff} SKIPPED={skipped}")
        if drift:
            print("DRIFT:", " ".join(drift[:20]))
        if failures:
            for line in failures:
                print("FAIL:", line)
            print(f"{len(failures)} fixture(s) ran on only one side")
            return 1
        # 两条守卫**必须一起**才等价于「没有静默缩水」：
        #
        #   * 只断言 `len(lanes)`：语料变多、新增夹具两侧同时失败 → `len(lanes)` 变大
        #     就报警了，所以这条其实足够；
        #   * 只断言 `skipped == 0`：枚举变少（比如魔数判断退化）时 skipped 仍是 0，
        #     门会静默绿。
        #
        # 也就是**任一条单独**都可以被另一条兜住，只有两条同删才逃逸 —— 保留两条是
        # 为了让「语料缩水」和「跳过」各自有独立的名字。
        if len(lanes) != expect:
            print(
                f"enumerated {len(lanes)} containers but {expect} are expected; "
                "the corpus or the enumeration changed -- update both deliberately",
                file=sys.stderr,
            )
            return 1
        if skipped:
            print(f"{skipped} fixture(s) failed on both sides; a green gate cannot skip", file=sys.stderr)
            return 1
        return 0 if diff == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())