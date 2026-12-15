#!/usr/bin/env python3
"""Recompute the zero-drift gate: this head versus a baseline commit.

Every fixture under fixtures/generated that is an executable container (ELF,
PE, Mach-O -- decided by magic bytes, not by filename) is decompiled by both
binaries and the outputs are compared byte for byte.

A fixture where *either* side fails is a hard failure: a gate that silently
drops the cases it cannot run is a gate that reports green when the tool itself
is broken. Only when both sides fail the same way is the lane skipped, and the
skip is printed and counted.

Drift policy (the jump-table lookahead): a lane may differ **only** if it is
listed in `crates/decomp/tests/golden/arm_manifest.txt` -- the drift manifest
measured by `kotama-decomp` (one row per function whose jump-table arm count
changes when the relative-table gap lookahead is on). The allowlist is the
manifest's **lane column**: `ALLOWLIST=` in the summary is the number of lanes,
not the number of rows. An allowed diff is printed as `ALLOW:` and counted; a
diff on any other lane is a hard failure. `OK:` therefore means "no diff outside
the allowlist", not "no diff at all".

Two boundaries are inherent to that shape and are stated here so a reader does
not read more into a green run than it proves:

* **The unit is the lane, and the gate does not judge the cause.** A diff inside
  a listed lane passes whatever produced it -- an unrelated change to those
  functions' pseudo-C lands in `ALLOWED` just as the jump-table arms do.
* **The allowlist ships with the head.** The gate proves that *this* head differs
  from the baseline only on the lanes *this* head declares; it cannot tell an
  intended widening from a self-consistent one when the implementation and the
  manifest move in the same commit. The Rust tests in the same PR (row-by-row
  recompute, corpus-completeness, manifest-scale constants) are a **same-head
  second recomputation**, not independent evidence: their expected values are
  computed by that same head's production functions, so moving the lookahead
  window from 8 to 12 *and* recomputing the manifest leaves the gate and those
  tests green together (measured under adversarial review). Real independent
  evidence is only: the comparison against the **fixed baseline** (the delta is
  visible), a human reading of the implementation-and-manifest delta, and the
  four `-O2` goldens -- which fire only when those lanes are touched.

Exit codes: 0 zero drift; 1 drift, or a guard refused to call the run green;
2 usage, or the baseline cannot be loaded; 3 this lane cannot read the object
database; 4 the gate itself broke (a build failed, a module is wider than
DECOMPILE_LIMIT, or an export is not the commit it claims to be).

This gate is a review-evidence tool, not a trust boundary against the code it
runs: it executes the checked-out tools/ and build scripts, and local git state
(.git pointers, .gitattributes, index flags) can steer it. Its OK line says "on
this checkout, with this baseline, the pseudo-C matched" -- nothing more.

What the tool does pin about itself, in `--selftest` (twenty-six states numbered
1..26): both sides are built from `git archive` exports, never the working tree;
every export is verified against `git ls-tree -r` with each blob hashed back to
its object id (git never checks it); the seven inherited GIT_* entry points are
discarded; the pin `--expect-head` resolves is handed to the export (HEAD is read
once); the argv of `main` is forwarded as pinned; the emitted kind is
cross-checked against the arch; and the corpus size and shape, the decompile
limit, a broken build's code and a one-sided failure are all pinned. States 21-26
pin the drift allowlist: the lane column is the unit, `judge_diffs` splits it,
the verdict prefix and exit code follow it, and two whole-gate runs (plus one
refusal) drive `listed -> rc 0` / `unlisted -> rc 1` / `no manifest -> rc 2`
through `run_gate` itself rather than through the pure functions alone. Each
state is red for one named mutation of this file; the PR body carries the table.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

# Both sides must be able to decompile this many functions. Raised from 200 to a
# value that covers every fixture in the corpus, so the comparison is over whole
# functions rather than each module's first 200.
#
# The limit is **checked**, not just passed on the command line: `analyze` prints
# `function_count` in its report, and a module above the limit was only partly
# decompiled on both sides -- equality after the limit would be an artefact of
# the same truncation. That is a hole in this gate, not drift, so it exits
# BUILD_FAIL_RC (state 14).
DECOMPILE_LIMIT = 2000

# 夹具数断言：语料缩水必须可见，所以计数是**硬编码**的。
#
# 114 是 **Linux 台架**的语料（`build_fixtures.py --run --host-samples`，且不带
# `KOTAMA_LD64` / `KOTAMA_LLVM_STRIP`：Mach-O 函数起始表那四条车道要那两个工具，带上
# 就是 118 条）。Windows 台架的夹具集不同，在那里跑要用 `--expect-fixtures=N` 与
# `--expect-corpus=<sha256>` 覆盖，或先按该台的语料重订这两个数。
#
# **两张表是手工同步的**：本文件的 `MAGICS` 与 `kotama-decomp` 完备性测试里的同名表。
# 机械校验只有「枚举出的容器数 == 本常量」这一条，且它只覆盖语料里真的出现过的魔数
# （目前是 ELF / `MZ` / Mach-O 64 BE）。
#
# 漂移清单也是按这份 114 车道语料测的：换语料（例如带上那两个工具后的 118 条）要连
# `crates/decomp/tests/golden/arm_manifest.txt` 与它的规模常数一起重订。
EXPECTED_FIXTURES = 114

# 语料的**形态**摘要（**不是内容哈希**）：同样的条数、不同的路径/字节数/魔数，仍是不同的
# 语料。对排序后的 `(相对路径, 字节数, 前 4 字节)` 取 sha256（见 `corpus_digest`），
# 成功行打出前 16 位。**同尺寸、同魔数、中间字节全换掉，它不会变**——这是刻意留在「已知
# 边界」里的：它证明「这份语料被重新声明过」，不证明每个夹具的每个字节。别的台架用
# `--expect-corpus=<sha256>` 重订，或用 `--expect-corpus=none` 明确关掉。
#
# 本值（46005cd6…）与 #219 正文里的 fb17291b… **不同**，成因已复算：`corpus_digest` 与
# `af0c244` 逐字节相同、车道集与分类也相同，而本机 lua 三件 `.so` 与
# `cross/aarch64-macho/macho` 的 mtime 是 2026-12-15 08:48:25–08:48:32、整批 114 条都落在
# 08:47–08:48（`stat` 实测；保留 mtime 的 3 个 `host-samples` 拷贝除外），晚于 #219 的
# 08:11:46 合并 —— 两次测量之间语料被**重建重落盘**，字节数变了，不是算法或车道集变化。
#
# **台架依赖**：漂移清单里 lua / Mach-O 的那几行绑的就是这套 gitignored 二进制；换台架或
# 用不同工具链从干净状态重建后，`EXPECTED_CORPUS` 与清单的行为值都可能一起变（要在新语料上
# 重测清单，而不是把旧值当跨台不变量）。
EXPECTED_CORPUS = "46005cd639780d06db6f947a9af1f355f6a656582dd4940248a2eceac47e004a"

DEFAULT_BASELINE = "dfd1b8d06ca3ff07c4042b97a7e409e00e38d290"

# 门自己坏了（构建失败 / 模块宽于 DECOMPILE_LIMIT / 导出与 commit 不符）= 4。必须与
# 「有漂移」（1）区分开：把门坏读成「这个 PR 漂了」，和反过来读，都是错的。
BUILD_FAIL_RC = 4

# `analyze --decompile` 先打报告，再打伪 C；**没有反编译器的架构**打的是这份清单头。
# 两种车道用输出区分（不是问报告）：报告里的 `arch` 与发射器不一致，本身就是要抓的
# 不一致，所以报告只用来交叉校验，不当作分类依据。
LISTING_MARKER = b"instruction listing; no decompiler for this architecture"

# 反编译器覆盖的架构；其余架构一律出清单。与 `kotama-decomp` 的判据同源。
DECOMPILED_ARCHES = ("x86_64", "x86")


def gitenv() -> dict[str, str]:
    """每个 git 调用都必须用的环境——**白名单，不是黑名单**。

    逐个堵 `GIT_*` 是堵不完的：`GIT_DIR` 指向一个「HEAD 与基线同 tree」的伪仓，
    端到端就能让真漂移仓跑出 `OK: … DIFF=0`（实测）。同理 `GIT_OBJECT_DIRECTORY`、
    `GIT_ALTERNATE_OBJECT_DIRECTORIES`、`GIT_COMMON_DIR`、`GIT_INDEX_FILE`、
    `GIT_REPLACE_REF_BASE`、`GIT_CONFIG_COUNT` 都各自是一条独立的绕过面。

    所以这里把继承来的 `GIT_*` **全部剔除**，只放回我们自己要的
    `GIT_NO_REPLACE_OBJECTS=1`（关掉 replace ref 读取）。`--selftest` 的态 10 逐个
    注入这七个变量后调 `export_head`，断言导出内容仍是真 commit——断言的是行为，
    不是「键集里没有它」。
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


# 容器判定只看头 4 字节。Mach-O 的字面必须按**磁盘字节序**读：`fe ed fa ce` 是
# `MH_MAGIC`（0xfeedface）**大端**写下的 32 位文件，`ce fa ed fe` 是它的小端版；64 位同理
# （`fe ed fa cf` 大端 / `cf fa ed fe` 小端）。旧注释把两对标反了（复核指出）。
MAGICS = (
    b"\x7fELF",  # ELF
    b"MZ",  # PE
    b"\xfe\xed\xfa\xce",  # Mach-O 32 位，大端（0xfeedface）
    b"\xce\xfa\xed\xfe",  # Mach-O 32 位，小端
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 位，大端（0xfeedfacf）
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 位，小端（本语料唯一那条 arm64 Mach-O 就是它）
    b"\xca\xfe\xba\xbe",  # Mach-O universal（fat）
)


def is_executable_container(path: Path) -> bool:
    """Decide by magic bytes; filenames lie (a `.so` may be a linker script)."""
    try:
        head = path.open("rb").read(4)
    except OSError:
        return False
    return any(head.startswith(m) for m in MAGICS)


# 允许列表的**唯一来源**：`kotama-decomp` 的漂移清单（相对 head 导出的仓根）。
# 门只读它的**车道列**（第 1 列），行内的「哪个函数、几张表、多少条手臂」由 Rust 测试
# 复算 —— 一个判据只有一个家。
MANIFEST_REL = "crates/decomp/tests/golden/arm_manifest.txt"


def parse_allowlist(text: str) -> set[str]:
    """清单正文 → 允许漂移的车道集合（第 1 列，注释与空行跳过）。

    只认第 1 列是有意的：车道是零漂移门的比较单位（`analyze --decompile` 的输出是
    整文件的），函数级的 `rva` / `base:arms` 由 Rust 侧的清单测试复算。
    """
    lanes: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lanes.add(line.split()[0])
    return lanes


def judge_diffs(diffs: list[str], allowlist: set[str]) -> tuple[list[str], list[str]]:
    """把差异车道分成 (允许列表内, 列表外)。列表外非空 = 门必须红。

    纯函数：`run_gate` 与 `--selftest` 走同一段判据（自己内联一份判断的测试只钉住
    「我以为的判据」，不是门的行为）。

    MUT:zerodrift-allowlist-judge-ignores-list — 改成「所有差异都算允许」
    （`return list(diffs), []`）：自测 22 与 25 态立刻红（一个纯函数态、一个整门态）。
    """
    allowed = [lane for lane in diffs if lane in allowlist]
    unlisted = [lane for lane in diffs if lane not in allowlist]
    return allowed, unlisted


def verdict_line(unlisted: list[str]) -> str:
    """汇总行的前缀：`OK` 只在没有列表外差异时，否则 `FAIL`。

    MUT:zerodrift-verdict-rc-always-zero — 把本函数改成恒 `"OK"`（或把 `rc_for` 改成
    恒 `return 0`）：自测里 **`an unlisted diff` 这一态**立刻红（前缀与 rc 是同一条
    断言的两半，所以两个变体都只红这一态，不是两态）。
    """
    return "OK" if not unlisted else "FAIL"


def rc_for(unlisted: list[str]) -> int:
    """**允许列表判据**的退出码：有列表外差异 = 1（有漂移）；没有 = 0。

    它是**判据那一条**的计算点，不是 `run_gate` 的唯一 rc 出口 —— 另有 provenance /
    基线导出 / 归属三类 `return 2`，语料计数与形态摘要两道守卫、单侧失败、有跳过各
    `return 1`，以及 `build()` / `tar_extract()` 的 `SystemExit(4)`（门坏了）。
    rc=1 因此有多种与本判据无关的来源，读 rc 的人要连 `FAIL:` / `SKIPPED` / 计数行一起看。
    """
    return 0 if not unlisted else 1


def build(tree: Path, target: Path) -> Path:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target)
    # 不猜 CARGO_HOME：没设就用调用者的默认。写死一个工作区路径会让脚本在别处不可复现。
    built = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-q", "-p", "kotama-cli"],
        cwd=tree,
        capture_output=True,
        text=True,
        env=env,
    )
    if built.returncode != 0:
        # 受控失败：说明是哪一侧、在哪个 cwd、stderr 尾巴，而不是抛 traceback。
        # **rc=4**，不能是 1 —— 1 是「有漂移」，两者必须可区分：门自己坏了不该被读成
        # 「这个 PR 漂了」。（解析失败用 2。）
        tail = (built.stderr or built.stdout).strip().splitlines()[-8:]
        # `raise SystemExit(<str>)` 的退出码恒为 1，与「有漂移」同码；必须显式给 4。
        print(
            f"cargo build failed in {tree} (rc=4: the gate broke, this is not drift)",
            file=sys.stderr,
        )
        print("\n".join(tail), file=sys.stderr)
        raise SystemExit(BUILD_FAIL_RC)
    binary = target / "debug" / "kotama"
    if not binary.is_file():
        # 同函数另一条失败路径也必须退 BUILD_FAIL_RC；`SystemExit(<str>)` 恒为 1，
        # 那正是「有漂移」的码——门坏了不能被读成「这个 PR 漂了」。
        print(f"cargo build produced no binary at {binary} (rc=4: gate broke)", file=sys.stderr)
        raise SystemExit(BUILD_FAIL_RC)
    return binary


def decompile(binary: Path, lane: Path) -> tuple[bool, bytes]:
    out = subprocess.run(
        [str(binary), "analyze", str(lane), "--decompile", "--limit", str(DECOMPILE_LIMIT)],
        capture_output=True,
        env=gitenv(),
    )
    return out.returncode == 0, out.stdout


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    """Run git in `repo` with the gate's environment; the caller reads the exit code."""
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, env=gitenv()
    )


def blob_matches_oid(oid: str, body: bytes) -> bool:
    """Recompute a blob's object id and compare it with the name it was read under.

    Git reads a loose object by file name and **does not verify its content**, so a
    checkout whose `.git/objects` is writable can serve rewritten bytes under a
    committed id, and `git archive`, `git ls-tree` and `git cat-file` will agree on
    the forgery (`git fsck` is the only stdlib witness). Hashing the body here is
    what makes the export check two independent sources instead of one (state 15).
    """
    header = b"blob " + str(len(body)).encode() + b"\0"
    digest = hashlib.sha256 if len(oid) == 64 else hashlib.sha1
    return digest(header + body).hexdigest() == oid.lower()


def read_objects(repo: Path, oids: list[str]) -> tuple[dict[str, bytes] | None, str]:
    """Read blobs with one `git cat-file --batch`; returns (blobs, "") or (None, reason).

    Every body must hash to the id it was requested under (see `blob_matches_oid`):
    a stream that parses is not the same as a stream that is the commit's content.
    """
    if not oids:
        return {}, ""
    request = "".join(oid + "\n" for oid in oids).encode()
    out = subprocess.run(
        ["git", "cat-file", "--batch"], cwd=repo, input=request, capture_output=True, env=gitenv()
    )
    if out.returncode != 0:
        return None, (
            f"git cat-file --batch failed in {repo}: "
            + out.stderr.decode(errors="replace").strip()
        )
    data = out.stdout
    position = 0
    blobs: dict[str, bytes] = {}
    while position < len(data):
        newline = data.find(b"\n", position)
        if newline < 0:
            return None, f"unparseable git cat-file stream while reading {repo}"
        header = data[position:newline].split(b" ")
        if len(header) >= 2 and header[1] == b"missing":
            return None, f"object {header[0].decode(errors='replace')} is missing from {repo}"
        if len(header) != 3 or header[1] != b"blob":
            return None, f"cannot read the object stream of {repo}"
        oid = header[0].decode()
        try:
            size = int(header[2])
        except ValueError:
            return None, f"unparseable git cat-file size for {oid}"
        start = newline + 1
        if start + size > len(data):
            return None, f"truncated git cat-file body for {oid}"
        body = data[start : start + size]
        if not blob_matches_oid(oid, body):
            return None, (
                f"the object {oid} in {repo} does not hash to its name; the object "
                "database was rewritten under a committed id"
            )
        blobs[oid] = body
        position = start + size + 1  # the batch stream closes every body with one newline
    return blobs, ""


def verify_exported_tree(repo: Path, sha: str, dest: Path) -> tuple[bool, str]:
    """Verify an untarred export against `git ls-tree -r <sha>`: the file set and every blob.

    `git archive` runs the archive-side `.gitattributes` filters, so an
    `export-ignore` drops a path from the tarball and an `export-subst` rewrites a
    blob. Either one turns the export into a projection of the commit -- and a
    gate comparing two projections compares files the reviewer never asked about.
    Both are refused here by name, before anything is built (state 13).
    """
    listed = subprocess.run(
        ["git", "ls-tree", "-r", "-z", sha], cwd=repo, capture_output=True, env=gitenv()
    )
    if listed.returncode != 0:
        return False, (
            f"git ls-tree -r {sha} failed in {repo}: "
            + listed.stderr.decode(errors="replace").strip()
        )
    entries: dict[str, tuple[str, str]] = {}
    for record in listed.stdout.split(b"\0"):
        if not record:
            continue
        meta, tab, path = record.partition(b"\t")
        if not tab:
            return False, f"unparseable git ls-tree record: {record[:80]!r}"
        fields = meta.split(b" ")
        if len(fields) != 3:
            return False, f"unparseable git ls-tree metadata: {meta[:80]!r}"
        mode, kind, oid = (field.decode() for field in fields)
        if kind == "commit":
            # A gitlink: `git archive` emits no content for a submodule, and this
            # repository has none -- skipping is honest, not a coverage gap.
            continue
        entries[os.fsdecode(path)] = (mode, oid)
    blobs, why = read_objects(repo, sorted({oid for _, oid in entries.values()}))
    if blobs is None:
        return False, why
    on_disk = {
        path.relative_to(dest).as_posix()
        for path in dest.rglob("*")
        if path.is_symlink() or path.is_file()
    }
    omitted = sorted(set(entries) - on_disk)
    if omitted:
        names = ", ".join(omitted[:5])
        return False, (
            f"the export omits {len(omitted)} path(s) that git ls-tree -r {sha[:12]} lists "
            f"({names}); an export-ignore attribute drops them (.gitattributes or "
            "core.attributesFile)"
        )
    extra = sorted(on_disk - set(entries))
    if extra:
        names = ", ".join(extra[:5])
        return False, (
            f"the export carries {len(extra)} path(s) that commit {sha[:12]} does not list "
            f"({names})"
        )
    for rel, (mode, oid) in sorted(entries.items()):
        blob = blobs[oid]
        path = dest / rel
        if mode == "120000":
            if not path.is_symlink():
                return False, f"the export of {rel} is not the symlink commit {sha[:12]} holds"
            if os.fsencode(os.readlink(path)) != blob:
                return False, f"the symlink target of {rel} is not the blob {oid[:12]}"
            continue
        if path.is_symlink():
            return False, f"the export of {rel} is a symlink, not the blob {oid[:12]}"
        exported = path.read_bytes()
        if exported != blob:
            return False, (
                f"the exported content of {rel} is not the blob {oid[:12]} of {sha[:12]} "
                f"({len(exported)} bytes exported, {len(blob)} committed); an archive-side "
                "filter rewrote it -- a .gitattributes export-* attribute, core.autocrlf / "
                "core.eol, or core.attributesFile"
            )
    return True, ""


def tar_extract(dest: Path, blob: bytes) -> None:
    """解归档；失败走 BUILD_FAIL_RC（tar 抛 CalledProcessError 也是 rc=1，与漂移同码）。"""
    out = subprocess.run(["tar", "-x", "-C", str(dest)], input=blob, capture_output=True)
    if out.returncode != 0:
        print(
            f"tar extraction into {dest} failed (rc=4: gate broke): "
            + out.stderr.decode(errors="replace").strip()[:400],
            file=sys.stderr,
        )
        raise SystemExit(BUILD_FAIL_RC)


def export_commit(repo: Path, sha: str, dest: Path, fixtures: Path) -> str:
    """Export `sha` into `dest`, verify it against ls-tree, link the fixtures; "" or a reason."""
    archive = subprocess.run(["git", "archive", sha], cwd=repo, capture_output=True, env=gitenv())
    if archive.returncode != 0:
        return (
            f"git archive {sha} failed in {repo}: "
            + archive.stderr.decode(errors="replace").strip()
        )
    # 目录先清掉再建：上一次导出残留的文件会留在两侧要编译的树里，而它只会在编译**之后**
    # 被 `verify_exported_tree` 当成「多出来的路径」抓到——那时脏树已经被编译过了。
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    tar_extract(dest, archive.stdout)
    ok, why = verify_exported_tree(repo, sha, dest)
    if not ok:
        return why
    if (dest / "fixtures").is_dir():
        link = dest / "fixtures" / "generated"
        if not link.is_symlink() and not link.exists():
            link.symlink_to(fixtures)
    return ""


def export_head(
    repo: Path, fixtures: Path, work: Path, sha: str | None = None
) -> tuple[str, Path, str]:
    """把 `sha`（缺省 HEAD）的内容导出到 `work/head`；返回 (导出 SHA, 目录, 空串) 或 ("", 目录, 错误)。

    抽成函数是为了让 `run_gate` 与 `--selftest` **走同一段代码**：上一版的「head 侧来自
    commit」那一态自己内联调 `git archive`，于是把门改回编工作树它照绿——钉的是 git 的
    行为，不是本工具的行为。**目录由本函数决定并随返回值交出**：调用方不许自己拼路径，
    否则「导出了，但编译的是工作树」这种等长改法（`head_tree = repo`）就没有东西能咬住。
    `sha` 是 `run_gate` 从 `head_provenance` 拿到的**同一个** commit：HEAD 只读一次，pin 与
    导出之间不留给「HEAD 移动」的窗口。`--selftest` 的态 9 在 scratch 仓上端到端钉这三点
    （rc=1、第二次 build 的目录与内容、钉住的 sha 导出的是那个 commit 而不是 HEAD）。
    """
    dest = work / "head"
    if sha is None:
        head = _git(repo, "rev-parse", "HEAD")
        sha = head.stdout.strip()
        if head.returncode != 0 or not sha:
            return "", dest, "cannot resolve HEAD in " + str(repo)
    why = export_commit(repo, sha, dest, fixtures)
    if why:
        return "", dest, why
    return sha, dest, ""


def _positional(argv: list[str]):
    """第一个非旗标位置参数；没给返回 None（空串是「给了空串」）。"""
    for arg in argv:
        if not arg.startswith("--"):
            return arg
    return None


def resolve_baseline(repo: Path, baseline: str) -> tuple[str | None, str]:
    """把基线解析成完整 commit SHA（在 `repo` 的对象库里），失败返回原因。

    解析放在 `repo` 里：判据是**对象库是否可读**。linked worktree 通常没问题（`.git`
    指针指向主仓，odb 照读），真正读不到 odb 的是「只挂了 src 的容器车道」——
    那里的 `.git` 文件指向 `worktrees/<slug>`，而该目录不在挂载里。

    两道拒绝都是针对实测绕过，不是「以防万一」：

    * `rev-parse --verify` 只回答「能否解析」——唯一短前缀 `37fc957` 与字面量 `HEAD`
      都能解析成功，于是基线就是本头，比出来必然 DIFF=0；
    * 所以这里**先按字面**要求 40 位 hex 或一个 ref 名，再校验解析结果**不等于 HEAD**。
    """
    if not baseline.strip():
        return None, "the baseline commit is empty"
    # 字面必须是 40-hex 或一个 ref 名。
    #
    # **纯 hex 一律按 SHA 看待**，短于 40 位直接拒：7 位短哈希 `b09200e` 以字母开头，
    # 若让它走 ref 名那条，它会被接受（只是恰好唯一），而这正是「没有指定那个 commit」。
    # 长度判断放在最前面，比正则更早，规则才不会被首字母决定。（默认基线因此是 40 位。）
    hexlike = bool(re.fullmatch(r"[0-9a-fA-F]+", baseline))
    looks_like_sha = hexlike and len(baseline) == 40
    if hexlike and not looks_like_sha:
        return None, (
            f"baseline {baseline!r} looks like an abbreviated commit; "
            "pass the full 40-hex SHA (a short prefix is ambiguous over time)"
        )
    looks_like_ref = bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_./-]*", baseline))
    if not (looks_like_sha or looks_like_ref):
        return None, (
            f"baseline {baseline!r} is neither a 40-hex commit nor a ref name"
        )
    out = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{baseline}^{{commit}}"],
        cwd=repo,
        capture_output=True,
        text=True,
        env=gitenv(),
    )
    if out.returncode != 0:
        return None, (
            f"{baseline!r} is not a resolvable commit in {repo}; pass a ref or a full SHA"
        )
    sha = out.stdout.strip()
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, env=gitenv()
    )
    if head.returncode == 0 and sha == head.stdout.strip():
        return None, (
            f"baseline {baseline!r} resolves to HEAD ({sha[:12]}); a drift gate "
            "cannot compare the branch against itself"
        )
    return sha, ""


def verify_baseline_tree(
    repo: Path, fixtures: Path, work: Path, baseline: str
) -> tuple[bool, str]:
    """导出一棵可复算的基线树；返回 (成功, 成功标签或失败原因)。

    判据只有一条：`git archive <sha>` 能把这个 commit 的内容完整吐出来，且吐出来的东西
    与 `git ls-tree -r` 逐 blob 相同。它不看 index、不看工作树、不看未跟踪文件 —— 那些
    都能骗，而且都被骗过。

    分离成纯函数是为了能被单测覆盖：这条判据复发过四次，全因为此前零测试。
    """
    # **不读 `sys.argv`**：`baseline` 是入参。上一版在这里用 `_positional()` 覆盖它，
    # 于是「纯函数」只是名义上的——显式传 `dfd1b8d` 也会被命令行里的值顶掉。
    sha, why = resolve_baseline(repo, baseline)
    if sha is None:
        return False, why
    base_tree = work / "base"
    why = export_commit(repo, sha, base_tree, fixtures)
    if why:
        return False, why
    tree = _git(repo, "rev-parse", f"{sha}^{{tree}}")
    tree_sha = tree.stdout.strip() if tree.returncode == 0 else "?"
    return True, f"{baseline} ({sha[:12]}, tree {tree_sha[:12]})"


def analyze_report(out: bytes) -> dict | None:
    """Read the report that `kotama analyze` prints before its pseudo-C (None when absent).

    The report is pretty-printed JSON and its top-level closing brace sits in
    column zero; the emitted C follows after a blank line. Only the first such
    brace is taken: the report comes before any C, so a closing brace inside the
    emitted text is never reached.
    """
    text = out.decode("utf-8", errors="replace")
    if not text.startswith("{"):
        return None
    end = text.find("\n}\n")
    if end < 0:
        return None
    try:
        report = json.loads(text[: end + 2])
    except ValueError:
        return None
    return report if isinstance(report, dict) else None


def corpus_digest(fixtures: Path, lanes: list[Path]) -> str:
    """SHA-256 over sorted `(relpath, size, first 4 bytes)` of the compared lanes.

    **This is a shape descriptor, not a content hash**: a corpus whose lanes keep
    their paths, sizes and magic bytes but change everything after the first four
    bytes hashes identically. It exists because the count guard
    (`EXPECTED_FIXTURES`) catches a corpus that shrank or grew, and "114" alone
    says nothing about which 114; that a same-shaped corpus is a *different* one
    stays in the known boundaries rather than being claimed here (state 14).
    """
    digest = hashlib.sha256()
    for lane in sorted(lanes):
        rel = lane.relative_to(fixtures).as_posix()
        with lane.open("rb") as handle:
            magic = handle.read(4)
        digest.update(os.fsencode(rel))
        digest.update(b"\0")
        digest.update(str(lane.stat().st_size).encode())
        digest.update(b"\0")
        digest.update(magic)
        digest.update(b"\n")
    return digest.hexdigest()


def head_provenance(
    repo: Path, expect_head: str | None, expect_main_repo: Path | None
) -> tuple[bool, str, str]:
    """Pin HEAD to the expected commit and the common dir to a registered main repository.

    This is the answer to the eighth bypass: repoint the worktree's `.git` file at
    a bare repository whose HEAD carries the baseline's content, and both sides
    export the same tree -- zero drift, with only the printed `HEAD=` exposing it.
    `--expect-head` removes the exposure: the run is refused unless HEAD is the
    commit the reviewer read. The common dir is checked as well, because a bare
    object database can never be the main checkout this worktree belongs to; a
    linked worktree must also be listed by that repository and point back at it.

    Returns (True, common dir as text, the resolved head SHA) or (False, reason, "").
    The SHA is handed back so the caller exports *that* commit: `run_gate` reads HEAD
    once, and a commit that lands between the pin and the export cannot be exported
    under the reviewer's pin (state 9 pins the hand-off). State 12.
    """
    def refuse(reason: str) -> tuple[bool, str, str]:
        return False, reason, ""

    head = _git(repo, "rev-parse", "HEAD")
    if head.returncode != 0 or not head.stdout.strip():
        return refuse(f"cannot resolve HEAD in {repo}")
    head_sha = head.stdout.strip()
    if expect_head is not None:
        wanted = expect_head.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{7,40}", wanted):
            return refuse(
                f"--expect-head {expect_head!r} wants 7..40 hex digits of a commit, "
                "not a ref name"
            )
        resolved = _git(repo, "rev-parse", "--verify", "--quiet", f"{wanted}^{{commit}}")
        if resolved.returncode != 0:
            return refuse(f"--expect-head {expect_head!r} is not resolvable in {repo}")
        if resolved.stdout.strip() != head_sha:
            return refuse(
                f"HEAD is {head_sha[:12]}, not the expected {resolved.stdout.strip()[:12]} "
                f"({expect_head}); refusing to attribute this run to another head"
            )
    common_raw = _git(repo, "rev-parse", "--git-common-dir")
    if common_raw.returncode != 0 or not common_raw.stdout.strip():
        return refuse(f"cannot resolve --git-common-dir in {repo}")
    common = Path(common_raw.stdout.strip())
    if not common.is_absolute():
        common = repo / common
    common = common.resolve()
    bare = _git(repo, "rev-parse", "--is-bare-repository")
    if bare.returncode != 0:
        return refuse(f"cannot ask git whether {common} is bare")
    if bare.stdout.strip() != "false":
        return refuse(
            f"the common dir {common} is a bare repository; a checkout whose .git "
            "points at a bare object database is not the worktree this gate claims"
        )
    git_dir_raw = _git(repo, "rev-parse", "--git-dir")
    if git_dir_raw.returncode != 0 or not git_dir_raw.stdout.strip():
        return refuse(f"cannot resolve --git-dir in {repo}")
    git_dir = Path(git_dir_raw.stdout.strip())
    if not git_dir.is_absolute():
        git_dir = repo / git_dir
    git_dir = git_dir.resolve()
    if git_dir != common:
        # A linked worktree: the record inside the common repository must name this
        # checkout. Asking `git worktree list` would only re-read the same `gitdir`
        # files (measured: a corrupted record makes git print the bogus path and hide
        # the real worktree), so the record itself is the check -- and it is reachable
        # from both sides: a copied checkout keeps the old pointer, a rewritten one
        # keeps the old path.
        back = git_dir / "gitdir"
        try:
            points_to = Path(back.read_text().strip()).resolve()
        except OSError:
            return refuse(f"cannot read {back}")
        if points_to != (repo / ".git").resolve():
            return refuse(
                f"{back} points at {points_to}, not at {(repo / '.git').resolve()}"
            )
    elif expect_main_repo is not None and repo.resolve() != expect_main_repo.resolve():
        # A main checkout reports `--git-dir` == `--git-common-dir` no matter where it
        # lives (measured: a /tmp dir whose .git symlinks the real one answers every git
        # question like the real checkout), so when the caller names the expected main
        # repository the path itself must be that repository.
        return refuse(
            f"{repo.resolve()} is not the expected main repository "
            f"{expect_main_repo.resolve()}; a main checkout must be that repository itself"
        )
    if expect_main_repo is not None:
        wanted_main = (expect_main_repo / ".git").resolve()
        if common != wanted_main:
            return refuse(
                f"the common dir is {common}, not {wanted_main}; this checkout is not "
                f"a worktree of the expected main repository {expect_main_repo}"
            )
    return True, str(common), head_sha


def lane_kind(baseline_out: bytes, head_out: bytes) -> tuple[bool, str, bool]:
    """Read both sides' reports: (ok, why, is_listing).

    Two things are checked here that a byte comparison cannot see. A module wider
    than DECOMPILE_LIMIT was only partly decompiled on both sides, so equality
    after the limit is an artefact of the same truncation -- the gate cannot cover
    it, and says so with BUILD_FAIL_RC. The check reads the same constant
    `decompile` passes to the CLI, so the two cannot drift. And the emitted kind
    must agree with the arch the report names: an x86 lane emitting a listing (or
    the reverse) is a decoder mismatch that would otherwise be counted silently.
    """
    counts: list[int] = []
    arches: list[str] = []
    listing = False
    for side, out in (("baseline", baseline_out), ("head", head_out)):
        report = analyze_report(out)
        if report is None:
            return False, f"{side} output carries no kotama analyze report", False
        count = report.get("function_count")
        if not isinstance(count, int):
            return False, f"{side} report has no function_count", False
        if count > DECOMPILE_LIMIT:
            return False, (
                f"{side} has {count} functions, more than DECOMPILE_LIMIT={DECOMPILE_LIMIT}; "
                "only the first ones are compared"
            ), False
        arch = report.get("arch")
        emitted_listing = LISTING_MARKER in out
        if count > 0 and ((arch in DECOMPILED_ARCHES) == emitted_listing):
            return False, (
                f"{side} arch={arch} but its output is "
                f"{'a listing' if emitted_listing else 'pseudo-C'}"
            ), False
        counts.append(count)
        arches.append(str(arch))
        listing = listing or emitted_listing
    if not listing and max(counts) == 0:
        # Nothing was emitted, so the kind cannot be read from the output; the arch
        # the report names is the same predicate the decompiler uses, and the count
        # still has to add up.
        listing = any(arch not in DECOMPILED_ARCHES for arch in arches)
    return True, "", listing


def run_gate(
    repo: Path,
    fixtures: Path,
    work: Path,
    baseline: str,
    expect: int,
    *,
    build_fn=build,
    decompile_fn=decompile,
    expect_head: str | None = None,
    expect_main_repo: Path | None = None,
    corpus: str | None = EXPECTED_CORPUS,
    allowlist: set[str] | None = None,
) -> int:
    """Run the gate once; `main` is argv parsing on top of this.

    The builds and the decompiles are injectable so `--selftest` can drive the
    whole gate -- both sides, the guards, the verdict -- on a scratch repository.
    That is the only way to pin *this file's* wiring rather than git's behaviour:
    the previous attempts read the source text of `main`, and an equivalent rewrite
    (`head_tree = repo`, `build(repo, ...)`) stayed green. `build_fn(tree, target)`
    returns the binary it built and raises `SystemExit(BUILD_FAIL_RC)` when it
    cannot; `decompile_fn(binary, lane)` returns `(ok, stdout)`. State 9.

    `allowlist` is the same kind of seam: `None` (the real run) reads the drift
    manifest out of the **head export**, so the allowlist is part of the head
    under review; an explicit set is what `--selftest` passes to drive
    `listed -> rc 0` / `unlisted -> rc 1` end to end (states 21-23).
    """
    provenance_ok, provenance, pinned_head = head_provenance(
        repo, expect_head, expect_main_repo
    )
    if not provenance_ok:
        print(provenance, file=sys.stderr)
        return 2
    common = provenance

    # 基线侧**不用工作树**：直接从对象库 `git archive` 导出该 commit 的内容。
    #
    # 这个决定是被绕出来的。此前有一版 `--baseline-tree=<checkout>` 逃生口，判据从
    # 「不校验」一路加严到「`status -uno` 为空 + `HEAD^{tree}` 相等」，仍然四次被绕过——
    # 最后一版只要 `git update-index --skip-worktree` 就能同时骗过两道。根因不是判据
    # 不够严：**判据读的是 git 元数据，而基线是从文件系统构建的**，两者能不同步，
    # 任何元数据判据都有绕过面。
    #
    # `archive` 只吐该 commit 的内容：index 标记、未跟踪文件（含被 ignore 的
    # `.cargo/config.toml` —— 它是真构建输入）、工作树脏改动，全部退出证据面。
    loaded, detail = verify_baseline_tree(repo, fixtures, work, baseline)
    if not loaded:
        print(detail, file=sys.stderr)
        return 2
    baseline_label = detail

    # **head 侧也走 archive**：基线走 odb 而 head 直接编工作树，两侧不同源——
    # 工作树脏、或在树上 revert 掉已提交的漂移，都会照绿，而成功行归因不到任何 head。
    # 导出走 `export_head`，与 `--selftest` 同一个函数。
    head_sha, head_tree, why_head = export_head(repo, fixtures, work, pinned_head)
    if why_head:
        print(why_head, file=sys.stderr)
        return 2

    # 允许列表（PR2）：默认从 **head 导出**读，不读工作树 —— 它是被审对象自己交上来的
    # 声明，与两侧源码同源（`git archive` 的字节）。缺文件是门坏了（rc=2），不是「没有
    # 允许」；拒绝发生在任何构建之前。
    #
    # MUT:zerodrift-allowlist-reads-the-worktree — 把 `head_tree` 换成 `repo`（改读工作树）：
    # 态 24 会被打红（工作树里那份「另一条车道」的清单会让 lane.so 变成列外），态 26 也会
    # （未提交的清单足以驱动允许列表，本该 rc=2 的拒绝变成 rc=0）。
    if allowlist is None:
        manifest_path = head_tree / MANIFEST_REL
        if not manifest_path.is_file():
            print(
                f"no {MANIFEST_REL} in the head export; the drift allowlist must ship with the head",
                file=sys.stderr,
            )
            return 2
        allowlist = parse_allowlist(manifest_path.read_text())

    lanes = sorted(p for p in fixtures.rglob("*") if p.is_file() and is_executable_container(p))
    digest = corpus_digest(fixtures, lanes)
    # 两道语料守卫都在**比较之前**拒绝：语料变了，比出来的绿不说明任何事。
    if len(lanes) != expect:
        print(
            f"enumerated {len(lanes)} containers but {expect} are expected; "
            "the corpus or the enumeration changed -- update both deliberately",
            file=sys.stderr,
        )
        return 1
    if corpus is not None and digest != corpus:
        print(
            f"corpus digest {digest[:16]} is not the pinned {corpus[:16]}; the same number "
            "of lanes with a different shape (path, size, first 4 bytes) is still a "
            "different corpus (--expect-corpus=<sha256> or --expect-corpus=none to "
            "override)",
            file=sys.stderr,
        )
        return 1

    try:
        old = build_fn(work / "base", work / "t-old")
        new = build_fn(head_tree, work / "t-new")
    except SystemExit as exited:
        # `build()` has already reported its reason; keep the code, but only for the
        # code that means "the gate broke". A build that exits with the drift code is
        # a bug in the injected build, not a drift verdict.
        if exited.code == BUILD_FAIL_RC:
            return BUILD_FAIL_RC
        raise

    same = diff = skipped = pseudo_c = listing = 0
    failures: list[str] = []
    drift: list[str] = []
    for lane in lanes:
        ok_old, a = decompile_fn(old, lane)
        ok_new, b = decompile_fn(new, lane)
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
        kind_ok, kind_why, is_listing = lane_kind(a, b)
        if not kind_ok:
            print(
                f"FAIL: {rel}: {kind_why} (rc=4: the gate cannot cover this lane)",
                file=sys.stderr,
            )
            return BUILD_FAIL_RC
        if is_listing:
            listing += 1
        else:
            pseudo_c += 1
        if a == b:
            same += 1
        else:
            diff += 1
            # POSIX 分隔符：清单里的车道列写的是 `/`，用 OS 默认分隔符在 Windows 上会让
            # 每条车道都匹配不上清单（潜伏项，非 delta 回归）。
            # **只在 Windows 台架可证伪**：Linux 台架上 `Path` 本来就用 `/`，把这里回退成
            # `str(rel)` 二十六态仍然全绿（复核实测）—— 这一条是已知边界，不是被自测覆盖的行为。
            drift.append(rel.as_posix())

    compared = same + diff
    # 差异按**允许列表**分流：列内逐条打印 ALLOW（证据要看得见），列外逐条 FAIL 并让门红。
    # 判据走 `judge_diffs`，与 `--selftest` 同一段代码。
    allowed, unlisted = judge_diffs(drift, allowlist)
    for lane in allowed:
        print(f"ALLOW: {lane} (listed in {MANIFEST_REL})")
    for lane in unlisted:
        print(f"FAIL: {lane} drifted outside the allowlist ({MANIFEST_REL})")
    if failures:
        for line in failures:
            print("FAIL:", line)
        print(f"{len(failures)} fixture(s) ran on only one side")
        return 1
    if skipped:
        print(f"{skipped} fixture(s) failed on both sides; a green gate cannot skip", file=sys.stderr)
        return 1
    # 汇总行只在两道守卫之后打，**且前缀取决于结果**：`OK:` 只在「没有列外差异」时才有。
    # 此前 `--expect-fixtures=999` 与「真漂移」两种 rc=1 的运行都会先打出一行绿样子，
    # 而正文引用的正是那一行 —— 于是 grep `OK:` 的消费者会把漂移读成绿。
    #
    # 带允许列表之后 `DIFF=` 可以与 `ALLOWED=` 相等而仍打 `OK:`：列内漂移是**预期**，
    # 判据是 `UNLISTED == 0`，所以两个数都印出来，读的人不用猜。
    print(
        f"{verdict_line(unlisted)}: FIXTURES={compared} SAME={same} DIFF={diff} "
        f"ALLOWED={len(allowed)} UNLISTED={len(unlisted)} SKIPPED={skipped} "
        f"PSEUDO_C={pseudo_c} LISTING={listing} ALLOWLIST={len(allowlist)} "
        f"CORPUS={digest[:16]} BASELINE={baseline_label} HEAD={head_sha[:12]} COMMON={common}"
    )
    return rc_for(unlisted)


def selftest() -> int:
    """Self-test: twenty-six states, numbered 1..26, each one a behaviour of this file.

    1..8 pin baseline resolution and the `git archive` export (unchanged in scope:
    the rules this gate has regressed on four times, and the replace-ref guard).
    9..14 pin the follow-up list: `run_gate` end to end with injected builds and
    decompiles (9, plus the `--expect-head` refusal before any build and a green
    run whose verdict line is read field by field), the seven GIT_* entry points
    (10), the build/tar exit codes (11), `--expect-head` plus the common-dir check
    (12), the `git ls-tree -r` verification of the export (13), and the
    DECOMPILE_LIMIT and corpus-digest guards (14).

    15..20 pin the review rounds' holes: a rewritten loose object (git never
    verifies object hashes; 15), the whole argv -> run_gate path of `main` (16),
    the count guard and the skip refusal in their real order (17), the kind/arch
    cross-check (18), a broken build keeping its own code (19), and a one-sided
    failure being hard (20).

    21..26 pin the drift allowlist: the lane column is the only thing read (21),
    `judge_diffs` splits listed from unlisted (22), the summary prefix and the
    exit code follow the unlisted list (23), and three whole-gate runs drive the
    production path (`allowlist=None`, read from the head export): a listed lane
    drifting is rc=0 with an `ALLOW:` line (24), an unlisted one is rc=1 with a
    `FAIL:` line (25), and a head without the manifest is rc=2 before any build
    (26). 24-26 are the end-to-end pins the pure states cannot give: they observe
    what `run_gate` returns and prints, not what a helper returns.

    The gate itself needs fixtures/generated and the pinned baseline; this
    self-test only needs this checkout's object database (rc=3 when the lane
    cannot read it, rc=2 when the pinned baseline is not in it).
    """
    failures = 0
    states = 0

    def want(condition: bool, message: str) -> None:
        if not condition:
            raise AssertionError(message)

    def state(name: str, body) -> None:
        nonlocal failures, states
        states += 1
        try:
            body()
        except AssertionError as exc:
            print(f"FAIL {name}: {exc}")
            failures += 1
        except SystemExit as exc:
            print(f"FAIL {name}: exited {exc.code}")
            failures += 1
        except Exception as exc:  # a crashed state is a failed state
            print(f"FAIL {name}: crashed: {exc!r}")
            failures += 1
        else:
            print(f"ok   {name}")

    def git_in(cwd: Path):
        """Every git call in a scratch repository checks its exit code and names the step."""

        def run(*argv: str) -> subprocess.CompletedProcess:
            result = subprocess.run(
                [
                    "git",
                    "-c", "core.hooksPath=/dev/null",
                    "-c", "user.name=t",
                    "-c", "user.email=t@t",
                    *argv,
                ],
                cwd=cwd,
                capture_output=True,
                text=True,
                env=gitenv(),
            )
            if result.returncode != 0:
                raise AssertionError(
                    f"`git {' '.join(argv)}` in {cwd.name} failed rc={result.returncode}: "
                    + (result.stderr or result.stdout).strip()[:300]
                )
            return result

        return run

    def capture_gate(*args, **kwargs) -> tuple[int, str, str]:
        # 态 21 之前的态测的是别的守卫（计数、跳过、kind、构建码），它们的 scratch 仓没有
        # 漂移清单；注入一个空允许列表，把「从 head 读清单」那条路让开。走生产路径的态
        # （24-26）显式传 `allowlist=None`。
        kwargs.setdefault("allowlist", set())
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_gate(*args, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def exit_code(fn, *args) -> tuple[int | None, str]:
        """Run `fn`; return its SystemExit code (None when it returned) and its stderr."""
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                fn(*args)
        except SystemExit as exc:
            return (exc.code if isinstance(exc.code, int) else 1), err.getvalue()
        return None, err.getvalue()

    def drift_repo(name: str) -> tuple[Path, str, str]:
        """A repo whose HEAD carries a drift and whose working tree is back at the baseline."""
        repo_dir = scratch / name
        repo_dir.mkdir()
        g = git_in(repo_dir)
        g("init", "-q")
        (repo_dir / "marker.txt").write_text("BASE")
        g("add", "marker.txt")
        g("commit", "-qm", "the baseline")
        base_sha = g("rev-parse", "HEAD").stdout.strip()
        (repo_dir / "marker.txt").write_text("DRIFT")
        g("add", "marker.txt")
        g("commit", "-qm", "the drift, committed")
        head_sha = g("rev-parse", "HEAD").stdout.strip()
        # 工作树回退：HEAD 仍带漂移，checkout 看起来却是基线——门若编工作树就什么都看不到。
        (repo_dir / "marker.txt").write_text("BASE")
        return repo_dir, base_sha, head_sha

    def single_lane(name: str) -> Path:
        """A one-lane corpus: `fixtures/generated/lane.so` with ELF magic bytes."""
        lane_dir = scratch / name / "generated"
        lane_dir.mkdir(parents=True)
        (lane_dir / "lane.so").write_bytes(b"\x7fELF" + b"\x00" * 12)
        return lane_dir

    def fake_build(tree: Path, target: Path) -> Path:
        """Build nothing: write the tree's marker as the binary, so the output tracks the tree."""
        binary = target / "debug" / "kotama"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes((tree / "marker.txt").read_text().encode())
        return binary

    def fake_decompile(binary: Path, _lane: Path) -> tuple[bool, bytes]:
        """Report a small x86 module and emit the binary's content, so the diff follows the tree."""
        report = json.dumps({"function_count": 3, "arch": "x86_64"}, indent=2)
        return True, (report + "\n\n/* " + binary.read_text() + " */\n").encode()

    repo = Path(__file__).resolve().parent.parent
    # 本门只在能读到对象库的车道可跑。**判据是 odb 是否可用**，不是 `.git` 存在与否：
    # sandbox 把整棵 worktree 挂进来，`.git` 是个 57 字节的指针文件——它存在，但指向的
    # `worktrees/<slug>` 在主仓里，容器读不到，于是 `rev-parse`/`archive` 全失败。
    # 用 `cat-file -e` 直接试问 odb，失败即 rc=3（可区分），而不是伪装成判据坏了（rc=1）。
    #
    # 两件事必须分开问：**odb 读不到**（车道问题，rc=3）与**基线不在 odb 里**
    # （浅克隆少了历史，rc=2 并说明）。合在一起会把「换个车道跑」和「补个 fetch」混成
    # 同一条错误。
    odb = subprocess.run(
        ["git", "cat-file", "-e", "HEAD^{commit}"],
        cwd=repo,
        capture_output=True,
        env=gitenv(),
    )
    if odb.returncode != 0:
        print(
            "skip: this lane cannot read the object database; run the zero-drift gate on the host",
            file=sys.stderr,
        )
        return 3
    ref = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{DEFAULT_BASELINE}^{{commit}}"],
        cwd=repo,
        capture_output=True,
        env=gitenv(),
    )
    if ref.returncode != 0:
        print(
            "cannot find the baseline " + DEFAULT_BASELINE + " in this object database; "
            "a shallow clone needs `git fetch --unshallow`",
            file=sys.stderr,
        )
        return 2
    fixtures = repo / "fixtures" / "generated"
    scratch = Path(tempfile.mkdtemp(prefix="kotama-zerodrift-selftest-"))
    try:
        def s1_real_commit() -> None:
            work = scratch / "s1-work"
            work.mkdir()
            ok, label = verify_baseline_tree(repo, fixtures, work, DEFAULT_BASELINE)
            want(ok, f"the pinned baseline must export, got {label!r}")
            want(DEFAULT_BASELINE in label, f"the label must name the baseline: {label!r}")
            want((work / "base").is_dir(), "the baseline tree was not extracted")
            print(f"     {label}")

        def s2_short_prefix() -> None:
            short = git_in(repo)("rev-parse", "--short=7", "HEAD").stdout.strip()
            work = scratch / "s2-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, short)
            want(
                not ok and "abbreviated commit" in why,
                f"the unique short prefix {short} must be refused by name, got {(ok, why)!r}",
            )

        def s3_short_prefix_unrelated() -> None:
            work = scratch / "s3-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, "deadbee")
            want(
                not ok and "abbreviated commit" in why,
                f"a short prefix must be refused even when it is not HEAD, got {(ok, why)!r}",
            )

        def s4_head_as_baseline() -> None:
            work = scratch / "s4-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, "HEAD")
            want(
                not ok and "cannot compare the branch against itself" in why,
                f"the literal HEAD must be refused, got {(ok, why)!r}",
            )

        def s5_unknown_ref() -> None:
            work = scratch / "s5-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, "no-such-branch")
            want(
                not ok and "not a resolvable commit" in why,
                f"an unknown ref must be refused, got {(ok, why)!r}",
            )

        def s6_empty() -> None:
            work = scratch / "s6-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, "")
            want(not ok and "is empty" in why, f"an empty baseline must be refused, got {(ok, why)!r}")

        def s7_unknown_sha() -> None:
            work = scratch / "s7-work"
            work.mkdir()
            ok, why = verify_baseline_tree(repo, fixtures, work, "0" * 40)
            want(
                not ok and "not a resolvable commit" in why,
                f"an unknown 40-hex commit must be refused, got {(ok, why)!r}",
            )

        def s8_replace_ref() -> None:
            # `git replace A B` 让 `archive` 读到 B 而 `rev-parse --verify A` 仍返回 A。
            # 守卫 = GIT_NO_REPLACE_OBJECTS=1；每一步 rc 都由 `git_in` 检查并点名。
            repo8 = scratch / "s8-replace"
            repo8.mkdir()
            g8 = git_in(repo8)
            g8("init", "-q")
            (repo8 / "f.txt").write_text("ORIGINAL")
            g8("add", "f.txt")
            g8("commit", "-qm", "one")
            first = g8("rev-parse", "HEAD").stdout.strip()
            (repo8 / "f.txt").write_text("REPLACED")
            g8("add", "f.txt")
            g8("commit", "-qm", "two")
            second = g8("rev-parse", "HEAD").stdout.strip()
            g8("replace", first, second)
            work = scratch / "s8-work"
            work.mkdir()
            ok, label = verify_baseline_tree(repo8, fixtures, work, first)
            want(ok, f"the baseline {first[:12]} must still export, got {label!r}")
            exported = (work / "base" / "f.txt").read_text()
            want(exported == "ORIGINAL", f"a replace ref must not change the export: {exported!r}")

        def s9_run_gate_end_to_end() -> None:
            # 形状 = PR1 四轮 S1 活下来的那个：HEAD 带已提交的漂移、工作树被回退。
            # 门若编工作树就看不到漂移（rc 0）；必须编 `export_head` 交出的那棵树。
            gate_repo, base_sha, head_sha = drift_repo("s9-repo")
            gate_fixtures = single_lane("s9-fixtures")
            lane = gate_fixtures / "lane.so"

            probe = scratch / "s9-probe"
            probe.mkdir()
            sha, handed_out, why = export_head(gate_repo, gate_fixtures, probe)
            want(not why, f"export_head refused the scratch repo: {why}")
            want(sha == head_sha, f"export_head exported {sha}, not HEAD {head_sha}")
            want(handed_out == probe / "head", f"export_head handed out {handed_out}, not {probe / 'head'}")
            want(
                (handed_out / "marker.txt").read_text() == "DRIFT",
                "the export of HEAD is not the committed content",
            )

            # (a2) export_head 能被钉到某个 commit：用 drift 仓的基线 SHA 导出，拿到的
            #      必须是 BASE 而不是 HEAD 的 DRIFT。run_gate 把 head_provenance 解出的
            #      那个 SHA 传进来，所以 HEAD 只读一次（钉与导出之间没有窗口）。
            pinned_work = scratch / "s9-pinned"
            pinned_work.mkdir()
            pinned_sha, pinned_dest, pinned_why = export_head(
                gate_repo, gate_fixtures, pinned_work, base_sha
            )
            want(
                not pinned_why and pinned_sha == base_sha,
                f"export_head must export the pinned commit: {(pinned_sha, pinned_why)!r}",
            )
            want(
                (pinned_dest / "marker.txt").read_text() == "BASE",
                f"the pinned export is not the baseline: {(pinned_dest / 'marker.txt').read_text()!r}",
            )

            calls: list[tuple[str, str]] = []

            def recording_build(tree: Path, target: Path) -> Path:
                calls.append((str(tree), (tree / "marker.txt").read_text()))
                return fake_build(tree, target)

            def content_decompile(binary: Path, _lane: Path) -> tuple[bool, bytes]:
                report = json.dumps({"function_count": 3, "arch": "x86_64"}, indent=2)
                return True, (report + "\n\n/* " + binary.read_text() + " */\n").encode()

            work = scratch / "s9-work"
            work.mkdir()
            corpus = corpus_digest(gate_fixtures, [lane])
            code, out, _ = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=recording_build, decompile_fn=content_decompile, corpus=corpus,
            )
            want(code == 1, f"committed drift over a reverted worktree must be rc=1, got rc={code}")
            want(len(calls) == 2, f"expected two builds (baseline, head), got {len(calls)}")
            want(calls[0][1] == "BASE", f"the first build did not get the baseline: {calls[0][1]!r}")
            want(
                calls[1][0] == str(work / "head"),
                f"the second build got {calls[1][0]}, not the exported head {work / 'head'}",
            )
            want(
                calls[1][1] == "DRIFT",
                f"the second build did not get the committed head content: {calls[1][1]!r}",
            )
            want(
                "OK:" not in out and any(line.startswith("FAIL: FIXTURES=") for line in out.splitlines()),
                f"a drifting run must not print an OK line: {out.strip()!r}",
            )
            print("     " + [line for line in out.splitlines() if line.startswith("FAIL: FIXTURES=")][0])

            # (b) `--expect-head` 关的是归属：错 head 必须在**构建之前**拒掉。这是
            #     `run_gate` -> `head_provenance` 那条接线唯一能被咬住的地方。
            calls.clear()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=recording_build, decompile_fn=content_decompile, corpus=corpus,
                expect_head=base_sha,
            )
            want(code == 2, f"a foreign --expect-head must be rc=2, got rc={code}")
            want(calls == [], f"the gate built before refusing the head: {calls!r}")
            want("not the expected" in err, f"the refusal must name the mismatch: {err.strip()!r}")
            want(
                base_sha[:12] in err and head_sha[:12] in err,
                f"the refusal must name both SHAs: {err.strip()!r}",
            )

            # (b2) `--expect-head` 的字面规则：ref 名不算（否则守卫会退化成 HEAD==HEAD
            #      之类恒等式）。
            calls.clear()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=recording_build, decompile_fn=content_decompile, corpus=corpus,
                expect_head="master",
            )
            want(code == 2, f"a ref name as --expect-head must be rc=2, got rc={code}")
            want(calls == [], f"the gate built before refusing the ref name: {calls!r}")
            want(
                "wants 7..40 hex digits" in err,
                f"the refusal must name the literal rule: {err.strip()!r}",
            )

            # (b3) 配套的 `--expect-main-repo` 同样经 `run_gate` 的第三实参传入：别处的
            #      主仓必须在构建之前拒掉。
            elsewhere = scratch / "s9-elsewhere"
            elsewhere.mkdir()
            calls.clear()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=recording_build, decompile_fn=content_decompile, corpus=corpus,
                expect_main_repo=elsewhere,
            )
            want(code == 2, f"a foreign --expect-main-repo must be rc=2, got rc={code}")
            want(calls == [], f"the gate built before refusing the main repo: {calls!r}")
            want(
                "expected main repository" in err,
                f"the refusal must name the expected main repository: {err.strip()!r}",
            )


            # (a3) 调用点：`run_gate` 必须把 provenance 解出的 SHA 作为第 4 个实参交给
            #      `export_head`。单进程里没法让 HEAD 在两次解析之间移动，所以临时包住
            #      模块级函数，钉的是「交出去的是 pin 的那个 SHA」。
            exported_with: list[tuple] = []
            real_export_head = globals()["export_head"]

            def recording_export_head(*args, **kwargs):
                exported_with.append((args, kwargs))
                return real_export_head(*args, **kwargs)

            recorder_work = scratch / "s9-recorder"
            recorder_work.mkdir()
            globals()["export_head"] = recording_export_head
            try:
                code, out, _err = capture_gate(
                    gate_repo, gate_fixtures, recorder_work, base_sha, 1,
                    build_fn=recording_build, decompile_fn=content_decompile, corpus=corpus,
                )
            finally:
                globals()["export_head"] = real_export_head
            want(code == 1, f"the recorder run must still be a drift run, got rc={code}")
            want(len(exported_with) == 1, f"the gate must export once, got {len(exported_with)}")
            want(
                len(exported_with[0][0]) >= 4 and exported_with[0][0][3] == head_sha,
                f"run_gate must hand the pinned SHA to export_head: {exported_with!r}",
            )

            # (c) 绿跑：两个 commit 内容相同（commit SHA 不同），逐字段检查成功行——
            #     态 9 与态 14 全是红灯，成功行的字段此前没有任何覆盖。
            green_repo = scratch / "s9-green"
            green_repo.mkdir()
            gg = git_in(green_repo)
            gg("init", "-q")
            (green_repo / "marker.txt").write_text("SAME")
            gg("add", "marker.txt")
            gg("commit", "-qm", "one")
            green_base = gg("rev-parse", "HEAD").stdout.strip()
            (green_repo / "marker.txt").write_text("SAME")
            gg("add", "marker.txt")
            gg("commit", "-q", "--allow-empty", "-m", "two (same tree)")
            green_head = gg("rev-parse", "HEAD").stdout.strip()
            green_fixtures = scratch / "s9-green-fixtures" / "generated"
            green_fixtures.mkdir(parents=True)
            (green_fixtures / "x86.so").write_bytes(b"\x7fELF" + b"\x00" * 12)
            (green_fixtures / "arm.so").write_bytes(b"\x7fELF" + b"\x00" * 12)

            def green_build(_tree: Path, target: Path) -> Path:
                binary = target / "debug" / "kotama"
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_text("SAME")
                return binary

            def green_decompile(_binary: Path, lane_path: Path) -> tuple[bool, bytes]:
                if lane_path.name == "arm.so":
                    report = json.dumps({"function_count": 2, "arch": "aarch64"}, indent=2)
                    text = "/* " + lane_path.name + ": instruction listing; no decompiler for this architecture */\n"
                else:
                    report = json.dumps({"function_count": 3, "arch": "x86_64"}, indent=2)
                    text = "int f(void) { return 0; }\n"
                return True, (report + "\n\n" + text).encode()

            green_work = scratch / "s9-green-work"
            green_work.mkdir()
            green_corpus = corpus_digest(green_fixtures, sorted(green_fixtures.iterdir()))
            code, out, err = capture_gate(
                green_repo, green_fixtures, green_work, green_base, 2,
                build_fn=green_build, decompile_fn=green_decompile, corpus=green_corpus,
            )
            want(code == 0, f"identical trees must be rc=0, got rc={code} ({err.strip()!r})")
            verdicts = [line for line in out.splitlines() if line.startswith(("OK:", "FAIL:"))]
            want(len(verdicts) == 1, f"exactly one verdict line, got {out.strip()!r}")
            fields = dict(token.split("=", 1) for token in verdicts[0].split(" ") if "=" in token)
            want(verdicts[0].startswith("OK:"), f"a clean run must print OK:, got {verdicts[0]!r}")
            want(
                (fields.get("FIXTURES"), fields.get("SAME"), fields.get("DIFF"), fields.get("SKIPPED"))
                == ("2", "2", "0", "0"),
                f"the counters: {fields}",
            )
            want(
                (fields.get("PSEUDO_C"), fields.get("LISTING")) == ("1", "1"),
                f"the kind split: {fields}",
            )
            want(
                fields.get("CORPUS") == green_corpus[:16],
                f"CORPUS: {fields.get('CORPUS')!r} != {green_corpus[:16]!r}",
            )
            want(
                fields.get("HEAD") == green_head[:12],
                f"HEAD: {fields.get('HEAD')!r} != {green_head[:12]!r}",
            )
            want(
                fields.get("BASELINE") == green_base,
                f"BASELINE: {fields.get('BASELINE')!r} != {green_base!r}",
            )
            # The label's parenthetical is the part that names *which* tree was compared;
            # a bare commit token would not tell a reader whether the tree agreed.
            want(
                re.search(
                    r"BASELINE=" + re.escape(green_base) + r" \([0-9a-f]{12}, tree [0-9a-f]{12}\)",
                    verdicts[0],
                )
                is not None,
                f"BASELINE must carry the (commit, tree) label: {verdicts[0]!r}",
            )
            common_raw = _git(green_repo, "rev-parse", "--git-common-dir").stdout.strip()
            common_path = Path(common_raw) if Path(common_raw).is_absolute() else green_repo / common_raw
            want(
                fields.get("COMMON") == str(common_path.resolve()),
                f"COMMON: {fields.get('COMMON')!r} != {common_path.resolve()!s}",
            )

        def s10_git_env_entry_points() -> None:
            # 每个注入值都必须**真能**改变导出：毒仓的 HEAD/内容与真仓不同；replace
            # 命名空间里的 ref 把真 commit 映射到同一 odb 里的毒 commit；config 那条用
            # 一个 git 解析不了的键（git 没有哪个 config 能改本地 archive 的输出，
            # 所以这里能观察的是「读它就会坏」）。
            #
            # 两条**不能**改变导出内容的也留着：`GIT_ALTERNATE_OBJECT_DIRECTORIES` 只在
            # 本地对象缺失时才被查询，`GIT_INDEX_FILE` 则根本不参与 `git archive`。它们
            # 在这里的断言记录的是「门对它们不敏感」，不是一条独立的可证伪绕过；整态靠
            # 其它五个（以及 M4）可证伪。
            real = scratch / "s10-real"
            real.mkdir()
            g = git_in(real)
            g("init", "-q")
            (real / "f.txt").write_text("TRUE")
            g("add", "f.txt")
            g("commit", "-qm", "the true content")
            true_sha = g("rev-parse", "HEAD").stdout.strip()
            (real / "f.txt").write_text("POISON")
            g("add", "f.txt")
            g("commit", "-qm", "a poison commit in the same odb")
            poison_sha = g("rev-parse", "HEAD").stdout.strip()
            g("update-ref", f"refs/replace-mine/{true_sha}", poison_sha)
            g("update-ref", "HEAD", true_sha)
            poison = scratch / "s10-poison"
            poison.mkdir()
            gp = git_in(poison)
            gp("init", "-q")
            (poison / "f.txt").write_text("POISON")
            gp("add", "f.txt")
            gp("commit", "-qm", "the poison content")
            fixtures_dir = single_lane("s10-fixtures")
            cases = [
                ("GIT_DIR", {"GIT_DIR": str(poison / ".git")}),
                ("GIT_OBJECT_DIRECTORY", {"GIT_OBJECT_DIRECTORY": str(poison / ".git" / "objects")}),
                (
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                    {"GIT_ALTERNATE_OBJECT_DIRECTORIES": str(poison / ".git" / "objects")},
                ),
                ("GIT_COMMON_DIR", {"GIT_COMMON_DIR": str(poison / ".git")}),
                ("GIT_INDEX_FILE", {"GIT_INDEX_FILE": str(poison / ".git" / "index")}),
                (
                    "GIT_REPLACE_REF_BASE",
                    {"GIT_REPLACE_REF_BASE": "refs/replace-mine/"},
                ),
                (
                    "GIT_CONFIG_COUNT",
                    {
                        "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": "!!not-a-key",
                        "GIT_CONFIG_VALUE_0": "x",
                    },
                ),
            ]
            for name, overrides in cases:
                saved = {key: os.environ.get(key) for key in overrides}
                work = scratch / f"s10-{name}"
                work.mkdir()
                try:
                    os.environ.update(overrides)
                    sha, dest, why = export_head(real, fixtures_dir, work)
                finally:
                    for key, value in saved.items():
                        if value is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = value
                want(not why, f"export_head with {name} injected refused the export: {why}")
                want(sha == true_sha, f"export_head with {name} injected exported {sha}, not {true_sha}")
                exported = (dest / "f.txt").read_text()
                want(
                    exported == "TRUE",
                    f"export_head with {name} injected exported {exported!r}, not the committed TRUE",
                )
            print("     seven entry points: the export is still the committed commit")

        def s11_build_and_tar_exit_codes() -> None:
            fakebin = scratch / "s11-bin"
            fakebin.mkdir()
            empty_tree = scratch / "s11-empty"
            empty_tree.mkdir()
            path_before = os.environ.get("PATH", "")
            cargo = fakebin / "cargo"
            try:
                os.environ["PATH"] = str(fakebin) + os.pathsep + path_before
                # (a) cargo exits zero and leaves no binary: the second failure path.
                cargo.write_text("#!/bin/sh\nexit 0\n")
                cargo.chmod(0o755)
                code, err = exit_code(build, empty_tree, scratch / "s11-t1")
                want(
                    code == BUILD_FAIL_RC and code != 1,
                    f"a cargo that succeeds without a binary must exit {BUILD_FAIL_RC}, got {code}",
                )
                want("rc=4" in err, f"the refusal must name its code: {err.strip()!r}")
                # (b) cargo fails: the first failure path.
                cargo.write_text("#!/bin/sh\necho 'error: nope' >&2\nexit 7\n")
                code, err = exit_code(build, empty_tree, scratch / "s11-t2")
                want(
                    code == BUILD_FAIL_RC and code != 1,
                    f"a failing cargo must exit {BUILD_FAIL_RC}, got {code}",
                )
                want("rc=4" in err, f"the refusal must name its code: {err.strip()!r}")
            finally:
                os.environ["PATH"] = path_before
            # (c) a blob that is not a tar: `tar` itself exits 1 for this.
            code, err = exit_code(tar_extract, scratch / "s11-dest", b"this is not a tar archive")
            want(
                code == BUILD_FAIL_RC and code != 1,
                f"a non-tar blob must exit {BUILD_FAIL_RC}, got {code}",
            )
            want("rc=4" in err, f"the refusal must name its code: {err.strip()!r}")

        def s12_head_provenance() -> None:
            root = scratch / "s12"
            root.mkdir()
            main = root / "main"
            main.mkdir()
            gm = git_in(main)
            gm("init", "-q")
            (main / "f.txt").write_text("BASE")
            gm("add", "f.txt")
            gm("commit", "-qm", "base")
            base_sha = gm("rev-parse", "HEAD").stdout.strip()
            worktree = root / "wt"
            gm("worktree", "add", "-q", str(worktree), "-b", "drift")
            gw = git_in(worktree)
            (worktree / "f.txt").write_text("DRIFT")
            gw("add", "f.txt")
            gw("commit", "-qm", "drift")
            wt_head = gw("rev-parse", "HEAD").stdout.strip()
            main_git = (main / ".git").resolve()
            # (a) the good case: HEAD pinned, common dir attributed to the main repo.
            ok, label, pinned = head_provenance(worktree, wt_head, main)
            want(ok, f"a registered worktree of {main} must pass, got {label!r}")
            want(Path(label) == main_git, f"the common dir is {label!r}, not {main_git}")
            want(pinned == wt_head, f"the pinned SHA is {pinned!r}, not HEAD {wt_head!r}")
            # (b) a different expected head is refused by name.
            ok, why, _pinned = head_provenance(worktree, base_sha, main)
            want(
                not ok and "not the expected" in why,
                f"a wrong --expect-head must be refused, got {(ok, why)!r}",
            )
            # (c) the eighth bypass: .git repointed at a bare odb.
            fake = root / "fake.git"
            git_in(root)("clone", "--bare", "-q", str(main), str(fake))
            repointed = root / "repointed"
            shutil.copytree(worktree, repointed, ignore=shutil.ignore_patterns(".git"))
            (repointed / ".git").write_text(f"gitdir: {fake}\n")
            ok, why, _pinned = head_provenance(repointed, None, main)
            want(
                not ok and "bare repository" in why,
                f"a repointed .git must be refused as bare, got {(ok, why)!r}",
            )
            # (d) a main repo that does not own this checkout is refused.
            ok, why, _pinned = head_provenance(worktree, wt_head, root)
            want(
                not ok and "expected main repository" in why,
                f"a foreign --expect-main-repo must be refused, got {(ok, why)!r}",
            )
            # (e) the main checkout itself passes, with its own .git.
            ok, label, pinned = head_provenance(main, base_sha, main)
            want(
                ok and Path(label) == main_git and pinned == base_sha,
                f"the main checkout must pass, got {(ok, label, pinned)!r}",
            )


            # (f) 拷贝出来的 checkout 仍带着原来那条 worktree 记录：记录必须点名**这个**
            #     checkout，否则拒绝。
            copied = root / "wt-copy"
            shutil.copytree(worktree, copied, ignore=shutil.ignore_patterns("node_modules"))
            ok, why, _pinned = head_provenance(copied, None, None)
            want(
                not ok and "points at" in why,
                f"a copied worktree must be refused by its record: {(ok, why)!r}",
            )
            # (g) 把记录改成指别处，同样按名拒绝。
            wt2 = root / "wt2"
            gm("worktree", "add", "-q", str(wt2), "-b", "drift2")
            gw2 = git_in(wt2)
            (wt2 / "f.txt").write_text("DRIFT2")
            gw2("add", "f.txt")
            gw2("commit", "-qm", "drift2")
            record = main / ".git" / "worktrees" / "wt2" / "gitdir"
            want(record.is_file(), f"the worktree record {record} is missing")
            record.write_text(str(root / "elsewhere" / ".git") + "\n")
            ok, why, _pinned = head_provenance(wt2, None, None)
            want(
                not ok and "points at" in why,
                f"a rewritten worktree record must be refused by name: {(ok, why)!r}",
            )
            # (h) 「主检出」的 .git 是软链到真仓时，git 的每个问题都答得像真仓；点了
            #     预期主仓，就必须按路径拒绝。
            fake_main = root / "fake-checkout"
            fake_main.mkdir()
            (fake_main / ".git").symlink_to(main / ".git")
            ok, why, _pinned = head_provenance(fake_main, None, main)
            want(
                not ok and "must be that repository itself" in why,
                f"a main checkout that is not the expected repo must be refused: {(ok, why)!r}",
            )

        def s13_export_matches_ls_tree() -> None:
            # export-ignore: the archive drops a path that ls-tree lists.
            ignored = scratch / "s13-ignored"
            ignored.mkdir()
            gi = git_in(ignored)
            gi("init", "-q")
            (ignored / "keep.txt").write_text("KEEP")
            (ignored / "drop.txt").write_text("DROP")
            (ignored / ".gitattributes").write_text("drop.txt export-ignore\n")
            gi("add", ".")
            gi("commit", "-qm", "an export-ignore")
            work = scratch / "s13-w1"
            work.mkdir()
            sha, _dest, why = export_head(ignored, scratch / "s13-fixtures", work)
            want(
                not sha and "export-ignore" in why and "drop.txt" in why,
                f"an export-ignore must be refused by name, got {(sha, why)!r}",
            )
            # export-subst: the archive rewrites a blob that ls-tree holds.
            subst = scratch / "s13-subst"
            subst.mkdir()
            gs = git_in(subst)
            gs("init", "-q")
            (subst / "subst.txt").write_text("$Format:%H$\n")
            (subst / ".gitattributes").write_text("subst.txt export-subst\n")
            gs("add", ".")
            gs("commit", "-qm", "an export-subst")
            work = scratch / "s13-w2"
            work.mkdir()
            sha, _dest, why = export_head(subst, scratch / "s13-fixtures", work)
            # The message is deliberately neutral (the same rewrite also happens through
            # core.autocrlf / core.eol / core.attributesFile), so it names the mechanism
            # and the three causes rather than guessing one.
            want(
                not sha
                and all(
                    word in why
                    for word in (
                        "archive-side filter",
                        ".gitattributes",
                        "core.autocrlf",
                        "core.eol",
                        "core.attributesFile",
                    )
                ),
                f"a rewritten export must name the mechanism and all three causes: {(sha, why)!r}",
            )
            # a clean export passes (the gate's own baseline export is the third leg).
            clean = scratch / "s13-clean"
            clean.mkdir()
            gc = git_in(clean)
            gc("init", "-q")
            (clean / "only.txt").write_text("ONLY")
            gc("add", ".")
            gc("commit", "-qm", "clean")
            work = scratch / "s13-w3"
            work.mkdir()
            sha, dest, why = export_head(clean, scratch / "s13-fixtures", work)
            want(
                bool(sha) and not why and (dest / "only.txt").read_text() == "ONLY",
                f"a clean export must pass, got {(sha, why)!r}",
            )

        def s14_limit_and_corpus_digest() -> None:
            gate_repo, base_sha, _head_sha = drift_repo("s14-repo")
            gate_fixtures = single_lane("s14-fixtures")
            lane = gate_fixtures / "lane.so"
            corpus = corpus_digest(gate_fixtures, [lane])

            def over_limit(_binary: Path, _lane: Path) -> tuple[bool, bytes]:
                report = json.dumps(
                    {"function_count": DECOMPILE_LIMIT + 1, "arch": "x86_64"}, indent=2
                )
                return True, (report + "\n\n/* c */\n").encode()

            # (a) a module wider than the limit: both sides were only partly decompiled,
            # so equality after the limit is an artefact -- rc=4, and the reason is named.
            work = scratch / "s14-w1"
            work.mkdir()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=over_limit, corpus=corpus,
            )
            want(code == BUILD_FAIL_RC, f"a module wider than the limit must exit {BUILD_FAIL_RC}, got {code}")
            want("DECOMPILE_LIMIT" in err, f"the refusal must name DECOMPILE_LIMIT: {err.strip()!r}")
            # (a2) the comparison itself must ask the CLI for whole modules: a probe
            # binary echoing its argv pins the --limit value `decompile` passes.
            probe_binary = scratch / "s14-probe"
            probe_binary.write_text('#!/bin/sh\nprintf "%s " "$@"\n')
            probe_binary.chmod(0o755)
            ok, argv_out = decompile(probe_binary, lane)
            argv = argv_out.decode().split()
            want(
                ok and argv[:2] == ["analyze", str(lane)],
                f"decompile must run analyze on the lane: {argv!r}",
            )
            want("--decompile" in argv, f"decompile must ask for pseudo-C: {argv!r}")
            want(
                "--limit" in argv and argv[argv.index("--limit") + 1] == str(DECOMPILE_LIMIT),
                f"decompile must cover whole modules (--limit {DECOMPILE_LIMIT}): {argv!r}",
            )
            # (b) the corpus digest: same count, different content is still a refusal.
            work = scratch / "s14-w2"
            work.mkdir()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=fake_decompile, corpus="0" * 64,
            )
            want(code == 1, f"a corpus digest mismatch must refuse with rc=1, got {code}")
            want("corpus digest" in err, f"the refusal must name the corpus digest: {err.strip()!r}")
            # (c) the digest is stable and changes when a lane's size changes; it is a
            # shape descriptor (path, size, magic), not a content hash.
            again = corpus_digest(gate_fixtures, [lane])
            altered = scratch / "s14-altered" / "generated"
            altered.mkdir(parents=True)
            (altered / "lane.so").write_bytes(lane.read_bytes() + b"\x00")
            changed = corpus_digest(altered, [altered / "lane.so"])
            want(again == corpus, "the corpus digest must be stable across calls")
            want(changed != corpus, "the corpus digest must change when a lane's size changes")
            # ...and the other two components of the descriptor: the path and the magic.
            renamed = scratch / "s14-renamed" / "generated"
            renamed.mkdir(parents=True)
            (renamed / "other.so").write_bytes(lane.read_bytes())
            want(
                corpus_digest(renamed, [renamed / "other.so"]) != corpus,
                "the corpus digest must change when a lane's path changes",
            )
            remagic = scratch / "s14-remagic" / "generated"
            remagic.mkdir(parents=True)
            (remagic / "lane.so").write_bytes(b"\x7fELG" + lane.read_bytes()[4:])
            want(
                corpus_digest(remagic, [remagic / "lane.so"]) != corpus,
                "the corpus digest must change when a lane's first four bytes change",
            )

        def s15_forged_object() -> None:
            # Ninth bypass: git reads a loose object by FILE NAME and never verifies
            # its content, so a writable .git/objects lets archive / ls-tree /
            # cat-file agree on a forgery (git fsck is the only stdlib witness).
            forged = scratch / "s15-forged"
            forged.mkdir()
            g = git_in(forged)
            g("init", "-q")
            (forged / "f.txt").write_text("TRUE")
            g("add", "f.txt")
            g("commit", "-qm", "true")
            blob_oid = g("rev-parse", "HEAD:f.txt").stdout.strip()
            object_path = forged / ".git" / "objects" / blob_oid[:2] / blob_oid[2:]
            want(object_path.is_file(), f"the loose object {object_path} is not where git keeps it")
            forged_body = b"FORGED"
            object_path.chmod(0o644)  # loose objects are 0444; rewriting is a chmod away
            object_path.write_bytes(
                zlib.compress(b"blob " + str(len(forged_body)).encode() + b"\0" + forged_body)
            )
            served = subprocess.run(
                ["git", "cat-file", "blob", blob_oid], cwd=forged, capture_output=True, env=gitenv()
            )
            want(
                served.returncode == 0 and served.stdout == forged_body,
                f"the forgery must be real before it is refused: {served.stdout!r}",
            )
            work = scratch / "s15-work"
            work.mkdir()
            sha, _dest, why = export_head(forged, scratch / "s15-fixtures", work)
            want(
                not sha and "does not hash to its name" in why,
                f"a rewritten object must be refused by name, got {(sha, why)!r}",
            )

            # The 64-hex branch: a SHA-256 repository's object ids are twice as long,
            # and the self-check must hash with sha256 there (a wrong algorithm would
            # refuse every lane loudly -- a false red, pinned anyway).
            sha256_repo = scratch / "s15-sha256"
            sha256_repo.mkdir()
            gs = git_in(sha256_repo)
            gs("init", "-q", "--object-format=sha256")
            (sha256_repo / "f.txt").write_text("TRUE")
            gs("add", "f.txt")
            gs("commit", "-qm", "true")
            sha256_oid = gs("rev-parse", "HEAD:f.txt").stdout.strip()
            want(
                len(sha256_oid) == 64,
                f"a --object-format=sha256 repository must use 64-hex ids, got {sha256_oid!r}",
            )
            work = scratch / "s15-sha256-work"
            work.mkdir()
            sha, dest, why = export_head(sha256_repo, scratch / "s15-fixtures", work)
            want(
                bool(sha) and not why and (dest / "f.txt").read_text() == "TRUE",
                f"a SHA-256 repository must export normally, got {(sha, why)!r}",
            )

        def s16_main_argv_table() -> None:
            # The four flags from argv to run_gate: what `main` hands the gate, how
            # often, and whether the gate's code comes back. This is the wiring that
            # survived every previous round (drop a flag in main -> nothing red).
            argv_repo = scratch / "s16-repo"
            argv_repo.mkdir()
            argv_fixtures = single_lane("s16-fixtures")
            argv_work = scratch / "s16-work"
            argv_work.mkdir()
            recorded: list[tuple] = []

            def fake_gate(
                root, fixtures_dir, work_dir, baseline, expect,
                *, expect_head=None, expect_main_repo=None, corpus=None,
            ):
                recorded.append(
                    (root, fixtures_dir, work_dir, baseline, expect,
                     expect_head, expect_main_repo, corpus)
                )
                return 7

            def run_main(arguments: list[str]) -> int:
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    return main(
                        arguments,
                        repo=argv_repo,
                        fixtures=argv_fixtures,
                        work=argv_work,
                        gate=fake_gate,
                    )

            baseline = "1" * 40
            head = "abc1234"
            main_repo = scratch / "s16-main"
            corpus_hex = "a" * 64
            recorded.clear()
            code = run_main(
                [
                    f"--expect-head={head}",
                    f"--expect-main-repo={main_repo}",
                    "--expect-fixtures=3",
                    f"--expect-corpus={corpus_hex}",
                    baseline,
                ]
            )
            want(code == 7, f"main must forward the gate's code, got {code}")
            want(
                recorded
                == [(argv_repo, argv_fixtures, argv_work, baseline, 3, head, main_repo, corpus_hex)],
                f"the flags did not reach the gate: {recorded!r}",
            )
            # `--expect-corpus=none` clears the pin; no positional means the default baseline.
            recorded.clear()
            code = run_main(["--expect-corpus=none"])
            want(
                code == 7 and recorded and recorded[0][3] == DEFAULT_BASELINE and recorded[0][7] is None,
                f"none/positional: {recorded!r}",
            )
            # An empty `--expect-head=` is forwarded verbatim; run_gate is what refuses it.
            recorded.clear()
            code = run_main(["--expect-head=", baseline])
            want(
                code == 7 and recorded and recorded[0][5] == "",
                f"an empty --expect-head must be forwarded: {recorded!r}",
            )
            # The refusals happen before the gate is called.
            for bad in (["--expect-fixtures=0"], ["--expect-fixtures=abc"], ["--expect-corpus=not-hex"]):
                recorded.clear()
                code = run_main(bad)
                want(
                    code == 2 and recorded == [],
                    f"{bad} must be refused before the gate: rc={code}, calls={recorded!r}",
                )
            # A missing fixtures tree is refused too.
            recorded.clear()
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(
                    [baseline],
                    repo=argv_repo,
                    fixtures=scratch / "s16-nope",
                    work=argv_work,
                    gate=fake_gate,
                )
            want(
                code == 2 and recorded == [],
                f"a missing fixtures tree must be refused: rc={code}, calls={recorded!r}",
            )

        def s17_prebuild_guards() -> None:
            # The count guard fires before any build; the skip refusal happens LATER,
            # in the summary, after both builds and the decompiles. The assertions pin
            # that real order (a nicer one would be a claim, not a pin).
            gate_repo, base_sha, _head_sha = drift_repo("s17-repo")
            gate_fixtures = single_lane("s17-fixtures")
            lane = gate_fixtures / "lane.so"
            corpus = corpus_digest(gate_fixtures, [lane])
            builds: list[str] = []

            def counting_build(tree: Path, target: Path) -> Path:
                builds.append(str(tree))
                return fake_build(tree, target)

            work = scratch / "s17-w1"
            work.mkdir()
            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 2,
                build_fn=counting_build, decompile_fn=fake_decompile, corpus=corpus,
            )
            want(code == 1, f"a corpus count mismatch must refuse with rc=1, got rc={code}")
            want("2 are expected" in err, f"the count refusal must name the expected count: {err.strip()!r}")
            want(builds == [], f"the count guard must refuse before any build: {builds!r}")

            def both_sides_fail(_binary: Path, _lane: Path) -> tuple[bool, bytes]:
                return False, b""

            work = scratch / "s17-w2"
            work.mkdir()
            builds.clear()
            code, out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=counting_build, decompile_fn=both_sides_fail, corpus=corpus,
            )
            want(code == 1, f"a skipped lane must refuse with rc=1, got rc={code}")
            want(len(builds) == 2, f"the skip refusal runs after both builds, got {builds!r}")
            want("a green gate cannot skip" in err, f"the skip refusal must say why: {err.strip()!r}")
            want("SKIP both sides failed" in out, f"the skipped lane must be named: {out.strip()!r}")


        def s18_kind_must_match_arch() -> None:
            # 清单车道按输出头认定，再与报告里的 arch 交叉校验；两个方向都必须 rc=4：
            # x86 出清单、或非 x86 出伪 C，都是解码器与报告不一致。
            gate_repo, base_sha, _head_sha = drift_repo("s18-repo")
            gate_fixtures = single_lane("s18-fixtures")
            lane = gate_fixtures / "lane.so"
            corpus = corpus_digest(gate_fixtures, [lane])

            def wrong_kind(arch: str, listing: bool):
                def decompile_wrong(_binary: Path, _lane: Path) -> tuple[bool, bytes]:
                    report = json.dumps({"function_count": 2, "arch": arch}, indent=2)
                    if listing:
                        text = (
                            "/* lane.so: instruction listing; no decompiler for this "
                            "architecture */\n"
                        )
                    else:
                        text = "int f(void) { return 0; }\n"
                    return True, (report + "\n\n" + text).encode()

                return decompile_wrong

            for arch, listing, phrase in (
                ("x86_64", True, "arch=x86_64 but its output is a listing"),
                ("aarch64", False, "arch=aarch64 but its output is pseudo-C"),
            ):
                work = scratch / ("s18-" + arch)
                work.mkdir()
                code, _out, err = capture_gate(
                    gate_repo, gate_fixtures, work, base_sha, 1,
                    build_fn=fake_build, decompile_fn=wrong_kind(arch, listing), corpus=corpus,
                )
                want(
                    code == BUILD_FAIL_RC,
                    f"{arch} with the wrong kind must exit {BUILD_FAIL_RC}, got {code}",
                )
                want(
                    phrase in err,
                    f"the refusal must name the arch and the kind ({phrase!r}): {err.strip()!r}",
                )

        def s19_build_failure_keeps_its_code() -> None:
            # run_gate 把 build 的 SystemExit 翻成返回码：门坏（4）不能被读成漂移（1）。
            gate_repo, base_sha, _head_sha = drift_repo("s19-repo")
            gate_fixtures = single_lane("s19-fixtures")
            lane = gate_fixtures / "lane.so"
            corpus = corpus_digest(gate_fixtures, [lane])

            def broken_build(_tree: Path, _target: Path) -> Path:
                raise SystemExit(BUILD_FAIL_RC)

            work = scratch / "s19-work"
            work.mkdir()
            code, out, _err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=broken_build, decompile_fn=fake_decompile, corpus=corpus,
            )
            want(
                code == BUILD_FAIL_RC,
                f"a broken build must surface as rc={BUILD_FAIL_RC}, got {code}",
            )
            want(
                "OK:" not in out and "FAIL: FIXTURES=" not in out,
                f"a broken build must not print a verdict: {out.strip()!r}",
            )

        def s20_one_side_failure_is_hard() -> None:
            # 段首承诺「任一侧失败是硬失败」：baseline 失败、head 成功 → rc=1 并点名单侧。
            gate_repo, base_sha, _head_sha = drift_repo("s20-repo")
            gate_fixtures = single_lane("s20-fixtures")
            lane = gate_fixtures / "lane.so"
            corpus = corpus_digest(gate_fixtures, [lane])
            report = (
                json.dumps({"function_count": 2, "arch": "x86_64"}, indent=2).encode()
                + b"\n\nint f(void) { return 0; }\n"
            )

            def baseline_fails(binary: Path, _lane: Path) -> tuple[bool, bytes]:
                # fake_build 把树里的 marker 写成二进制，所以在回调里能读出是哪一侧。
                return (binary.read_bytes() != b"BASE"), report

            work = scratch / "s20-work"
            work.mkdir()
            code, out, _err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=baseline_fails, corpus=corpus,
            )
            want(code == 1, f"a one-sided failure must be rc=1, got {code}")
            want(
                f"FAIL: {lane.name}: baseline failed, head succeeded" in out,
                f"the failing side must be named: {out.strip()!r}",
            )
            want(
                "1 fixture(s) ran on only one side" in out,
                f"the summary must count the one-sided lane: {out.strip()!r}",
            )
            want("OK:" not in out, f"a one-sided failure must not print OK: {out.strip()!r}")


            # (b) 对称的一侧：baseline 成功、head 失败。删掉 head 分支的记录后这里会变成
            #     `OK: … rc=0` 的无声假绿，所以两个方向都要钉。
            def head_fails(binary: Path, _lane: Path) -> tuple[bool, bytes]:
                return (binary.read_bytes() == b"BASE"), report

            work = scratch / "s20-work2"
            work.mkdir()
            code, out, _err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=head_fails, corpus=corpus,
            )
            want(code == 1, f"a head-side failure must be rc=1, got {code}")
            want(
                f"FAIL: {lane.name}: head failed, baseline succeeded" in out,
                f"the head-side failure must be named: {out.strip()!r}",
            )
            want(
                "1 fixture(s) ran on only one side" in out,
                f"the summary must count the head-side failure: {out.strip()!r}",
            )
            want("OK:" not in out, f"a head-side failure must not print OK: {out.strip()!r}")

        def s21_allowlist_keeps_the_lane_column() -> None:
            text = (
                "# a comment naming a lane x86_64-linux-gnu/-O0/switch would be wrong\n"
                "\n"
                "x86_64-linux-gnu/-O0/switch 0x22360 0x1f54:15,0x217c:2\n"
                "x86-windows-gnu/-O0/vtable.exe 0x80810 0xdbc44:17\n"
            )
            parsed = parse_allowlist(text)
            want(
                parsed == {"x86_64-linux-gnu/-O0/switch", "x86-windows-gnu/-O0/vtable.exe"},
                f"the lane column and only the lane column is the allowlist: {parsed!r}",
            )

        def s22_judge_diffs_splits_listed_from_unlisted() -> None:
            allowed, unlisted = judge_diffs(["a", "b"], {"a"})
            want(allowed == ["a"] and unlisted == ["b"], f"one lane in, one out: {(allowed, unlisted)!r}")
            allowed, unlisted = judge_diffs(["b"], {"a"})
            want(allowed == [] and unlisted == ["b"], f"an unlisted lane is never allowed: {(allowed, unlisted)!r}")
            allowed, unlisted = judge_diffs([], {"a"})
            want(allowed == [] and unlisted == [], f"no diff is no finding: {(allowed, unlisted)!r}")

        def s23_verdict_and_rc_follow_the_unlisted_list() -> None:
            want(verdict_line([]) == "OK" and rc_for([]) == 0, "no unlisted diff is OK / rc 0")
            want(
                verdict_line(["x"]) == "FAIL" and rc_for(["x"]) == 1,
                "an unlisted diff is FAIL / rc 1",
            )

        def drift_repo_committing_manifest(
            name: str, manifest: str | None, worktree_manifest: str | None = None
        ) -> tuple[Path, str]:
            """A drift repo whose HEAD tree commits the drift manifest (when given).

            `worktree_manifest` writes an **uncommitted** manifest into the working tree --
            the shape that proves the gate reads the *head export* and not the checkout.
            """
            repo_dir = scratch / name
            repo_dir.mkdir()
            g = git_in(repo_dir)
            g("init", "-q")
            (repo_dir / "marker.txt").write_text("BASE")
            g("add", "marker.txt")
            g("commit", "-qm", "the baseline")
            base_sha = g("rev-parse", "HEAD").stdout.strip()
            (repo_dir / "marker.txt").write_text("DRIFT")
            g("add", "marker.txt")
            if manifest is not None:
                manifest_path = repo_dir / MANIFEST_REL
                manifest_path.parent.mkdir(parents=True, exist_ok=True)
                manifest_path.write_text(manifest)
                g("add", MANIFEST_REL)
            g("commit", "-qm", "the drift, committed")
            # 工作树回退：HEAD 仍带漂移，checkout 看起来却是基线。
            (repo_dir / "marker.txt").write_text("BASE")
            if worktree_manifest is not None:
                stray = repo_dir / MANIFEST_REL
                stray.parent.mkdir(parents=True, exist_ok=True)
                stray.write_text(worktree_manifest)
            return repo_dir, base_sha

        def s24_a_listed_lane_may_drift_through_the_whole_gate() -> None:
            # 工作树里另放一份「另一条车道」的清单：若门改读工作树，`lane.so` 就成了列外，
            # 这里会红。这是「只从 head 导出读」这条 provenance 性质的正面钉法。
            gate_repo, base_sha = drift_repo_committing_manifest(
                "s24-repo",
                "lane.so 0x1000 0x2000:3\n",
                worktree_manifest="some/other/lane.so 0x1000 0x2000:3\n",
            )
            gate_fixtures = single_lane("s24-fixtures")
            lane = gate_fixtures / "lane.so"
            work = scratch / "s24-work"
            work.mkdir()
            corpus = corpus_digest(gate_fixtures, [lane])
            # `allowlist=None` = 从 head 导出的清单读 —— 走的是生产那条路。
            code, out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=fake_decompile, corpus=corpus,
                allowlist=None,
            )
            want(
                code == 0,
                f"a listed lane may drift: rc={code} out={out.strip()!r} err={err.strip()!r}",
            )
            want(
                f"ALLOW: {lane.name} (listed in {MANIFEST_REL})" in out,
                f"the allowed diff must be printed: {out.strip()!r}",
            )
            want(
                any(line.startswith("OK: FIXTURES=") for line in out.splitlines()),
                f"a listed-only drift must still print OK: {out.strip()!r}",
            )
            want(
                "ALLOWED=1" in out and "UNLISTED=0" in out and "ALLOWLIST=1" in out,
                f"the summary must count allowed, unlisted and the lanes the head declares: {out.strip()!r}",
            )

        def s25_an_unlisted_drift_is_hard_through_the_whole_gate() -> None:
            # 两条已声明的车道（都不是被测的 `lane.so`），这样 `ALLOWLIST=2` 与
            # `ALLOWED=0` 不同，汇总行里的那个数才有东西可钉。
            gate_repo, base_sha = drift_repo_committing_manifest(
                "s25-repo",
                "some/other/lane.so 0x1000 0x2000:3\nanother/lane.so 0x1000 0x2000:3\n",
            )
            gate_fixtures = single_lane("s25-fixtures")
            lane = gate_fixtures / "lane.so"
            work = scratch / "s25-work"
            work.mkdir()
            corpus = corpus_digest(gate_fixtures, [lane])
            code, out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=fake_build, decompile_fn=fake_decompile, corpus=corpus,
                allowlist=None,
            )
            want(code == 1, f"an unlisted drift is rc=1: rc={code} err={err.strip()!r}")
            want(
                f"FAIL: {lane.name} drifted outside the allowlist ({MANIFEST_REL})" in out,
                f"the unlisted lane must be named: {out.strip()!r}",
            )
            want(
                any(line.startswith("FAIL: FIXTURES=") for line in out.splitlines()),
                f"an unlisted drift must not print OK: {out.strip()!r}",
            )
            want(
                "UNLISTED=1" in out and "ALLOWED=0" in out and "ALLOWLIST=2" in out,
                f"the summary must count the unlisted lane and the two the head declares: {out.strip()!r}",
            )

        def s26_a_head_without_the_manifest_is_refused_before_building() -> None:
            # 工作树里塞一份清单：HEAD 里没有它，门就必须照样 rc=2 —— 未提交的清单不能
            # 驱动允许列表（这是 S2 的正面回归钉）。
            gate_repo, base_sha = drift_repo_committing_manifest(
                "s26-repo", None, worktree_manifest="lane.so 0x1000 0x2000:3\n"
            )
            gate_fixtures = single_lane("s26-fixtures")
            lane = gate_fixtures / "lane.so"
            work = scratch / "s26-work"
            work.mkdir()
            corpus = corpus_digest(gate_fixtures, [lane])
            builds: list[str] = []

            def recording_build(tree: Path, target: Path) -> Path:
                builds.append(str(tree))
                return fake_build(tree, target)

            code, _out, err = capture_gate(
                gate_repo, gate_fixtures, work, base_sha, 1,
                build_fn=recording_build, decompile_fn=fake_decompile, corpus=corpus,
                allowlist=None,
            )
            want(code == 2, f"a head without the manifest is rc=2, got rc={code}")
            want(MANIFEST_REL in err, f"the refusal must name the manifest: {err.strip()!r}")
            want(builds == [], f"the refusal must happen before any build: {builds!r}")

        state("1 a real commit resolves and exports through git archive", s1_real_commit)
        state("2 a unique short prefix is refused by name", s2_short_prefix)
        state("3 a short prefix unrelated to HEAD is refused by name", s3_short_prefix_unrelated)
        state("4 the literal HEAD is refused as a baseline", s4_head_as_baseline)
        state("5 an unknown ref is refused", s5_unknown_ref)
        state("6 an empty baseline is refused", s6_empty)
        state("7 an unknown 40-hex commit is refused", s7_unknown_sha)
        state("8 a replace ref cannot change the exported baseline", s8_replace_ref)
        state("9 run_gate builds the exported head, not the working tree", s9_run_gate_end_to_end)
        state("10 the seven GIT_* entry points cannot steer export_head", s10_git_env_entry_points)
        state("11 build and tar refusal codes are 4, never 1", s11_build_and_tar_exit_codes)
        state("12 --expect-head and the common dir reject a repointed .git", s12_head_provenance)
        state("13 an export that ls-tree disagrees with is refused by name", s13_export_matches_ls_tree)
        state("14 the decompile limit, its CLI argument and the corpus digest all refuse", s14_limit_and_corpus_digest)
        state("15 a rewritten loose object is refused by name", s15_forged_object)
        state("16 main's argv reaches run_gate, and refuses before it", s16_main_argv_table)
        state("17 the corpus count guard fires before any build, and the skip is refused by name", s17_prebuild_guards)
        state("18 the emitted kind must agree with the arch the report names", s18_kind_must_match_arch)
        state("19 a broken build keeps its own code and prints no verdict", s19_build_failure_keeps_its_code)
        state("20 a one-sided failure is a hard failure that names the side", s20_one_side_failure_is_hard)
        state("21 the allowlist is the manifest's lane column", s21_allowlist_keeps_the_lane_column)
        state("22 judge_diffs splits listed from unlisted", s22_judge_diffs_splits_listed_from_unlisted)
        state("23 the verdict prefix and the exit code follow the unlisted list", s23_verdict_and_rc_follow_the_unlisted_list)
        state("24 a listed lane may drift through the whole gate", s24_a_listed_lane_may_drift_through_the_whole_gate)
        state("25 an unlisted drift is a hard failure end to end", s25_an_unlisted_drift_is_hard_through_the_whole_gate)
        state("26 a head without the manifest is refused before any build", s26_a_head_without_the_manifest_is_refused_before_building)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    if failures:
        print(f"selftest: {failures} failure(s)")
        return 1
    print(f"selftest: clean ({states} states)")
    return 0


def main(
    argv: list[str] | None = None,
    *,
    repo: Path | None = None,
    fixtures: Path | None = None,
    work: Path | None = None,
    gate=run_gate,
) -> int:
    """Parse argv and run the gate once.

    `argv`, `repo`, `fixtures`, `work` and `gate` are injectable so `--selftest`
    can drive the whole argv -> run_gate path on a scratch tree (state 16). That is
    the wiring previous rounds left unpinned: the flags can be read in `main` and
    dropped on the call, and only a run that observes what `run_gate` *receives*
    can tell. Injecting the gate keeps it behavioural: the assertion is on a call
    and its arguments, not on this function's source.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    root = Path(__file__).resolve().parent.parent if repo is None else repo
    positional = _positional(arguments)
    baseline = DEFAULT_BASELINE if positional is None else positional
    # `--expect-fixtures=N`：别的台架（Windows 等）语料不同，用它重订口径。
    expect = EXPECTED_FIXTURES
    # `--expect-corpus=<sha256|none>`：同一条语料口径的另一半（形态摘要）。
    corpus: str | None = EXPECTED_CORPUS
    expect_head: str | None = None
    expect_main_repo: Path | None = None
    for arg in arguments:
        if arg.startswith("--expect-fixtures="):
            try:
                expect = int(arg.split("=", 1)[1])
            except ValueError:
                print(f"{arg} is not a number", file=sys.stderr)
                return 2
            if expect < 1:
                # `--expect-fixtures=0` + 空语料曾经能让「没有比较对象」也绿。
                print(f"{arg}: expected fixture count must be at least 1", file=sys.stderr)
                return 2
        elif arg.startswith("--expect-corpus="):
            value = arg.split("=", 1)[1].strip().lower()
            if value == "none":
                corpus = None
            elif re.fullmatch(r"[0-9a-f]{64}", value):
                corpus = value
            else:
                print(
                    f"{arg}: wants the 64-hex sha256 of the corpus, or =none to stop pinning it",
                    file=sys.stderr,
                )
                return 2
        elif arg.startswith("--expect-head="):
            # 第八种绕过的正面判据：这次运行只认复核者读到的那个 head。
            expect_head = arg.split("=", 1)[1]
        elif arg.startswith("--expect-main-repo="):
            # 与 `--expect-head` 配套：`--git-common-dir` 必须落在该主仓下。
            expect_main_repo = Path(arg.split("=", 1)[1])
    fixtures_dir = (root / "fixtures" / "generated") if fixtures is None else fixtures
    if not fixtures_dir.is_dir():
        print("no fixtures/generated; run tools/build_fixtures.py first", file=sys.stderr)
        return 2

    owned = work is None
    work_dir = Path(tempfile.mkdtemp(prefix="kotama-zerodrift-")) if work is None else work
    try:
        return gate(
            root,
            fixtures_dir,
            work_dir,
            baseline,
            expect,
            expect_head=expect_head,
            expect_main_repo=expect_main_repo,
            corpus=corpus,
        )
    finally:
        if owned:
            shutil.rmtree(work_dir, ignore_errors=True)


if "--selftest" in sys.argv:
    raise SystemExit(selftest())

if __name__ == "__main__":
    raise SystemExit(main())
