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
import re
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
# 的夹具集不同，在那里跑要用 `--expect-fixtures=N` 覆盖，或先按该台的语料重订这个数。
EXPECTED_FIXTURES = 114

DEFAULT_BASELINE = "dfd1b8d06ca3ff07c4042b97a7e409e00e38d290"

# 构建失败 = 门自己坏了，必须与「有漂移」（1）区分开。
BUILD_FAIL_RC = 4

def gitenv() -> dict[str, str]:
    """每个 git 调用都必须用的环境——**白名单，不是黑名单**。

    逐个堵 `GIT_*` 是堵不完的：`GIT_DIR` 指向一个「HEAD 与基线同 tree」的伪仓，
    端到端就能让真漂移仓跑出 `OK: … DIFF=0`（实测）。同理 `GIT_OBJECT_DIRECTORY`、
    `GIT_ALTERNATE_OBJECT_DIRECTORIES`、`GIT_COMMON_DIR`、`GIT_INDEX_FILE`、
    `GIT_REPLACE_REF_BASE` 都各自是一条独立的绕过面。

    所以这里把继承来的 `GIT_*` **全部剔除**，只放回我们自己要的
    `GIT_NO_REPLACE_OBJECTS=1`（关掉 replace ref 读取）。
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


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


def _positional():
    """第一个非旗标位置参数；没给返回 None（空串是「给了空串」）。"""
    for arg in sys.argv[1:]:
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
        ['git', "rev-parse", "--verify", "--quiet", f"{baseline}^{{commit}}"],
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
        ['git', "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, env=gitenv()
    )
    if head.returncode == 0 and sha == head.stdout.strip():
        return None, (
            f"baseline {baseline!r} resolves to HEAD ({sha[:12]}); a drift gate "
            "cannot compare the branch against itself"
        )
    return sha, ""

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


def export_head(
    repo: Path, fixtures: Path, work: Path
) -> tuple[str, Path, str]:
    """把 HEAD 的内容导出到 `work/head`；返回 (HEAD SHA, 实际目录, 空串) 或 ("", _, 错误)。

    抽成函数是为了让 `main` 与 `--selftest` **走同一段代码**：上一版的「head 侧来自
    commit」那一态自己内联调 `git archive`，于是把 `main` 改回编工作树它照绿——
    钉的是 git 的行为，不是本工具的行为。
    """
    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, env=gitenv()
    ).stdout.strip()
    if not head_sha:
        return "", work, "cannot resolve HEAD in " + str(repo)
    archive = subprocess.run(
        ["git", "archive", head_sha], cwd=repo, capture_output=True, env=gitenv()
    )
    if archive.returncode != 0:
        return "", work, (
            f"git archive {head_sha} failed in {repo}: "
            + archive.stderr.decode(errors="replace").strip()
        )
    # **目录由本函数决定并随返回值交出**：调用方不许自己拼路径，否则「导出了，但编译的是
    # 工作树」这种等长改法（`head_tree = repo`）就没有任何东西能咬住。
    dest = work / "head"
    dest.mkdir(parents=True, exist_ok=True)
    tar_extract(dest, archive.stdout)
    if (dest / "fixtures").is_dir():
        link = dest / "fixtures" / "generated"
        if not link.is_symlink() and not link.exists():
            link.symlink_to(fixtures)
    return head_sha, dest, ""

def verify_baseline_tree(
    repo: Path, fixtures: Path, work: Path, baseline: str
) -> tuple[bool, str]:
    """导出一棵可复算的基线树；返回 (成功, 成功标签或失败原因)。

    判据只有一条：`git archive <sha>` 能把这个 commit 的内容完整吐出来。
    它不看 index、不看工作树、不看未跟踪文件 —— 那些都能骗，而且都被骗过。

    分离成纯函数是为了能被单测覆盖：这条判据复发过四次，全因为此前零测试。
    """
    # **不读 `sys.argv`**：`baseline` 是入参。上一版在这里用 `_positional()` 覆盖它，
    # 于是「纯函数」只是名义上的——显式传 `dfd1b8d` 也会被命令行里的值顶掉。
    sha, why = resolve_baseline(repo, baseline)
    if sha is None:
        return False, why
    base_tree = work / "base"
    archive = subprocess.run(['git', "archive", sha], cwd=repo, capture_output=True, env=gitenv())
    if archive.returncode != 0:
        return False, (
            f"git archive {sha} failed in {repo}: "
            + archive.stderr.decode(errors="replace").strip()
        )
    base_tree.mkdir()
    tar_extract(base_tree, archive.stdout)
    if (base_tree / "fixtures").is_dir():
        link = base_tree / "fixtures" / "generated"
        if not link.is_symlink() and not link.exists():
            link.symlink_to(fixtures)
    tree = subprocess.run(
        ['git', "rev-parse", f"{sha}^{{tree}}"], cwd=repo, capture_output=True, text=True, env=gitenv()
    )
    tree_sha = tree.stdout.strip() if tree.returncode == 0 else "?"
    return True, f"{baseline} ({sha[:12]}, tree {tree_sha[:12]})"



def selftest() -> int:
    """`verify_baseline_tree` 的自测（九态）：它复发过六次，此前没有任何测试。

    前七态测「基线怎么被解析与导出」，第八态专测 `git replace` 守卫，第九态专测
    「head 侧来自 commit 而非工作树」。后两态的守卫若被删掉，本函数照样会绿过前七态
    —— 所以它们各有一条自己的钉子，这是前六次绕过的教训本身。

    判据是「`archive` 能否导出该 commit 的内容」，所以被测的态是
    解析与导出层面的事实，而不是 git 元数据是否可信。
    """
    import shutil as _sh
    import tempfile as _tf

    failures = 0

    def check(name: str, got: tuple[bool, str], want_ok: bool, want_in: str) -> None:
        nonlocal failures
        ok, msg = got
        if ok != want_ok or want_in not in msg:
            print(f"FAIL {name}: ({ok}, {msg!r})")
            failures += 1
        else:
            print(f"ok   {name}")

    repo = Path(__file__).resolve().parent.parent
    # 本门只在能读到对象库的车道可跑。**判据是 odb 是否可用**，不是 `.git` 存在与否：
    # sandbox 把整棵 worktree 挂进来，`.git` 是个 57 字节的指针文件——它存在，但指向的
    # `worktrees/<slug>` 在主仓里，容器读不到，于是 `rev-parse`/`archive` 全失败。
    # 用 `cat-file -e` 直接试问 odb，失败即 rc=3（可区分），而不是伪装成判据坏了（rc=1）。
    #
    # 两件事必须分开问：**odb 读不到**（车道问题，rc=3）与**基线不在 odb 里**
    # （浅克隆少了历史，rc=2 并说明）。合在一起会把「换个车道跑」和「补个 fetch」
    # 混成同一条错误。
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
    scratch = Path(_tf.mkdtemp(prefix="kotama-zerodrift-selftest-"))
    try:
        # 1. 真 commit → 通过，并报出基线标识。
        work = scratch / "a"
        work.mkdir()
        sys.argv = [sys.argv[0], DEFAULT_BASELINE]
        got = verify_baseline_tree(repo, fixtures, work, _positional())
        if not got[0] or DEFAULT_BASELINE not in got[1]:
            print(f"FAIL real commit: {got!r}")
            failures += 1
        else:
            print(f"ok   real commit -> {got[1]}")

        # 2a. **唯一**短前缀 → 拒绝。它解析得动（恰好只匹配一个），但本门要的是
        #     「指定了那个 commit」；短前缀的歧义性还会随语料增长而变化。
        short = subprocess.run(
            ['git', "rev-parse", "--short=7", "HEAD"], cwd=repo, capture_output=True, text=True, env=gitenv()
        ).stdout.strip()
        sys.argv = [sys.argv[0], short]
        w = scratch / "b0"
        w.mkdir()
        check(
            f"unique short prefix {short} refused",
            verify_baseline_tree(repo, fixtures, w, _positional()),
            False,
            "abbreviated commit",
        )

        # 2a-bis. 与 HEAD 无关的短前缀也拒。上一态用的是 HEAD 自身的短哈希，
        # 于是「== HEAD」那条规则会先命中，掩盖住这一条。
        sys.argv = [sys.argv[0], "deadbee"]
        w = scratch / "b0b"
        w.mkdir()
        check(
            "short prefix unrelated to HEAD refused",
            verify_baseline_tree(repo, fixtures, w, _positional()),
            False,
            "abbreviated commit",
        )

        # 2b. 字面量 `HEAD` → 拒绝：它解析成功，但那正是「自己比自己」。
        sys.argv = [sys.argv[0], "HEAD"]
        w = scratch / "b1"
        w.mkdir()
        check(
            "HEAD refused as a baseline",
            verify_baseline_tree(repo, fixtures, w, _positional()),
            False,
            "cannot compare the branch against itself",
        )

        # 2c. 不存在的普通 ref 名 → 拒绝（字面像 ref，但解析失败）。
        sys.argv = [sys.argv[0], "no-such-branch"]
        w = scratch / "b"
        w.mkdir()
        check(
            "unknown ref refused",
            verify_baseline_tree(repo, fixtures, w, _positional()),
            False,
            "not a resolvable commit",
        )

        # 3. 空串 → 拒绝。
        sys.argv = [sys.argv[0], ""]
        w = scratch / "c"
        w.mkdir()
        check("empty ref refused", verify_baseline_tree(repo, fixtures, w, _positional()), False, "is empty")

        # 4. 不存在的 commit → 拒绝（不是「解出别的树」）。
        sys.argv = [sys.argv[0], "0000000000000000000000000000000000000000"]
        w = scratch / "d"
        w.mkdir()
        check("unknown sha refused", verify_baseline_tree(repo, fixtures, w, _positional()), False, "not a resolvable commit")

        # 8. `git replace` 不许改变基线内容（第六种绕过）：`git replace A B` 让
        #    `archive` 读到 B 而 `rev-parse --verify A` 仍返回 A。守卫 = GIT_NO_REPLACE_OBJECTS=1。
        repo8 = scratch / "replace-repo"
        repo8.mkdir()

        def g8(*argv):
            # `-c core.hooksPath=/dev/null`：工作区的全局钩子认不出这个临时仓，会拦下
            # 提交。测试仓不该经过生产钩子。
            return subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", *argv],
                cwd=repo8,
                capture_output=True,
                text=True,
                env=gitenv(),
            )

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
        w8 = scratch / "r8"
        w8.mkdir()
        ok8, _ = verify_baseline_tree(repo8, fixtures, w8, first)
        got = (w8 / "base" / "f.txt").read_text() if ok8 else "<failed>"
        if got != "ORIGINAL":
            print("FAIL replace-ref must be neutralised, exported " + repr(got))
            failures += 1
        else:
            print("ok   replace-ref is neutralised (archive still yields the baseline)")

        # 9. 「收参纯函数」这一条也要能证伪：`sys.argv` 与入参**不一致**时，结论必须是入参的。
        #     此前每个态都把 argv 设成与入参相同的值，于是「覆盖 argv」的变异照样全绿。
        sys.argv = [sys.argv[0], "HEAD"]
        repo9 = scratch / "dirty-repo"
        repo9.mkdir()

        def g9(*argv):
            return subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", *argv],
                cwd=repo9,
                capture_output=True,
                text=True,
                env=gitenv(),
            )

        g9("init", "-q")
        (repo9 / "f.txt").write_text("COMMITTED")
        g9("add", "f.txt")
        g9("commit", "-qm", "one")
        (repo9 / "f.txt").write_text("DIRTY-WORKTREE")
        # **走生产函数**：`main` 的 head 侧就是 `export_head`。上一版这里内联调
        # `git archive`，于是把 `main` 改回编工作树时它照绿——钉的是 git，不是本工具。
        w9 = scratch / "r9"
        sha9, dest9, why9 = export_head(repo9, fixtures, w9)
        if why9:
            print("FAIL export_head failed: " + why9)
            failures += 1
        else:
            exported = (dest9 / "f.txt").read_text() if (dest9 / "f.txt").is_file() else "<missing>"
            if exported != "COMMITTED":
                print("FAIL head side must come from the commit, got " + repr(exported))
                failures += 1
            elif sha9 != g9("rev-parse", "HEAD").stdout.strip():
                print("FAIL export_head must report the commit it exported")
                failures += 1
            else:
                print("ok   head side comes from the commit, not the worktree")

        # 9b. **结构钉**：`main` 必须走 `export_head`。上一条测的是函数行为，`main` 若
        #     绕过它去编工作树，函数测试照样绿——这正是「钉住 git 而不是本工具」的形态。
        #     源码里断言调用关系是这里唯一能咬住的判据。
        own = Path(__file__).read_text()
        # `own.index("def main() -> int:")` 会命中**本自测体里的那个字面量**（它出现在前面），
        # 于是切片从自测体内开始，下面两条断言恒真。必须锚到行首的真定义。
        m_main = re.search(r"^def main\(\) -> int:", own, re.M)
        main_src = own[m_main.start() :] if m_main else ""
        if "export_head(repo" not in main_src:
            print("FAIL main must export the head through export_head, not build the worktree")
            failures += 1
        elif re.search(r"=\s*build\(\s*repo\s*,", main_src):
            print("FAIL main must not build the working tree; head comes from a commit")
            failures += 1
        else:
            print("ok   main exports the head through export_head")

        # 10. 继承来的 `GIT_*` 不得改变判据。第七种绕过：`GIT_DIR` 指向一个「HEAD 与基线
        #     同 tree」的伪仓，真漂移仓也能跑出 `OK: … DIFF=0`。**逐个注入整类变量**，
        #     并断言**行为**：`export_head` 导出的内容必须仍是真仓 commit 里的那份。
        real = scratch / "gitdir-real"
        real.mkdir()

        def g10(*argv):
            return subprocess.run(
                ["git", *argv], cwd=real, capture_output=True, text=True, env=gitenv()
            )

        g10("init", "-q")
        (real / "f.txt").write_text("REAL")
        g10("add", "f.txt")
        g10("-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "one")
        fake = scratch / "gitdir-fake"
        fake.mkdir()

        def g10f(*argv):
            return subprocess.run(
                ["git", *argv], cwd=fake, capture_output=True, text=True, env=gitenv()
            )

        g10f("init", "-q")
        (fake / "f.txt").write_text("FAKE")
        g10f("add", "f.txt")
        g10f("-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "fake")
        # 整类：每一条都是独立的绕过入口，只堵 GIT_DIR 不够。
        poisons = {
            "GIT_DIR": str(fake / ".git"),
            "GIT_OBJECT_DIRECTORY": str(fake / ".git" / "objects"),
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(fake / ".git" / "objects"),
            "GIT_COMMON_DIR": str(fake / ".git"),
            "GIT_INDEX_FILE": str(fake / ".git" / "index"),
            "GIT_REPLACE_REF_BASE": "refs/replace2/",
            "GIT_CONFIG_COUNT": "1",
        }
        saved = {k: os.environ.get(k) for k in poisons}
        os.environ.update(poisons)
        try:
            w10 = scratch / "r10"
            sha10, dest10, why10 = export_head(real, fixtures, w10)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        got10 = (dest10 / "f.txt").read_text() if why10 == "" and (dest10 / "f.txt").is_file() else "<failed>"
        if why10 or got10 != "REAL":
            print("FAIL inherited GIT_* must not redirect the odb, exported " + repr(got10))
            failures += 1
        elif dest10 == real:
            print("FAIL export_head must hand back its own directory, not the repo")
            failures += 1
        else:
            print("ok   inherited GIT_* cannot redirect the odb (7 variables)")

        # 11. `build()` 失败必须退 4，不能是 1（= 漂移码）。用一棵必然编不过的树。
        broken = scratch / "broken-tree"
        broken.mkdir()
        (broken / "Cargo.toml").write_text(
            '[package]\nname = "nothing"\nversion = "0.0.0"\nedition = "2021"\n'
            '[lib]\npath = "lib.rs"\n'
        )
        (broken / "lib.rs").write_text("this is not rust\n")
        rc11 = 0
        try:
            build(broken, scratch / "t-broken")
        except SystemExit as exc:
            rc11 = exc.code if isinstance(exc.code, int) else 0
        if rc11 != BUILD_FAIL_RC:
            print(f"FAIL a broken build must exit {BUILD_FAIL_RC}, got {rc11}")
            failures += 1
        elif rc11 == 1:
            print("FAIL a broken build shares the drift exit code")
            failures += 1
        else:
            print(f"ok   a broken build exits {BUILD_FAIL_RC}, not the drift code")
    finally:
        _sh.rmtree(scratch, ignore_errors=True)

    if failures:
        print(f"selftest: {failures} failure(s)")
        return 1
    print("selftest: clean")
    return 0

def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    positional = _positional()
    baseline = DEFAULT_BASELINE if positional is None else positional
    # `--expect-fixtures=N`：别的台架（Windows 等）语料不同，用它重订口径。
    expect = EXPECTED_FIXTURES
    for arg in sys.argv[1:]:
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
    fixtures = repo / "fixtures" / "generated"
    if not fixtures.is_dir():
        print("no fixtures/generated; run tools/build_fixtures.py first", file=sys.stderr)
        return 2

    work = Path(tempfile.mkdtemp(prefix="kotama-zerodrift-"))
    try:
        # 基线侧**不用工作树**：直接从对象库 `git archive` 导出该 commit 的内容。
        #
        # 这个决定是被绕出来的。此前有一版 `--baseline-tree=<checkout>` 逃生口，
        # 判据从「不校验」一路加严到「`status -uno` 为空 + `HEAD^{tree}` 相等」，
        # 仍然四次被绕过——最后一版只要 `git update-index --skip-worktree` 就能
        # 同时骗过两道。根因不是判据不够严：**判据读的是 git 元数据，而基线是从
        # 文件系统构建的**，两者能不同步，任何元数据判据都有绕过面。
        #
        # `archive` 只吐该 commit 的内容：index 标记、未跟踪文件（含被 ignore 的
        # `.cargo/config.toml` —— 它是真构建输入）、工作树脏改动，全部退出证据面。
        base_tree = work / "base"
        loaded, detail = verify_baseline_tree(repo, fixtures, work, baseline)
        if not loaded:
            print(detail, file=sys.stderr)
            return 2
        baseline_label = detail

        # **head 侧也走 archive**：基线走 odb 而 head 直接编工作树，两侧不同源——
        # 工作树脏、或在树上 revert 掉已提交的漂移，都会照绿，而成功行归因不到任何 head。
        # 导出走 `export_head`，与 `--selftest` 同一个函数（否则那一钉只钉住 git）。
        head_sha, head_tree, why_head = export_head(repo, fixtures, work)
        if why_head:
            print(why_head, file=sys.stderr)
            return 2
        old = build(base_tree, work / "t-old")
        new = build(head_tree, work / "t-new")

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
        # 成功行必须带**基线标识**：此前跑完看不出在跟谁比，于是错的对象也能静默通过。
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
        # 汇总行只在两道守卫之后打，**且前缀取决于结果**：`OK:` 只有零漂移时才有。
        # 此前 `--expect-fixtures=999` 与「真漂移」两种 rc=1 的运行都会先打出一行绿样子，
        # 而正文引用的正是那一行 —— 于是 grep `OK:` 的消费者会把漂移读成绿。
        verdict = "OK" if diff == 0 else "FAIL"
        print(
            f"{verdict}: FIXTURES={compared} SAME={same} DIFF={diff} SKIPPED={skipped} "
            f"BASELINE={baseline_label} HEAD={head_sha[:12]}"
        )
        return 0 if diff == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if "--selftest" in sys.argv:
    raise SystemExit(selftest())

if __name__ == "__main__":
    raise SystemExit(main())
