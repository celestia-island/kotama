#!/usr/bin/env python3
"""原生 Windows 台架的一键验收车道。

只运行仓库自己构建的夹具；不写注册表、不安装服务、不接触未授权目标。
默认顺序：gnu/ELF 夹具 → MSVC 夹具 → pack/load（先生成 dist 载荷）→ host live e2e
（紧接 pack，缩短产物窗口）→ just gate → 可选 Ghidra/IDA。每个 e2e 开关只作用于对应步骤。
Ghidra/IDA 较慢且依赖外部安装，分别使用 --oracle / --ida 显式加入。

工具路径通过 --zig / KOTAMA_ZIG、KOTAMA_PYTHON、KOTAMA_GHIDRA_HOME 与
KOTAMA_JDK_HOME 提供；仓内不写死任何本机路径。
"""

from __future__ import annotations
import argparse
import json
import os
import time
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


#: What `tools/dist_refresh.py` builds, and what has to be newer than each artefact.
#: (dist directory, the sources whose change makes it stale)
#: What `tools/dist_refresh.py` builds, and every source whose change rebuilds it:
#: the agent's own source, and for the payload its crate plus the crates it compiles
#: (`kotama-payload` depends on `kotama` and `kotama-proto`, so their edits change the
#: bytes without touching `crates/payload`) and the workspace manifests.
#: dist directory -> (its sources, the artefacts the bench reads from it). One table:
#: the freshness check, the up-front list and the self-test all derive from it, so an
#: artefact nobody listed is the only way to be uncovered.
DIST_LAYOUT = {
    "x86_64-pc-windows-gnu": (
        ("tools/build_windows_agent.py", "support/windows-agent"),
        ("kotama_agent.dll", "kotama_load.exe"),
    ),
    "i686-pc-windows-gnu": (
        ("tools/build_windows_agent.py", "support/windows-agent"),
        # `build_windows_agent.py` compiles the loader for every target it is given,
        # so this directory holds one whether or not anything reads it yet.
        ("kotama_agent.dll", "kotama_load.exe"),
    ),
    "x86_64-pc-windows-msvc": (
        ("crates/payload", "crates/proto", "src", "Cargo.toml", "Cargo.lock"),
        ("kotama_payload.dll",),
    ),
}

#: Every artefact the check covers, repo-relative, derived from `DIST_LAYOUT`.
DIST_ARTEFACTS = tuple(
    f"dist/{triple}/{name}" for triple, (_sources, names) in DIST_LAYOUT.items() for name in names
)

#: The sources a given artefact's directory is built from. */
DIST_INPUTS = {triple: sources for triple, (sources, _names) in DIST_LAYOUT.items()}


def agent_builder_outputs(repo: "Path") -> "tuple[str, ...]":
    """File names `tools/build_windows_agent.py` writes into a dist directory.

    Read from the builder's source: each `compile_one(..., out_dir / "<name>", ...)`
    call names one artefact. The builder emits the same set for every target it is
    given, so this is the truth for each gnu directory alike.
    """
    import re

    text = (repo / "tools" / "build_windows_agent.py").read_text(encoding="utf-8")
    return tuple(sorted(set(re.findall(r'out_dir / "([^"]+)",', text))))


def payload_path_dependencies(repo: "Path") -> "list[str]":
    """Directory of every path dependency `kotama-payload` is compiled from.

    Read from the manifests rather than remembered. The payload's `Cargo.toml` names
    its direct dependencies with `*.workspace = true`; each resolves through the root
    manifest to a `path = ...` relative to the root. A dependency added tomorrow shows
    up here the day it is added, so a staleness table that has not been told about it
    fails the self-test instead of passing in silence.
    """
    import tomllib

    with (repo / "Cargo.toml").open("rb") as handle:
        workspace = tomllib.load(handle)
    with (repo / "crates" / "payload" / "Cargo.toml").open("rb") as handle:
        payload = tomllib.load(handle)

    inherited = payload.get("dependencies", {})
    members = workspace.get("workspace", {}).get("dependencies", {})
    roots: "set[str]" = set()
    for name in inherited:
        entry = members.get(name)
        if isinstance(entry, dict) and "path" in entry:
            roots.add(entry["path"])
    # The root crate's manifest path is ".", which as a staleness root would be the
    # whole repository; its sources live in `src`.
    return sorted({path if path != "." else "src" for path in roots})


def newest_mtime(paths: "list[Path]") -> float | None:
    """The newest mtime under `paths`; `None` when none of them exists."""
    newest = None
    for path in paths:
        if path.is_dir():
            found = [p.stat().st_mtime for p in path.rglob("*") if p.is_file()]
        elif path.is_file():
            found = [path.stat().st_mtime]
        else:
            found = []
        for stamp in found:
            if newest is None or stamp > newest:
                newest = stamp
    return newest


def stale_inputs(repo: "Path", artefacts: "list[Path]") -> "list[str]":
    """Which artefacts are older than the source that would rebuild them.

    The bench used to check only that these files exist, so a payload built days before
    the source passed every lane that reads it (2026-11-28, recorded in AGENTS.md). This
    says which ones are stale and leaves the decision to the caller: the bench refuses
    and names `just dist-refresh` rather than rebuilding, because rebuilding here would
    hide exactly the staleness the check exists to catch.
    """
    stale = []
    for artefact in artefacts:
        if not artefact.is_file():
            stale.append(f"{artefact.relative_to(repo)}: missing")
            continue
        sources = DIST_INPUTS.get(artefact.parent.name)
        if sources is None:
            continue
        newest = newest_mtime([repo / source for source in sources])
        if newest is not None and artefact.stat().st_mtime < newest:
            latest = max(sources, key = lambda source: newest_mtime([repo / source]) or 0)
            stale.append(f"{artefact.relative_to(repo)}: older than {latest}")
    return stale


def require_fresh_dist(repo: "Path", artefacts: "list[Path]") -> None:
    """Refuse the run rather than test artefacts the source has moved past."""
    stale = stale_inputs(repo, artefacts)
    if stale:
        raise SystemExit(
            "windows-bench: stale dist; run `just dist-refresh` first:\n  " + "\n  ".join(stale)
        )


def run_step(name: str, command: list[str], env: dict[str, str], timeout: int = 1800) -> None:
    print(f"\n=== windows-bench: {name} ===", flush = True)
    print("+ " + " ".join(command), flush = True)
    try:
        completed = subprocess.run(command, cwd = REPO, env = env, timeout = timeout)
    except subprocess.TimeoutExpired:
        raise SystemExit(f"windows-bench: {name} exceeded {timeout}s") from None
    if completed.returncode != 0:
        raise SystemExit(f"windows-bench: {name} failed with exit {completed.returncode}")


def cli_injection_smoke(env: dict[str, str]) -> None:
    agent = REPO / "dist" / "x86_64-pc-windows-gnu" / "kotama_agent.dll"
    spin = REPO / "fixtures" / "generated" / "x86_64-windows-gnu" / "-O2" / "spin.exe"
    if not spin.is_file():
        raise SystemExit(f"windows-bench: CLI injection input missing: {spin}")
    require_fresh_dist(REPO, [agent])

    print("\n=== windows-bench: CLI launch-then-inject smoke ===", flush = True)
    for transport in ("pipe", "tcp"):
        command = [
            "cargo", "run", "--quiet", "-p", "kotama-cli", "--", "live", "inject",
            "--payload", str(agent), "--transport", transport, "--", str(spin), "30",
        ]
        print("+ " + " ".join(command), flush = True)
        try:
            completed = subprocess.run(
                command, cwd = REPO, env = env, capture_output = True,
                text = True, encoding = "utf-8", timeout = 180,
            )
        except subprocess.TimeoutExpired:
            raise SystemExit(f"windows-bench: CLI inject {transport} exceeded 180s") from None
        if completed.returncode != 0:
            print(completed.stdout + completed.stderr)
            raise SystemExit(f"windows-bench: CLI inject {transport} failed with {completed.returncode}")
        report = json.loads(completed.stdout)
        if report.get("proto_version") != 3:
            raise SystemExit(f"windows-bench: CLI inject {transport} proto mismatch: {report}")
        if report.get("payload_main_base") != report.get("target_main_base"):
            raise SystemExit(f"windows-bench: CLI inject {transport} main base mismatch: {report}")
        if report.get("image_magic") != "4d5a":
            raise SystemExit(f"windows-bench: CLI inject {transport} did not read MZ: {report}")
        print(
            f"# cli inject {transport}: pid={report['pid']} "
            f"base={report['payload_main_base']} magic={report['image_magic']}",
            flush = True,
        )


def cli_attach_smoke(env: dict[str, str]) -> None:
    agent = REPO / "dist" / "x86_64-pc-windows-gnu" / "kotama_agent.dll"
    spin = REPO / "fixtures" / "generated" / "x86_64-windows-gnu" / "-O2" / "spin.exe"
    if not spin.is_file():
        raise SystemExit(f"windows-bench: CLI attach input missing: {spin}")
    require_fresh_dist(REPO, [agent])

    child_env = env.copy()
    child_env.pop("KOTAMA_PAYLOAD_PIPE", None)
    child_env.pop("KOTAMA_PAYLOAD_TCP", None)
    child = subprocess.Popen(
        [str(spin), "30"], cwd = REPO, env = child_env,
        stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL,
    )
    try:
        time.sleep(0.5)
        command = [
            "cargo", "run", "--quiet", "-p", "kotama-cli", "--", "live", "inject",
            "--payload", str(agent), "--pid", str(child.pid),
        ]
        print("\n=== windows-bench: CLI attach-then-inject smoke ===", flush = True)
        print("+ " + " ".join(command), flush = True)
        completed = subprocess.run(
            command, cwd = REPO, env = env, capture_output = True,
            text = True, encoding = "utf-8", timeout = 180,
        )
        if completed.returncode != 0:
            print(completed.stdout + completed.stderr)
            raise SystemExit(f"windows-bench: CLI attach failed with {completed.returncode}")
        report = json.loads(completed.stdout)
        if report.get("transport") != "pipe":
            raise SystemExit(f"windows-bench: CLI attach used the wrong transport: {report}")
        if report.get("payload_main_base") != report.get("target_main_base"):
            raise SystemExit(f"windows-bench: CLI attach main base mismatch: {report}")
        if report.get("image_magic") != "4d5a":
            raise SystemExit(f"windows-bench: CLI attach did not read MZ: {report}")
        print(
            f"# cli attach: pid={report['pid']} base={report['payload_main_base']} "
            f"magic={report['image_magic']}",
            flush = True,
        )
    finally:
        child.terminate()
        try:
            child.wait(timeout = 5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def cli_attach_case(label, command, payload, extra_env, env, settle = 0.5):
    child_env = env.copy()
    child_env.pop("KOTAMA_PAYLOAD_PIPE", None)
    child_env.pop("KOTAMA_PAYLOAD_TCP", None)
    child_env.update(extra_env)
    child = subprocess.Popen(
        command, cwd = REPO, env = child_env,
        stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL,
    )
    try:
        time.sleep(settle)
        cli = [
            "cargo", "run", "--quiet", "-p", "kotama-cli", "--", "live", "inject",
            "--payload", str(payload), "--pid", str(child.pid),
        ]
        print("+ " + label + ": " + " ".join(cli), flush = True)
        completed = subprocess.run(
            cli, cwd = REPO, env = env, capture_output = True,
            text = True, encoding = "utf-8", timeout = 180,
        )
        if completed.returncode != 0:
            print(completed.stdout + completed.stderr)
            raise SystemExit("windows-bench: CLI attach " + label + " failed with " + str(completed.returncode))
        report = json.loads(completed.stdout)
        if report.get("proto_version") != 3:
            raise SystemExit("windows-bench: CLI attach " + label + " proto mismatch: " + str(report))
        if report.get("payload_main_base") != report.get("target_main_base"):
            raise SystemExit("windows-bench: CLI attach " + label + " main base mismatch: " + str(report))
        if report.get("image_magic") != "4d5a":
            raise SystemExit("windows-bench: CLI attach " + label + " did not read MZ: " + str(report))
        print("# cli attach " + label + ": pid=" + str(report.get("pid")) + " base=" + str(report.get("payload_main_base")), flush = True)
    finally:
        child.terminate()
        try:
            child.wait(timeout = 5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def cli_load_only_case(label, command, payload, env):
    child_env = env.copy()
    child_env.pop("KOTAMA_PAYLOAD_PIPE", None)
    child_env.pop("KOTAMA_PAYLOAD_TCP", None)
    child = subprocess.Popen(
        command, cwd = REPO, env = child_env,
        stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL,
    )
    try:
        time.sleep(0.5)
        cli = [
            "cargo", "run", "--quiet", "-p", "kotama-cli", "--", "live", "inject",
            "--payload", str(payload), "--pid", str(child.pid), "--load-only",
        ]
        print("+ " + label + ": " + " ".join(cli), flush = True)
        completed = subprocess.run(
            cli, cwd = REPO, env = env, capture_output = True,
            text = True, encoding = "utf-8", timeout = 180,
        )
        if completed.returncode != 0:
            print(completed.stdout + completed.stderr)
            raise SystemExit("windows-bench: load-only " + label + " failed with " + str(completed.returncode))
        report = json.loads(completed.stdout)
        if report.get("mode") != "load-only":
            raise SystemExit("windows-bench: load-only " + label + " wrong mode: " + str(report))
        if "proto_version" in report or "payload_main_base" in report:
            raise SystemExit("windows-bench: load-only " + label + " ran the agent protocol: " + str(report))
        if not report.get("thread_id"):
            raise SystemExit("windows-bench: load-only " + label + " missing remote thread: " + str(report))
        print("# load-only " + label + ": pid=" + str(report.get("pid")) + " module=" + str(report.get("module_base")), flush = True)
    finally:
        child.terminate()
        try:
            child.wait(timeout = 5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def cli_load_only_matrix(env):
    agent = REPO / "dist" / "x86_64-pc-windows-gnu" / "kotama_agent.dll"
    agent_x86 = REPO / "dist" / "i686-pc-windows-gnu" / "kotama_agent.dll"
    spin = REPO / "fixtures" / "generated" / "x86_64-windows-gnu" / "-O2" / "spin.exe"
    spin_x86 = REPO / "fixtures" / "generated" / "x86-windows-gnu" / "-O2" / "spin.exe"
    for path in (spin, spin_x86):
        if not path.is_file():
            raise SystemExit("windows-bench: load-only input missing: " + str(path))
    require_fresh_dist(REPO, [agent, agent_x86])
    print("\n=== windows-bench: CLI load-only injection matrix ===", flush = True)
    cli_load_only_case("x64", [str(spin), "30"], agent, env)
    cli_load_only_case("wow64", [str(spin_x86), "30"], agent_x86, env)


def cli_attach_matrix(env):
    agent = REPO / "dist" / "x86_64-pc-windows-gnu" / "kotama_agent.dll"
    rust_payload = REPO / "dist" / "x86_64-pc-windows-msvc" / "kotama_payload.dll"
    spin = REPO / "fixtures" / "generated" / "x86_64-windows-gnu" / "-O2" / "spin.exe"
    if not spin.is_file():
        raise SystemExit("windows-bench: CLI attach input missing: " + str(spin))
    require_fresh_dist(REPO, [agent, rust_payload])
    print("\n=== windows-bench: CLI attach matrix ===", flush = True)
    spin_x86 = REPO / "fixtures" / "generated" / "x86-windows-gnu" / "-O2" / "spin.exe"
    agent_x86 = REPO / "dist" / "i686-pc-windows-gnu" / "kotama_agent.dll"
    if not spin_x86.is_file():
        raise SystemExit("windows-bench: x86 attach input missing: " + str(spin_x86))
    require_fresh_dist(REPO, [agent_x86])
    print("\n=== windows-bench: CLI attach matrix ===", flush = True)
    cli_attach_case("spin/c-agent", [str(spin), "30"], agent, {}, env)
    cli_attach_case("spin/rust-empty-env", [str(spin), "30"], rust_payload, {"KOTAMA_PAYLOAD_PIPE": ""}, env)
    cli_attach_case("spin-x86/i686-c-agent", [str(spin_x86), "30"], agent_x86, {}, env)
    pwsh = shutil.which("pwsh")
    if pwsh:
        cli_attach_case("pwsh/low-base-exe", [pwsh, "-NoProfile", "-Command", "Start-Sleep 30"], agent, {}, env, settle = 2.0)


def selftest() -> int:
    """Check the staleness rule against a temporary tree; runs on any host.

    `--selftest`; `just bench-selftest` runs it in the gate. The bench itself needs
    Windows, so this is the only place the rule can be proven on the Linux workstation.
    """
    import tempfile

    failures = 0

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        print(f"ok   {name}" if condition else f"FAIL {name} {detail}")
        failures += 0 if condition else 1

    with tempfile.TemporaryDirectory(prefix = "kotama-bench-") as tmp:
        repo = Path(tmp)
        (repo / "support" / "windows-agent").mkdir(parents = True)
        (repo / "support" / "windows-agent" / "agent.c").write_text("int agent;")
        (repo / "tools").mkdir()
        (repo / "tools" / "build_windows_agent.py").write_text("# builder")
        for name in ("Cargo.toml", "Cargo.lock"):
            (repo / name).write_text("# manifest")
        (repo / "crates" / "payload" / "src").mkdir(parents = True)
        (repo / "crates" / "payload" / "src" / "lib.rs").write_text("// payload")
        dist = repo / "dist" / "x86_64-pc-windows-gnu"
        dist.mkdir(parents = True)
        agent = dist / "kotama_agent.dll"
        agent.write_bytes(b"dll")

        # Fresh: the artefact is newer than every source.
        future = agent.stat().st_mtime + 60
        os.utime(agent, (future, future))
        check("a fresh artefact is accepted", stale_inputs(repo, [agent]) == [])

        # Stale: a source changed after the build.
        source = repo / "support" / "windows-agent" / "agent.c"
        os.utime(source, (future + 120, future + 120))
        stale = stale_inputs(repo, [agent])
        check("a source newer than the artefact makes it stale", len(stale) == 1)
        check("the report names the artefact", "dist/x86_64-pc-windows-gnu/kotama_agent.dll" in stale[0])
        check("the report names the newer source", "support/windows-agent" in stale[0])

        # Missing is reported as missing, not as stale.
        missing = repo / "dist" / "i686-pc-windows-gnu" / "kotama_agent.dll"
        stale = stale_inputs(repo, [missing])
        check("a missing artefact is reported as missing", len(stale) == 1 and "missing" in stale[0])

        # An artefact with no declared inputs is left alone rather than guessed at.
        unknown = repo / "dist" / "some-other-triple" / "x.dll"
        unknown.parent.mkdir(parents = True)
        unknown.write_bytes(b"x")
        check("an undeclared artefact is not judged", stale_inputs(repo, [unknown]) == [])

        # Every input the table names for a triple is really consulted: touch each one
        # in turn and the artefact must go stale. A short list is the failure this guards
        # — `kotama-payload` compiles `kotama` and `kotama-proto`, and forgetting either
        # would leave their edits invisible.
        msvc = repo / "dist" / "x86_64-pc-windows-msvc"
        msvc.mkdir(parents = True)
        payload = msvc / "kotama_payload.dll"
        payload.write_bytes(b"dll")
        os.utime(payload, (future, future))
        # Not restated here: the truth is what the payload is compiled from, read from
        # the real repository's manifests — the temporary tree above has no manifests
        # worth reading. Every path dependency of `kotama-payload` is a source of the
        # artefact; a list that omits one is short, whatever the list also says.
        declared = DIST_INPUTS["x86_64-pc-windows-msvc"]
        for required in payload_path_dependencies(REPO):
            check(
                f"the payload's inputs include {required}",
                required in declared,
                f"({declared})",
            )
        stamp = future
        for source in declared:
            target = repo / source
            if target.is_dir():
                target.mkdir(parents = True, exist_ok = True)
                probe = target / "touched.rs"
            else:
                probe = target
                probe.parent.mkdir(parents = True, exist_ok = True)
            probe.write_text("// touched")
            stamp += 120
            os.utime(probe, (stamp, stamp))
            found = stale_inputs(repo, [payload])
            check(f"an edit under {source} makes the payload stale", len(found) == 1, f"({found})")
            # Keep the artefact newer than everything touched so far, so each probe
            # starts from a fresh baseline and only its own source can make it stale.
            stamp += 60
            os.utime(payload, (stamp, stamp))

        # Every artefact the layout names is really watched: the up-front list is derived
        # from the same table, so this checks the derivation, not a second copy.
        watched = set(DIST_ARTEFACTS)
        for triple, (_sources, names) in DIST_LAYOUT.items():
            for name in names:
                check(
                    f"{triple}/{name} is watched from the start",
                    f"dist/{triple}/{name}" in watched,
                )
        # Not restated: what a gnu directory holds is what `build_windows_agent.py`
        # writes into it. Read the builder's own calls, and require the table to name
        # every artefact it produces — so a loader added for a new target cannot go
        # unwatched because nobody updated a second list.
        for triple, (_sources, names) in DIST_LAYOUT.items():
            if not triple.endswith("-gnu"):
                continue
            produced = agent_builder_outputs(REPO)
            for name in produced:
                check(f"{triple}/{name} is in the layout", name in names, f"({names})")

        # The gate raises rather than letting a stale artefact through.
        raised = False
        try:
            require_fresh_dist(repo, [agent])
        except SystemExit as refusal:
            raised = "just dist-refresh" in str(refusal)
        check("a stale artefact refuses the run and names the recipe", raised)

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(prog = "windows_bench")
    parser.add_argument("--zig", help = "path to zig 0.17.1 (or set KOTAMA_ZIG)")
    parser.add_argument("--skip-msvc", action = "store_true", help = "skip the native MSVC fixture lane")
    parser.add_argument("--skip-pack", action = "store_true", help = "skip pack + LoadLibrary e2e")
    parser.add_argument("--skip-live", action = "store_true", help = "skip native host live e2e")
    parser.add_argument("--selftest", action = "store_true", help = "check the staleness rule and exit (runs anywhere)")
    parser.add_argument("--oracle", action = "store_true", help = "also run the real Ghidra PE oracle tests")
    parser.add_argument("--ida", action = "store_true", help = "also run the real IDA PE cross-check")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    if os.name != "nt":
        raise SystemExit("windows-bench: this lane requires a native Windows host")
    for tool in ("cargo", "just"):
        if shutil.which(tool) is None:
            raise SystemExit(f"windows-bench: {tool} not found on PATH")

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["KOTAMA_REQUIRE_FIXTURES"] = "1"
    if args.zig:
        env["KOTAMA_ZIG"] = args.zig
    env.setdefault("KOTAMA_PYTHON", sys.executable)
    if not env.get("KOTAMA_ZIG") and not shutil.which("zig"):
        raise SystemExit("windows-bench: pass --zig or set KOTAMA_ZIG")

    # 构建四种 gnu/ELF 目标；Windows 原生运行 PE，ELF 仅保留给静态管线测试。
    run_step("gnu and ELF fixture matrix", [
        sys.executable, "tools/build_fixtures.py", "--run",
    ], env)
    if not args.skip_msvc:
        run_step("native MSVC fixture matrix", [
            sys.executable, "tools/build_fixtures.py", "--targets",
            "x86_64-windows-msvc", "x86-windows-msvc", "--run",
        ], env)
        run_step("dbghelp versus pdb-crate cross-check", [
            sys.executable, "tools/pdb_crosscheck.py",
        ], env)

    if not args.skip_live and args.skip_pack:
        raise SystemExit("windows-bench: live e2e needs the pack artifacts; drop --skip-pack or add --skip-live")

    # Before any lane runs: the pack lane *rebuilds* dist and the live e2e reads it
    # directly, so checking inside each smoke would be checking after the write. One
    # check up front covers the whole run; a stale dist stops it here.
    if not args.skip_pack:
        require_fresh_dist(REPO, [REPO / path for path in DIST_ARTEFACTS])

    # pack/load 必须早于 gate：gate 本身不设 live 开关，但 host live e2e 依赖 dist 里的
    # C agent/loader 与 MSVC Rust payload；干净 worktree 没有历史 dist。
    if not args.skip_pack:
        pack_env = env.copy()
        pack_env["KOTAMA_PACK_E2E"] = "1"
        run_step("pack and native LoadLibrary e2e", [
            "cargo", "test", "-p", "kotama-pack", "pack_windows", "--", "--test-threads=1",
        ], pack_env)

    if not args.skip_live:
        live_env = env.copy()
        live_env["KOTAMA_LIVE_E2E"] = "1"
        run_step("native host live e2e", [
            "cargo", "test", "-p", "kotama-host", "--", "--test-threads=1",
        ], live_env)
        cli_injection_smoke(env)
        cli_attach_smoke(env)
        cli_attach_matrix(env)
        cli_load_only_matrix(env)

    run_step("just gate with required fixtures", ["just", "gate"], env)
    if args.oracle:
        for variable in ("KOTAMA_GHIDRA_HOME", "KOTAMA_JDK_HOME"):
            if not env.get(variable):
                raise SystemExit(f"windows-bench: --oracle requires {variable}")
        oracle_env = env.copy()
        oracle_env["KOTAMA_GHIDRA_E2E"] = "1"
        run_step("real Ghidra PE oracle", [
            "cargo", "test", "-p", "kotama-backend-ghidra", "--", "--test-threads=1",
        ], oracle_env, timeout = 2400)
        run_step("real Ghidra differential", [
            sys.executable, "tools/ghidra_crosscheck.py",
        ], oracle_env, timeout = 2400)
    if args.ida:
        if not env.get("KOTAMA_IDA"):
            raise SystemExit("windows-bench: --ida requires KOTAMA_IDA=<idat.exe>")
        run_step("real IDA PE cross-check", [
            sys.executable, "tools/ida_crosscheck.py",
        ], env, timeout = 1200)

    print("\nwindows-bench: all selected lanes are green", flush = True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
