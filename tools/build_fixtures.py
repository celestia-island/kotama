#!/usr/bin/env python3
"""kotama 夹具车道：把 fixtures/src/*.c 交叉编译成四目标靶子矩阵。

目标矩阵（默认）：x86_64-linux-gnu / i386-linux-gnu / x86_64-windows-gnu /
i386-windows-gnu，各出 -O2 与 -O0 两档（-g 常开——DWARF 是静态管线的测试面之一）。
产物一律落 fixtures/generated/（gitignored，可随时重建）。

用法：
  python3 tools/build_fixtures.py                 # 全矩阵编译
  python3 tools/build_fixtures.py --run           # 编译 + 本机 ELF 直跑 / PE 经 wine 跑（退出码必须 0）
  python3 tools/build_fixtures.py --targets x86_64-linux-gnu
  python3 tools/build_fixtures.py --targets x86_64-windows-msvc x86-windows-msvc --run
  python3 tools/build_fixtures.py --host-samples  # 顺手拷几个本机真实 ELF 进 host-samples/
  python3 tools/build_fixtures.py --list

工具链发现顺序：--zig > $KOTAMA_ZIG > PATH > /mnt/work/zig-*/zig。
wine 发现顺序：--wine > $KOTAMA_WINE > PATH（wine64 > wine）。32 位 PE 在纯 wine64（无
wine32）环境下会跑不动——脚本探测失败时按 lane-skip 报告，不算失败。原生 Windows
宿主直接运行 PE，不要求 wine；ELF 的运行在 Windows 上按 lane-skip 报告。
带参照的车道（loongarch64）另需能识别该目标的 llvm-objdump（--objdump > $KOTAMA_LLVM_OBJDUMP > PATH），
它把参照反汇编写到样本旁（.ref.txt）；缺它则按名跳过并清掉旧参照。
Mach-O 函数起始表车道另需独立的 ld64.lld（--ld64 > $KOTAMA_LD64 > PATH），其 strip 版
另需 llvm-strip（--llvm-strip > $KOTAMA_LLVM_STRIP > PATH）；不在位的工具按名跳过。
"""

from __future__ import annotations
import argparse
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC_DIR = REPO / "fixtures" / "src"
OUT_ROOT = REPO / "fixtures" / "generated"

DEFAULT_TARGETS = ["x86_64-linux-gnu", "x86-linux-gnu", "x86_64-windows-gnu", "x86-windows-gnu"]
OPT_LEVELS = ["O2", "O0"]
HOST_SAMPLES = ["/bin/true", "/bin/cat", "/usr/bin/yes"]

def find_zig(override: str | None) -> str:
    candidates = []

    if override:
        candidates.append(override)

    if os.environ.get("KOTAMA_ZIG"):
        candidates.append(os.environ["KOTAMA_ZIG"])

    candidates.append(shutil.which("zig") or "")
    candidates += sorted(str(p) for p in Path("/mnt/work").glob("zig-*/zig"))

    for cand in candidates:
        if cand and Path(cand).exists():
            return cand

    sys.exit("build_fixtures: no zig found (pass --zig or set KOTAMA_ZIG)")

def find_wine(override: str | None) -> str | None:
    candidates = []

    if override:
        candidates.append(override)

    if os.environ.get("KOTAMA_WINE"):
        candidates.append(os.environ["KOTAMA_WINE"])

    for name in ("wine64", "wine"):
        found = shutil.which(name)

        if found:
            candidates.append(found)

    for cand in candidates:
        if cand and Path(cand).exists():
            return cand

    return None


def find_tool(override: str | None, variable: str, names: tuple[str, ...]) -> str | None:
    """First path that exists among `override`, `$variable` and `names` on PATH."""
    candidates = [override] if override else []

    if os.environ.get(variable):
        candidates.append(os.environ[variable])

    candidates += [shutil.which(name) or "" for name in names]

    for cand in candidates:
        if cand and Path(cand).exists():
            return cand

    return None


def find_ld64(override: str | None) -> str | None:
    """A standalone Mach-O linker, where one is on the machine.

    `zig cc` drives this same linker but leaves `LC_FUNCTION_STARTS` empty, and zig 0.17
    no longer exposes `ld64.lld` as a command, so the populated fixture needs the
    standalone binary — a distribution's `lld`, for one.
    """
    return find_tool(override, "KOTAMA_LD64", ("ld64.lld", *(f"ld64.lld-{v}" for v in range(21, 13, -1))))


def find_llvm_objdump(override: str | None) -> str | None:
    """An objdump that registers the architectures the system one does not.

    The system `llvm-objdump` (14) does not register LoongArch, and zig 0.17 has no
    objdump command; a LoongArch lifter has no reference without a newer binary. (llvm-14
    does register wasm, powerpc and mips — an earlier draft said otherwise.) llvm-19 is
    unpacked under runner-shared (see AGENTS.md).
    """
    return find_tool(override, "KOTAMA_LLVM_OBJDUMP", ("llvm-objdump", *(f"llvm-objdump-{v}" for v in range(21, 13, -1))))


def find_llvm_strip(override: str | None) -> str | None:
    """LLVM's `strip`: the tool that discards a Mach-O's local symbols."""
    return find_tool(override, "KOTAMA_LLVM_STRIP", ("llvm-strip", *(f"llvm-strip-{v}" for v in range(21, 13, -1))))

def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output = True, text = True, **kw)

# Every zig compile runs from the tree root with a tree-relative source path and
# `-fdebug-compilation-dir=.`. zig's `-g` writes the source path it was given into
# `.rodata` (beside its own `.debug_info` / `CLICOLOR_FORCE` strings) and `.rodata`
# precedes `.text`, so a tree checked out at a longer path shifts every function
# RVA — and `crates/decomp/tests/golden/arm_manifest.txt` pins those RVAs. A relative
# path alone is not enough (zig re-absolutises it against the cwd); the compilation
# dir has to be `.` as well, after which two builds in different trees hash the same.
ZIG_REPRO_FLAGS = ("-fdebug-compilation-dir=.",)

def rel_src(src: Path) -> str:
    """A source path as the compiler should see it: relative to the tree root."""
    return os.path.relpath(src, REPO)

def zig_run(cmd: list[str]) -> subprocess.CompletedProcess:
    """Run a zig compile from the tree root so `rel_src` paths resolve."""
    return run(cmd, cwd = REPO)

def is_windows_target(target: str) -> bool:
    return target.endswith(("-windows-gnu", "-windows-msvc"))

def decode_console(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("mbcs", errors = "replace")

def msvc_environment(target: str) -> dict[str, str]:
    if os.name != "nt":
        sys.exit(f"build_fixtures: {target} currently needs a native Windows MSVC host")

    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / \
        "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.is_file():
        sys.exit(f"build_fixtures: vswhere not found at {vswhere}")

    query = run([
        str(vswhere), "-latest", "-products", "*", "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath",
    ])
    installation = query.stdout.strip()
    if query.returncode != 0 or not installation:
        sys.exit("build_fixtures: no Visual Studio C++ toolchain found")

    dev_cmd = Path(installation) / "Common7" / "Tools" / "VsDevCmd.bat"
    arch = "x86" if target.startswith("x86-") else "x64"
    command = f'"{dev_cmd}" -arch={arch} -host_arch=x64 && set'
    probe = subprocess.run(command, shell = True, capture_output = True)
    stdout = decode_console(probe.stdout)
    stderr = decode_console(probe.stderr)
    if probe.returncode != 0:
        sys.exit(f"build_fixtures: VsDevCmd failed:\n{stdout}\n{stderr}")

    # Windows 环境变量大小写不敏感；VsDevCmd 常输出 Path 而非 PATH。
    env = {name.upper(): value for name, value in os.environ.items()}
    for line in stdout.splitlines():
        name, separator, value = line.partition("=")
        if separator and name and not name.startswith("="):
            env[name.upper()] = value
    if shutil.which("cl", path = env.get("PATH")) is None:
        sys.exit(f"build_fixtures: VsDevCmd did not provide cl.exe for {target}")
    print(f"# msvc {installation} arch={arch}")
    return env

def build_msvc_target(target: str, opt_levels: list[str], sources: list[Path]) -> int:
    env = msvc_environment(target)
    compiler = shutil.which("cl", path = env.get("PATH"))
    failures = 0

    for opt in opt_levels:
        out_dir = OUT_ROOT / target / f"-{opt}"
        out_dir.mkdir(parents = True, exist_ok = True)

        for src in sources:
            exe = out_dir / f"{src.stem}.exe"
            obj = out_dir / f"{src.stem}.obj"
            pdb = out_dir / f"{src.stem}.pdb"
            cmd = [
                compiler, "/nologo", "/utf-8", "/Zi", "/W4", "/D_CRT_SECURE_NO_WARNINGS",
                "/O2" if opt == "O2" else "/Od",
            ]
            if src.suffix == ".cpp":
                cmd += ["/EHsc", "/GR"]
            # /Brepro on both ends: the compiler stamps the COFF header with a
            # content hash instead of the clock, and the linker does the same for
            # the PE timestamp. Without it two builds of the same source differ in
            # every .obj and .exe, and every PE test is passing on different bytes
            # each time. The .obj and .pdb still carry a fresh debug GUID each build
            # — Microsoft's design for debug-info uniqueness — so the .exe is what
            # the reproducibility check holds to.
            cmd += [
                "/Brepro",
                f"/Fo{obj}", f"/Fe{exe}", str(src), "/link", "/DEBUG:FULL", "/Brepro",
                "/INCREMENTAL:NO", f"/PDB:{pdb}",
            ]
            proc = run(cmd, cwd = out_dir, env = env)

            if proc.returncode != 0 or not exe.is_file():
                failures += 1
                output = (proc.stdout + proc.stderr).strip()
                print(f"FAIL {target}/-{opt}/{src.stem}\n{output}")
            else:
                print(f"ok   {target}/-{opt}/{exe.name} ({exe.stat().st_size} B)")

    return failures

def build_all(zig: str | None, targets: list[str], opt_levels: list[str]) -> int:
    sources = sorted(SRC_DIR.glob("*.c"))

    if not sources:
        sys.exit(f"build_fixtures: no sources under {SRC_DIR}")

    cpp_sources = sorted(SRC_DIR.glob("*.cpp"))
    failures = 0

    for target in targets:
        if target.endswith("-windows-msvc"):
            failures += build_msvc_target(target, opt_levels, sources + cpp_sources)
            continue
        if zig is None:
            sys.exit("build_fixtures: zig is required for non-MSVC targets")
        is_windows = is_windows_target(target)

        for opt in opt_levels:
            out_dir = OUT_ROOT / target / f"-{opt}"
            out_dir.mkdir(parents = True, exist_ok = True)

            for src in sources + cpp_sources:
                # C++ 走 zig c++（libc++ 静态随链）；vtable/RTTI 按语言默认开。
                compiler = "c++" if src.suffix == ".cpp" else "cc"
                exe = out_dir / (src.stem + (".exe" if is_windows else ""))
                cmd = [zig, compiler, "-target", target, f"-{opt}", "-g", *ZIG_REPRO_FLAGS, "-Wall", "-Wextra", "-o", str(exe), rel_src(src)]
                proc = zig_run(cmd)

                if proc.returncode != 0:
                    failures += 1
                    print(f"FAIL {target}/-{opt}/{src.stem}\n{proc.stderr.strip()}")
                else:
                    size = exe.stat().st_size
                    print(f"ok   {target}/-{opt}/{exe.name} ({size} B)")

    return failures

def build_shared(zig: str | None, targets: list[str], opt_levels: list[str]) -> int:
    """Build the shared-library fixtures under fixtures/src/shared/.

    These are never run. They exist so that export-table consumers (runtime
    mounting, proxy mirrors) have a real .so/.dll to read instead of a synthetic
    table, and so that an ELF *executable* exporting nothing is a separate,
    pinned fact rather than an accident of which fixture was loaded.
    """
    shared_dir = SRC_DIR / "shared"
    sources = sorted(shared_dir.glob("*.c")) if shared_dir.is_dir() else []
    if not sources:
        return 0
    failures = 0
    for target in targets:
        if zig is None:
            sys.exit("build_fixtures: zig is required for shared-library targets")
        is_windows = is_windows_target(target)
        for opt in opt_levels:
            out_dir = OUT_ROOT / target / f"-{opt}"
            out_dir.mkdir(parents = True, exist_ok = True)
            for src in sources:
                lib = out_dir / ("lib" + src.stem + (".dll" if is_windows else ".so"))
                cmd = [zig, "cc", "-target", target, f"-{opt}", "-shared", "-fPIC", "-fvisibility=hidden", *ZIG_REPRO_FLAGS, "-o", str(lib), rel_src(src)]
                proc = zig_run(cmd)
                if proc.returncode != 0:
                    failures += 1
                    print(f"FAIL {target}/-{opt}/{lib.name}\n{proc.stderr.strip()}")
                else:
                    print(f"ok   {target}/-{opt}/{lib.name} ({lib.stat().st_size} B)")
    return failures


CROSS_LANES = [
    # (name, zig target, extra cc flags, source stem, output stem)
    ("riscv64-norvc", "riscv64-linux-musl", ["-nostdlib", "-mcpu=generic_rv64"], "riscv", "norvc", False),
    ("riscv64-rvc", "riscv64-linux-musl", ["-nostdlib", "-mcpu=generic_rv64+c"], "riscv", "rvc", False),
    ("riscv64-strings", "riscv64-linux-musl", ["-nostdlib", "-mcpu=generic_rv64+c", "-fno-builtin"], "riscv_strings", "strings", False),
    # RV32 shares the RV64 encoding minus the 64-bit-only forms and with c.jal
    # restored to its RV32 meaning; it is the next architecture to lift, and until
    # then it is the regression sample for "unsupported must not crash".
    ("riscv32-noc", "riscv32-linux-musl", ["-nostdlib", "-mcpu=generic_rv32", "-fno-builtin"], "riscv", "norvc", False),
    ("riscv32-c", "riscv32-linux-musl", ["-nostdlib", "-mcpu=generic_rv32+c", "-fno-builtin"], "riscv", "rvc", False),
    ("arm-a32", "arm-linux-musleabi", [], "arm", "a32", False),
    ("arm-thumb", "thumb-linux-musleabi", [], "arm", "thumb", False),
    ("arm-strings", "arm-linux-musleabi", [], "arm_strings", "a32", False),
    ("arm-strings-thumb", "thumb-linux-musleabi", [], "arm_strings", "thumb", False),
    ("aarch64-elf", "aarch64-linux-musl", [], "macho", "elf", False),
    ("aarch64-macho", "aarch64-macos", ["-nostdlib", "-fno-sanitize=all"], "macho", "macho", False),
    # LoongArch64: fixed 4-byte encoding, the first architecture without a lifter to
    # get a sample. Its reference disassembly sits beside it (`.ref.txt`) so the lifter
    # that lands next is checked against llvm, not against a reading of the manual.
    ("loongarch64-elf", "loongarch64-linux-musl", ["-nostdlib"], "loongarch64", "elf", True),
]

#: One instruction as objdump prints it: `address: <bytes> <tab> mnemonic <tab> operands`.
#: The byte column comes in two shapes — LoongArch prints space-separated pairs
#: (`63 80 ff 02`), A64, ARM and RISC-V a padded run of hex (`d280001d     `) — and
#: both are accepted by name, because a regex that knew only the first read every
#: other target as "objdump does not know this architecture" and deleted a correct
#: reference. Either way the bytes are taken from the image, not trusted from the
#: print, and the print must agree with them.
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+|[0-9a-f]+)\s*(\S.*)$")


def parse_objdump(text: str) -> "list[tuple[int, bytes, str]]":
    """`(address, bytes, mnemonic-and-operands)` for each instruction line.

    Bytes are normalised to lowercase hex whatever shape the column took. Lines that
    are not instructions (headers, `<symbol>:` labels, blanks) are skipped.
    """
    found: "list[tuple[int, bytes, str]]" = []
    for line in text.splitlines():
        match = INSTRUCTION.match(line)
        if not match:
            continue
        raw = match.group(2).replace(" ", "")
        found.append((int(match.group(1), 16), bytes.fromhex(raw), match.group(3).strip()))
    return found


#: How each format marks a trailing comment. `#` is deliberately absent: on A64 and
#: ARM it is the immediate's sigil (`mov x29, #0x0`), and an oracle without its
#: immediates could not check immediate decoding at all.
COMMENT_SIGILS = ("// ", "@ ")


def strip_comment(text: str) -> str:
    for sigil in COMMENT_SIGILS:
        at = text.find(sigil)
        if at != -1:
            text = text[:at]
    return text.rstrip()


def write_reference(objdump: str | None, exe: Path) -> str | None:
    """Write the reference disassembly beside a sample: bytes, then mnemonic.

    One line per instruction, `bytes<TAB>mnemonic<TAB>operands`, in address order.
    The **bytes are cut from the image**, not copied from objdump's byte column, and
    the **mnemonic is objdump's**. That division is the point: llvm prints LoongArch
    in memory order and A64, ARM and RISC-V as the instruction word — the same bytes
    reversed — so a check of one against the other failed on five of six targets while
    the parse was right all along. The image is the truth for bytes; objdump is the
    truth for what they mean. The two are tied together by the shift, which has to
    match the whole listing, and a line is written only where the image has the width
    the address gap says.

    Addresses are dropped — a relink may move the text — and so is a trailing comment,
    at the sigil the format actually uses. What is kept is what a lifter must reproduce
    for each instruction, in order: an oracle a test can diff against rather than prose
    a reviewer has to read.

    An objdump that exists is not an objdump that knows the target: the system llvm-14
    answers `-d` on a LoongArch binary with nothing. So "no instructions" is read as
    "no reference here", the same as a failure — a wrong reference is worse than none.
    """
    if objdump is None:
        return None
    proc = run([objdump, "-d", str(exe)])
    if proc.returncode != 0:
        return None
    lines = parse_objdump(proc.stdout)
    if len(lines) < 2:
        return None
    image = exe.read_bytes()
    shift = _text_shift(image, lines)
    if shift is None:
        return None
    # Every instruction's width is the address gap to the next — except the last,
    # whose width is how many bytes objdump says it decoded. RISC-V compressed is
    # variable-length, and a last `unimp` two bytes wide was cut as four when the gap
    # before it was used, swallowing the start of whatever follows the text.
    widths = [b[0] - a[0] for a, b in zip(lines, lines[1:])] + [len(lines[-1][1])]
    if any(w <= 0 for w in widths):
        return None
    out: "list[str]" = []
    for (address, _printed, text), width in zip(lines, widths):
        offset = address - shift
        raw = image[offset:offset + width]
        if width <= 0 or len(raw) != width:
            return None
        # The printed bytes are the instruction word; the image is memory order. For a
        # fixed-width target they are the same bytes read forwards or backwards, so one
        # of the two readings must equal the print — which is what ties mnemonic to bytes.
        if raw != _printed and raw[::-1] != _printed:
            return None
        out.append(f"{raw.hex()}\t{strip_comment(text)}")
    ref = exe.with_name(exe.name + ".ref.txt")
    ref.write_text("\n".join(out) + "\n", encoding = "utf-8")
    return str(ref)


def _text_shift(image: bytes, lines: "list[tuple[int, bytes, str]]") -> int | None:
    """`vma - file offset` for the text, from the first two instructions.

    The pair has to land in the image exactly as the disassembly places it: the first
    at some offset, the second at that offset plus the *address gap between them*.
    The printed bytes are matched in either order, because llvm prints some targets
    as the instruction word and the image holds memory order. If no offset fits, there
    is no reference.

    The pair need not be unique. The RISC-V prologue (`addi sp, sp, -0x10; sd ra, 8(sp)`)
    opens three functions in each of the four samples, so three offsets fit; the true
    one is the smallest and is returned, but that is a property of these images, not a
    proof. What makes a wrong candidate impossible is the per-line byte check in
    `write_reference`: a shift that is off by one function places every later line
    against bytes that match it in neither order, and the whole reference is refused.
    """
    (address, first, _), (second_address, second, _) = lines[0], lines[1]
    gap = second_address - address
    if gap <= 0 or gap > len(image):
        return None

    def at(offset: int, shown: bytes) -> bool:
        got = image[offset:offset + len(shown)]
        return got == shown or got[::-1] == shown

    for offset in range(0, len(image) - gap - len(second) + 1):
        if at(offset, first) and at(offset + gap, second):
            return address - offset
    return None


def build_cross(zig: str | None, objdump: str | None = None) -> int:
    """Cross-compile the non-x86 samples under fixtures/src/cross/.

    These exercise the lifters (A64, RISC-V, ARM/Thumb) and the frame-section
    discovery on real binaries. They are never run here — the host cannot execute
    them — so each is linked with -s to drop the symbol table, which is the stripped
    shape the lifters exist for.
    """
    cross_dir = SRC_DIR / "cross"
    if not cross_dir.is_dir():
        return 0
    if zig is None:
        sys.exit("build_fixtures: zig is required for cross lanes")
    failures = 0
    out_root = OUT_ROOT / "cross"
    for name, target, extra, src_stem, out_stem, needs_reference in CROSS_LANES:
        src = cross_dir / f"{src_stem}.c"
        if not src.exists():
            print(f"skip {name}: {src.name} missing")
            continue
        out_dir = out_root / name
        out_dir.mkdir(parents = True, exist_ok = True)
        exe = out_dir / out_stem
        static_flag = [] if target.endswith("-macos") else ["-static"]
        cmd = [zig, "cc", "-target", target, "-O2", "-s", *static_flag, "-fno-sanitize=all", *extra, *ZIG_REPRO_FLAGS, "-o", str(exe), rel_src(src)]
        proc = zig_run(cmd)
        if proc.returncode != 0:
            failures += 1
            print(f"FAIL cross/{name}\n{proc.stderr.strip()}")
        else:
            print(f"ok   cross/{name}/{out_stem} ({exe.stat().st_size} B)")
            if needs_reference:
                reference = write_reference(objdump, exe)
                if reference is None:
                    # No reference, no oracle: the sample stays, the lifter's test will
                    # say it has nothing to check against rather than pass unseen.
                    # The marker is what separates "not built" from "cannot be built
                    # here": a host whose objdump lacks the target (LLVM 20's Windows
                    # build has no LoongArch backend) is not a checkout that forgot to
                    # build, and the test reads the marker to skip by name instead of
                    # failing under KOTAMA_REQUIRE_FIXTURES.
                    exe.with_name(exe.name + ".ref.txt").unlink(missing_ok = True)
                    why = "no llvm-objdump that knows this target" if objdump else "no llvm-objdump found"
                    exe.with_name(exe.name + ".ref.unavailable").write_text(why + "\n", encoding = "utf-8")
                    print(f"skip cross/{name}/{out_stem}.ref.txt: {why} (pass --objdump or set KOTAMA_LLVM_OBJDUMP)")
                else:
                    print(f"ok   cross/{name}/{out_stem}.ref.txt")
    return failures


FUNCTION_STARTS_STEM = "macho_fstarts"
LC_SEGMENT_64 = 0x19

def harden_pagezero(path: Path) -> bool:
    """Make `__PAGEZERO` look like a hardened image's, in place. Returns whether it did.

    Two fields, both into the segment command: a vmsize of 0x100000000 and a non-zero
    file size, which is the pair that makes a "file offset 0 and file size > 0" base rule
    hand it the header. No linker here can be asked for this shape — hardening tools
    produce it — and patching two fields is cheaper and more faithful than hand-writing
    a whole Mach-O.
    """
    data = bytearray(path.read_bytes())
    if len(data) < 32 or data[0:4] != (0xFEEDFACF).to_bytes(4, "little"):
        return False
    offset = 32
    for _ in range(int.from_bytes(data[16:20], "little")):
        if offset + 8 > len(data):
            return False
        command = int.from_bytes(data[offset:offset + 4], "little")
        size = int.from_bytes(data[offset + 4:offset + 8], "little")
        if size < 8:
            return False
        if command == LC_SEGMENT_64 and bytes(data[offset + 8:offset + 24]).rstrip(b"\0") == b"__PAGEZERO":
            data[offset + 32:offset + 40] = (0x1_0000_0000).to_bytes(8, "little")  # vmsize
            data[offset + 48:offset + 56] = (0x1000).to_bytes(8, "little")  # filesize
            path.write_bytes(bytes(data))
            return True
        offset += size
    return False

LC_UUID = 0x1B
LC_SYMTAB = 0x2
N_OSO = 0x66  # N_EXT | N_OSO: a stab naming the object file, with its mtime as n_value

def normalize_macho_build_identity(path: Path) -> bool:
    """Make a link byte-reproducible: zero the random UUID and the object's mtime.

    Two things change on every link of the same object, and nothing else does:

    - `LC_UUID`, which lld 14 mints at random per link. Its `-no_uuid` is accepted and
      then ignored ("not yet implemented").
    - the `N_OSO` stab's `n_value`, which is the object file's modification time.

    The fixture lane promises byte-identical output across builds — the same promise
    under which the MSVC lane's PDB age is masked — and nothing reads either value: the
    UUID identifies a build to a debugger, and this fixture has no debugger. The return
    says whether an `LC_UUID` was found at all; every lld 14 link carries one, and a link
    that did not would make the reproducibility check flatter than it should be, so the
    caller reports it rather than assuming.
    """
    data = bytearray(path.read_bytes())
    if len(data) < 32 or data[0:4] != (0xFEEDFACF).to_bytes(4, "little"):
        return False
    commands = []
    offset = 32
    for _ in range(int.from_bytes(data[16:20], "little")):
        if offset + 8 > len(data):
            return False
        command = int.from_bytes(data[offset:offset + 4], "little")
        size = int.from_bytes(data[offset + 4:offset + 8], "little")
        if size < 8:
            return False
        commands.append((command, offset))
        offset += size

    saw_uuid = False
    for command, at in commands:
        if command == LC_UUID and at + 24 <= len(data):
            data[at + 8:at + 24] = bytes(16)
            saw_uuid = True
        elif command == LC_SYMTAB:
            symoff = int.from_bytes(data[at + 8:at + 12], "little")
            nsyms = int.from_bytes(data[at + 12:at + 16], "little")
            for index in range(nsyms):
                entry = symoff + index * 16
                if entry + 16 > len(data):
                    break
                if data[entry + 4] == N_OSO:
                    data[entry + 8:entry + 16] = bytes(8)
    path.write_bytes(bytes(data))
    return saw_uuid
def pagezero_shape(path: Path) -> tuple[int, int] | None:
    """`(vmsize, filesize)` of a Mach-O's `__PAGEZERO`, or `None` if it has none.

    The hardened sample exists so that a size-based base rule visibly fails; that only
    holds while both fields are non-zero in the product, so the builder reads them back
    instead of trusting the patch it just wrote.
    """
    data = path.read_bytes()
    if len(data) < 32 or data[0:4] != (0xFEEDFACF).to_bytes(4, "little"):
        return None
    offset = 32
    for _ in range(int.from_bytes(data[16:20], "little")):
        if offset + 8 > len(data):
            return None
        command = int.from_bytes(data[offset:offset + 4], "little")
        size = int.from_bytes(data[offset + 4:offset + 8], "little")
        if size < 8:
            return None
        if command == LC_SEGMENT_64 and bytes(data[offset + 8:offset + 24]).rstrip(b"\0") == b"__PAGEZERO":
            vmsize = int.from_bytes(data[offset + 32:offset + 40], "little")
            filesize = int.from_bytes(data[offset + 48:offset + 56], "little")
            return (vmsize, filesize)
        offset += size
    return None


def build_function_starts(zig: str | None, ld64: str | None, strip: str | None) -> int:
    """Link the Mach-O with a populated `LC_FUNCTION_STARTS` under fixtures/generated/cross/macho-fstarts/.

    Two outputs from one source. `fstarts` keeps its symbols; `fstarts-stripped` is the
    same link after `llvm-strip -x` discarded the local symbols — `leaf` leaves the
    symbol table and stays in the loader's list, which is the one shape where this
    command knows more than the symbols do. The platform version is 15.0 because that
    is what zig stamps on the object; a lower target minimum only draws a warning.

    A tool that is not on the machine skips its part by name and removes what an
    earlier build left behind, so the outputs exist exactly when the tools do.
    """
    src = SRC_DIR / "cross" / f"{FUNCTION_STARTS_STEM}.c"
    if not src.exists():
        return 0
    out_dir = OUT_ROOT / "cross" / "macho-fstarts"
    if zig is None or ld64 is None:
        print("skip cross/macho-fstarts: no standalone ld64.lld on this machine (pass --ld64 or set KOTAMA_LD64)")
        shutil.rmtree(out_dir, ignore_errors = True)
        return 0

    out_dir.mkdir(parents = True, exist_ok = True)
    exe = out_dir / "fstarts"
    obj = out_dir / f"{FUNCTION_STARTS_STEM}.o"
    compiled = zig_run([zig, "cc", "-target", "x86_64-macos", "-O2", "-nostdlib", *ZIG_REPRO_FLAGS, "-c", rel_src(src), "-o", str(obj)])
    linked = run([ld64, "-arch", "x86_64", "-platform_version", "macos", "15.0", "15.0", "-o", str(exe), str(obj)])
    # Same object, linked as a dylib: `__TEXT` sits at vmaddr 0, which is the shape that
    # tells a "lowest non-zero segment" base rule from the header segment's address.
    dylib = out_dir / "libfstarts.dylib"
    dylib_link = run([ld64, "-arch", "x86_64", "-dylib", "-platform_version", "macos", "15.0", "15.0", "-o", str(dylib), str(obj)])
    failures = 0
    for step, proc in (("compile", compiled), ("link", linked), ("link dylib", dylib_link)):
        if proc.returncode != 0:
            failures += 1
            print(f"FAIL cross/macho-fstarts ({step})\n{proc.stderr.strip()[-400:]}")

    if failures:
        return failures

    obj.unlink()
    for product in (exe, dylib):
        if not normalize_macho_build_identity(product):
            failures += 1
            print(f"FAIL cross/macho-fstarts: {product.name} has no LC_UUID to normalize")
    if failures:
        return failures
    for product in (exe, dylib):
        print(f"ok   cross/macho-fstarts/{product.name} ({product.stat().st_size} B)")
    # A hardened executable (GHC, ThreadSanitizer, older clang) declares `__PAGEZERO`
    # with vmsize 0x100000000 and no file bytes. It is the shape where "file offset 0
    # and size > 0" picks `__PAGEZERO` and the base collapses to zero; the rule keeps
    # execute permission as the discriminator, and this copy is what proves it.
    hardened = out_dir / "fstarts-hardened"
    shutil.copyfile(exe, hardened)
    if not harden_pagezero(hardened):
        failures += 1
        print("FAIL cross/macho-fstarts: the executable has no __PAGEZERO to harden")
    elif pagezero_shape(hardened) != (0x1_0000_0000, 0x1000):
        # Read back rather than trust the patch: a size-based base rule only fails
        # visibly while BOTH fields are non-zero, so a builder that quietly stopped
        # setting one would leave the proof in place but hollow.
        failures += 1
        print(
            "FAIL cross/macho-fstarts: hardened __PAGEZERO is "
            f"{pagezero_shape(hardened)}, expected (0x100000000, 0x1000)"
        )
    else:
        print(f"ok   cross/macho-fstarts/{hardened.name} ({hardened.stat().st_size} B)")

    stripped = out_dir / "fstarts-stripped"
    if strip is None:
        print("skip cross/macho-fstarts/fstarts-stripped: no llvm-strip on this machine (pass --llvm-strip or set KOTAMA_LLVM_STRIP)")
        stripped.unlink(missing_ok = True)
        return 0

    proc = run([strip, "-x", str(exe), "-o", str(stripped)])
    if proc.returncode != 0:
        failures += 1
        print(f"FAIL cross/macho-fstarts/fstarts-stripped\n{proc.stderr.strip()[-400:]}")
    else:
        print(f"ok   cross/macho-fstarts/{stripped.name} ({stripped.stat().st_size} B)")

    return failures


LUA_VERSIONS = ["5.4.7", "5.3.6", "5.1.5"]


class UnsafeMember(ValueError):
    """A tar member the fixture build refuses to unpack."""


def unpack_release(archive: tarfile.TarFile, dest: Path) -> int:
    """Unpack a source release into `dest`: regular files and directories, nothing else.

    `TarFile.extractall(filter = "data")` says the same thing in one call, but that
    keyword arrived in Python 3.12 and Debian bookworm still ships 3.11.2 — there the
    Lua lane stopped the whole build. Doing it by hand is one code path on every host,
    and there is no filter setting to get right: this loop never creates a link or a
    device, and a member whose path resolves outside `dest` is refused. An official
    release has none of those; one that does is reported, not imitated.

    Returns the number of members unpacked. Raises `UnsafeMember` on the first member it
    refuses, leaving whatever came before it in place.
    """
    root = dest.resolve()
    unpacked = 0
    for member in archive.getmembers():
        target = (dest / member.name).resolve()
        if not target.is_relative_to(root):
            raise UnsafeMember(f"{member.name!r} resolves outside {dest}")
        if member.isdir():
            target.mkdir(parents = True, exist_ok = True)
        elif member.isfile():
            target.parent.mkdir(parents = True, exist_ok = True)
            source = archive.extractfile(member)
            if source is None:
                raise UnsafeMember(f"{member.name!r} is a regular file with no data")
            with source, open(target, "wb") as out:
                shutil.copyfileobj(source, out)
            # The bits the `data` filter keeps: executable if anything was, else plain.
            os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)
        else:
            raise UnsafeMember(
                f"{member.name!r} is not a regular file or directory (type {member.type!r})"
            )
        unpacked += 1
    return unpacked


def build_lua(zig: str | None) -> int:
    """Build the official Lua releases as ELF shared libraries under fixtures/generated/lua/.

    Each release is a different answer to "what does the Lua C API export". The 5.4
    table is checked against 5.4; the version-absence list is checked against all three.
    Sources are the official tarballs from lua.org (each under 400 KB), unpacked once
    into a cache directory and never committed.
    """
    if zig is None:
        sys.exit("build_fixtures: zig is required for the lua lane")
    cache = OUT_ROOT / "_lua-src"
    out_root = OUT_ROOT / "lua"
    failures = 0
    for version in LUA_VERSIONS:
        stem = f"lua-{version}"
        src_dir = cache / stem / "src"
        if not src_dir.exists():
            cache.mkdir(parents = True, exist_ok = True)
            tarball = cache / f"{stem}.tar.gz"
            if not tarball.exists():
                url = f"https://www.lua.org/ftp/{stem}.tar.gz"
                print(f"fetch {url}")
                with urllib.request.urlopen(url, timeout = 60) as response:
                    tarball.write_bytes(response.read())
            with tarfile.open(tarball) as archive:
                try:
                    unpack_release(archive, cache)
                except UnsafeMember as refused:
                    sys.exit(f"build_fixtures: refusing {tarball}: {refused}")
        out = out_root / f"liblua-{version}.so"
        out.parent.mkdir(parents = True, exist_ok = True)
        sources = sorted(p.name for p in src_dir.glob("*.c") if not p.name.startswith("lua"))
        cmd = [zig, "cc", "-target", "x86_64-linux-musl", "-O2", "-fPIC", "-shared", "-DLUA_USE_LINUX", *ZIG_REPRO_FLAGS, "-o", str(out)] + [rel_src(src_dir / name) for name in sources] + ["-lm"]
        proc = zig_run(cmd)
        if proc.returncode != 0:
            failures += 1
            print(f"FAIL lua/{version}\n{proc.stderr.strip()[-400:]}")
        else:
            print(f"ok   lua/liblua-{version}.so ({out.stat().st_size} B)")
    return failures


def program_stems() -> frozenset[str]:
    """The fixture programs' names, before the target adds its suffix."""
    return frozenset(source.stem for source in (*SRC_DIR.glob("*.c"), *SRC_DIR.glob("*.cpp")))


def is_program(path: Path, is_windows: bool) -> bool:
    """Whether a file in a lane directory is a fixture program the smoke run executes.

    Windows names its programs `.exe`, so every companion (PDB / obj / lib / ilk) falls
    out by suffix. ELF lanes name programs bare, which leaves no suffix to tell a
    program from anything else sharing its directory, so there a program is a file
    named exactly like a fixture source's stem — an allow-list, because the
    alternatives have no end: the shared library `build_shared` puts beside the
    programs (`libexports.so`, built to be read — Linux executes an .so to a
    segfault, and the `.exe` rule is why only the Linux host ever noticed, #154), an
    object file, a core dump, a versioned library.
    """
    if is_windows:
        return path.suffix.lower() == ".exe"
    return path.name in program_stems()


def smoke_run(targets: list[str], opt_levels: list[str], wine: str | None) -> int:
    failures = 0
    native_windows = os.name == "nt"

    for target in targets:
        is_windows = is_windows_target(target)

        if is_windows and not native_windows and (wine is None):
            print(f"lane-skip {target}: PE smoke runs need a Windows host or wine")
            continue
        if not is_windows and native_windows:
            print(f"lane-skip {target}: ELF smoke runs need a Linux host")
            continue

        for opt in opt_levels:
            out_dir = OUT_ROOT / target / f"-{opt}"

            # 只执行夹具程序：同目录的伴生产物与共享库不是程序。
            for exe in sorted(out_dir.iterdir()):
                if not (exe.is_file() and is_program(exe, is_windows)):
                    continue

                cmd = ([wine] if is_windows and not native_windows else []) + [str(exe)]
                proc = run(cmd, timeout = 60)
                name = f"{target}/-{opt}/{exe.name}"

                if proc.returncode == 0:
                    out = (proc.stdout or proc.stderr or "").strip().splitlines()
                    detail = out[0] if out else "(no output)"
                    print(f"pass {name}: {detail}")
                else:
                    failures += 1
                    print(f"FAIL {name}: rc={proc.returncode} " f"{(proc.stderr or '').strip()[:200]}")

    return failures

def copy_host_samples() -> None:
    out_dir = OUT_ROOT / "host-samples"
    out_dir.mkdir(parents = True, exist_ok = True)

    for sample in HOST_SAMPLES:
        src = Path(sample)

        if src.exists():
            shutil.copy2(src, out_dir / src.name)
            print(f"ok   host-samples/{src.name}")
        else:
            print(f"skip {sample}: not present")


def selftest() -> int:
    """Prove `unpack_release` unpacks a release and refuses everything it claims to.

    The real build only feeds it trusted tarballs, so the refusals are exercised here.
    Needs neither zig nor the network; `just fixture-selftest` runs it in the gate.
    """
    failures = 0

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        if condition:
            print(f"ok   {name}")
        else:
            failures += 1
            print(f"FAIL {name} {detail}")

    def file_member(tar: tarfile.TarFile, name: str, data: bytes = b"", mode: int = 0o644) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = mode
        tar.addfile(info, io.BytesIO(data))

    with tempfile.TemporaryDirectory(prefix = "kotama-unpack-") as tmp:
        root = Path(tmp)

        def build(name: str, add) -> tarfile.TarFile:
            path = root / name
            with tarfile.open(path, "w:gz") as tar:
                add(tar)
            return tarfile.open(path)

        def release(tar: tarfile.TarFile) -> None:
            folder = tarfile.TarInfo("lua-x/src")
            folder.type = tarfile.DIRTYPE
            tar.addfile(folder)
            file_member(tar, "lua-x/src/lib.c", b"int k;")
            file_member(tar, "lua-x/configure", b"#!/bin/sh\n", 0o755)

        # The shape of an official release: directories and plain files.
        dest = root / "release"
        with build("release.tgz", release) as tar:
            count = unpack_release(tar, dest)
        check("release unpacks every member", count == 3, f"(count {count})")
        check("plain file keeps its bytes", (dest / "lua-x/src/lib.c").read_bytes() == b"int k;")
        # Windows keeps one permission bit (read-only) for a file; exec bits are not
        # its vocabulary, so the two mode checks are POSIX-only by necessity.
        if os.name == "nt":
            print("skip mode bits: Windows has no executable bit to keep")
        else:
            check("plain file is not executable", not ((dest / "lua-x/src/lib.c").stat().st_mode & 0o111))
            check("executable keeps an executable bit", bool((dest / "lua-x/configure").stat().st_mode & 0o111))

        def refused(name: str, add, outside: Path | None = None) -> None:
            """`add` plants one bad member; it must raise and write nothing at `landing`.

            `landing` is where the member would end up: given explicitly when it is not
            under this case's destination (a parent or absolute escape), otherwise the
            path the planted member names inside it.
            """
            dest = root / f"dest-{name}"
            dest.mkdir()
            landing = outside if outside is not None else dest / "lua-x/planted"
            try:
                with build(f"{name}.tgz", add) as tar:
                    unpack_release(tar, dest)
            except UnsafeMember:
                check(f"{name} is refused", not landing.exists(), f"(wrote {landing})")
                return
            check(f"{name} is refused", False, "(unpacked without complaint)")

        refused("parent-escape", lambda tar: file_member(tar, "../escape.c", b"x"), root / "escape.c")
        # An absolute member resolves to that path regardless of `dest`. The probe lives
        # under the scratch root on purpose: should the guard ever break, the write lands
        # in the temporary directory and not next to /etc.
        probe = root.resolve() / "absolute-probe"
        refused("absolute-path", lambda tar: file_member(tar, str(probe), b"x"), probe)

        def planted(kind: bytes, linkname: str = ""):
            def add(tar: tarfile.TarFile) -> None:
                info = tarfile.TarInfo("lua-x/planted")
                info.type = kind
                info.linkname = linkname
                tar.addfile(info)
            return add

        refused("symlink", planted(tarfile.SYMTYPE, "/etc/passwd"))
        refused("hardlink", planted(tarfile.LNKTYPE, "lua-x/src/lib.c"))
        refused("fifo", planted(tarfile.FIFOTYPE))

    # The hardened sample's whole purpose is that a size-based base rule fails on it,
    # and that only holds while `__PAGEZERO` carries BOTH a non-zero vmsize and a
    # non-zero file size. Check the reader that the builder asserts against, and the
    # patch it makes, on a hand-built header: dropping either field must not pass.
    def macho_with_pagezero(vmsize: int, filesize: int) -> bytes:
        header = bytearray(0x100)
        header[0:4] = (0xFEEDFACF).to_bytes(4, "little")
        header[16:20] = (1).to_bytes(4, "little")  # ncmds
        header[32:36] = LC_SEGMENT_64.to_bytes(4, "little")
        header[36:40] = (72).to_bytes(4, "little")  # sizeofcmds
        header[40:56] = b"__PAGEZERO".ljust(16, b"\0")
        header[40 + 24:40 + 32] = (0).to_bytes(8, "little")  # vmaddr
        header[40 + 32:40 + 40] = vmsize.to_bytes(8, "little")
        header[40 + 48:40 + 56] = filesize.to_bytes(8, "little")
        return bytes(header)

    with tempfile.TemporaryDirectory(prefix = "kotama-pagezero-") as tmp:
        sample = Path(tmp) / "image"
        sample.write_bytes(macho_with_pagezero(0, 0))
        harden_pagezero(sample)
        check(
            "hardening sets both the vmsize and the file size",
            pagezero_shape(sample) == (0x1_0000_0000, 0x1000),
            f"({pagezero_shape(sample)})",
        )
        sample.write_bytes(macho_with_pagezero(0x1_0000_0000, 0))
        check(
            "a half-hardened image is what the builder refuses",
            pagezero_shape(sample) != (0x1_0000_0000, 0x1000),
        )
        plain = Path(tmp) / "plain"
        plain.write_bytes(b"not a mach-o")
        check("a non-Mach-O has no pagezero to report", pagezero_shape(plain) is None)

    # The reference parser reads every byte-column shape objdump prints, keeps the
    # immediates, and drops only real comments. Each shape is a line llvm-19 printed
    # for a real target; a parser that knew one shape read the others as "objdump does
    # not know this architecture" and deleted a correct reference.
    spaced = "  1010240: 63 80 ff 02  \taddi.d\t$sp, $sp, -32\n"
    check("space-separated bytes (LoongArch) parse to the right raw bytes",
          parse_objdump(spaced) == [(0x1010240, bytes.fromhex("6380ff02"), "addi.d\t$sp, $sp, -32")],
          repr(parse_objdump(spaced)))
    padded = "  1010590: d280001d     \tmov\tx29, #0x0               // =0\n"
    check("padded hex bytes (A64/ARM/RISC-V) parse to the right raw bytes",
          parse_objdump(padded) == [(0x1010590, bytes.fromhex("d280001d"), "mov\tx29, #0x0               // =0")],
          repr(parse_objdump(padded)))
    check("a label line is not an instruction", parse_objdump("\n0000000000100590 <leaf>:\n") == [])
    check("a header line is not an instruction", parse_objdump("leaf():\n") == [])
    check("the A64 comment sigil is stripped and the immediate kept",
          strip_comment("mov\tx29, #0x0               // =0") == "mov\tx29, #0x0")
    check("the ARM comment sigil is stripped and the immediate kept",
          strip_comment("bleq\t0x5c38c                 @ imm = #0x3c13c") == "bleq\t0x5c38c")
    check("a LoongArch line with no comment is untouched",
          strip_comment("addi.d\t$sp, $sp, -32") == "addi.d\t$sp, $sp, -32")
    # `#` is not a comment on any target here: it is the immediate's sigil, and a
    # parser that cut at it would have produced an oracle that cannot check immediates.
    check("`#` is never read as a comment",
          strip_comment("mov\tx29, #0x0") == "mov\tx29, #0x0" and "#" not in COMMENT_SIGILS)
    # The shape of a written line, on a file `write_reference` actually wrote: bytes,
    # tab, mnemonic, tab, operands; no address anywhere. Checked on the output, not on
    # a helper — a mutant that prepended the address passed the earlier form of this.
    with tempfile.TemporaryDirectory(prefix = "kotama-ref-") as tmp:
        fake = Path(tmp) / "sample"
        # Two instructions the fake objdump will "read", placed in the image after a
        # 4-byte header so the shift is non-zero and an address in the output shows.
        image = b"\x7fELF" + bytes.fromhex("6380ff0261a0c029") + b"\xff" * 4
        fake.write_bytes(image)
        listing = ("  1010244: 61 a0 c0 29 \tst.d\t$ra, $sp, 24\n"
                   "  1010240: 63 80 ff 02 \taddi.d\t$sp, $sp, -32 // comment\n")
        def fake_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, listing if cmd[1] == "-d" else "", "")
        real_run, real_lines = run, parse_objdump
        globals()["run"] = fake_run
        globals()["parse_objdump"] = lambda text: sorted(real_lines(text), key = lambda l: l[0])
        try:
            written = write_reference("/fake/objdump", fake)
        finally:
            globals()["run"], globals()["parse_objdump"] = real_run, real_lines
        check("a reference is written for a reading that matches the image", written is not None)
        if written:
            text = Path(written).read_text()
            check("the reference has one line per instruction", len(text.splitlines()) == 2)
            check("a reference line is bytes, tab, mnemonic — and no address",
                  text.splitlines()[0] == "6380ff02\taddi.d\t$sp, $sp, -32", repr(text.splitlines()[0]))
            check("instructions are in address order", text.splitlines()[1].startswith("61a0c029"))
        # llvm prints A64/ARM/RISC-V as the instruction word; the image holds memory
        # order. The same bytes, reversed — and a byte check that knew one order wrote
        # no reference for five of six targets while the parse was right all along.
        word = Path(tmp) / "word"
        word.write_bytes(b"\x7fELF" + bytes.fromhex("1d0080d200000014") + b"\x00" * 4)
        listing = ("  1010590: d280001d \tmov\tx29, #0x0\n"
                   "  1010594: 14000000 \tb\t0x1010590\n")
        globals()["run"] = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listing, "")
        try:
            written = write_reference("/fake/objdump", word)
        finally:
            globals()["run"] = real_run
        check("a word-order print against a memory-order image writes a reference, bytes from the image",
              written is not None and Path(written).read_text().splitlines()[0] == "1d0080d2\tmov\tx29, #0x0",
              Path(written).read_text().splitlines()[0] if written else "none")
        # A variable-length target: the last instruction is as wide as the print says,
        # not as wide as the one before it. Two `unimp` bytes after a four-byte `addi`.
        compressed = Path(tmp) / "compressed"
        compressed.write_bytes(b"\x7fELF" + bytes.fromhex("ff010113" + "0000") + b"\xaa" * 6)
        listing = ("  1001000: ff 01 01 13 \taddi\tsp, sp, -16\n"
                   "  1001004: 00 00 \tunimp\n")
        globals()["run"] = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listing, "")
        try:
            written = write_reference("/fake/objdump", compressed)
        finally:
            globals()["run"] = real_run
        tail = Path(written).read_text().splitlines()[-1] if written else ""
        check("the last instruction's width is the print's, not its predecessor's",
              tail == "0000\tunimp", repr(tail))
        # A print that disagrees with the image yields no reference. The lying line is
        # the THIRD: the first two are honest, so the shift is found and the per-line
        # byte check is the only thing left to refuse — which is what a vacuous
        # comparison (`if False:`) would let through. This is the mutant that survived
        # every check before this one.
        lying = Path(tmp) / "lying"
        lying.write_bytes(b"\x7fELF" + bytes.fromhex("6380ff02" "61a0c029" "2000004c") + b"\x00" * 4)
        listing = ("  1010240: 63 80 ff 02 \taddi.d\t$sp, $sp, -32\n"
                   "  1010244: 61 a0 c0 29 \tst.d\t$ra, $sp, 24\n"
                   "  1010248: ee ee ee ee \tret\n")
        globals()["run"] = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listing, "")
        try:
            written = write_reference("/fake/objdump", lying)
        finally:
            globals()["run"] = real_run
        check("a line the image contradicts yields no reference, after an honest pair placed the shift",
              written is None)
        # An empty reading writes nothing: a one-line file would be a false oracle.
        ghost = Path(tmp) / "ghost"; ghost.write_bytes(image)
        ghost.with_name(ghost.name + ".ref.txt").write_text("stale\n")
        globals()["run"] = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "Disassembly of section .text:\n", "")
        try:
            written = write_reference("/fake/objdump", ghost)
        finally:
            globals()["run"] = real_run
        check("an empty reading yields no reference", written is None)
        check("and leaves no file behind", not ghost.with_name(ghost.name + ".ref.txt").exists()
              or ghost.with_name(ghost.name + ".ref.txt").read_text() == "stale\n")
    # Two instructions that agree with the image at one offset give the shift; bytes
    # that occur nowhere give none, so a wrong print yields no reference.
    # The pair must sit as it does in the image: the second instruction directly
    # after the first, at the address gap the disassembly shows.
    header = b"\x7fELF" + b"\x00" * 3  # 7 bytes: the instructions begin at offset 7
    image = header + bytes.fromhex("6380ff0261a0c029") + b"\xff" * 8
    two = [(0x1010240, bytes.fromhex("6380ff02"), "x"), (0x1010244, bytes.fromhex("61a0c029"), "y")]
    check("the text shift is found where two instructions agree with the image",
          _text_shift(image, two) == 0x1010240 - len(header), repr(_text_shift(image, two)))
    apart = [(0x1010240, bytes.fromhex("6380ff02"), "x"), (0x1010248, bytes.fromhex("61a0c029"), "y")]
    check("a gap the image does not show gives no shift", _text_shift(image, apart) is None)
    nowhere = [(0x1010240, bytes.fromhex("deadbeef"), "x"), (0x1010244, bytes.fromhex("cafebabe"), "y")]
    check("bytes that occur nowhere give no shift, hence no reference", _text_shift(image, nowhere) is None)
    # An objdump that knows the target but prints nothing is "no reference": a fake
    # one-line file is worse than none.
    check("no instruction lines means no reference",
          parse_objdump("") == [] and parse_objdump("\nDisassembly of section .text:\n") == [])

    # The smoke run executes programs only: every fixture program is one, by name, on
    # both lane families, and nothing else in a lane directory is.
    stems = sorted(program_stems())
    check("fixture sources name the programs", bool(stems))
    for stem in stems:
        check(f"ELF lane: {stem} is a program", is_program(Path(stem), False))
        check(f"PE lane: {stem}.exe is a program", is_program(Path(f"{stem}.exe"), True))
    for lane, is_windows, names in (
        ("ELF", False, ("libexports.so", "libexports.so.1", "libexports.SO", "loops.pdb", "loops.o",
                        "loops.exe", "notes.txt", "core")),
        ("PE", True, ("loops.PDB", "loops.obj", "libexports.dll", "loops")),
    ):
        for name in names:
            check(f"{lane} lane: {name} is not a program", not is_program(Path(name), is_windows))

    return failures

def main() -> int:
    ap = argparse.ArgumentParser(prog = "build_fixtures")
    ap.add_argument("--zig", help = "path to the zig binary")
    ap.add_argument("--wine", help = "path to wine for PE smoke runs")
    ap.add_argument("--ld64", help = "path to a standalone Mach-O linker (ld64.lld) for the function-starts lane")
    ap.add_argument("--llvm-strip", dest = "llvm_strip", help = "path to llvm-strip for the stripped function-starts sample")
    ap.add_argument("--objdump", dest = "objdump", help = "path to an llvm-objdump that registers the cross-lane targets (writes .ref.txt beside them)")
    ap.add_argument("--targets", nargs = "*", default = DEFAULT_TARGETS)
    ap.add_argument("--opt", choices = ["O2", "O0", "all"], default = "all")
    ap.add_argument("--run", action = "store_true", help = "smoke-run after build")
    ap.add_argument("--host-samples", action = "store_true")
    ap.add_argument("--selftest", action = "store_true", help = "check the unpack guard and exit")
    ap.add_argument("--list", action = "store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if args.list:
        for target in args.targets:
            for opt in (OPT_LEVELS if args.opt == "all" else [args.opt]):
                print(f"{target}/-{opt}")

        return 0

    needs_zig = any(not target.endswith("-windows-msvc") for target in args.targets)
    zig = find_zig(args.zig) if needs_zig else None
    if zig:
        ver = run([zig, "version"]).stdout.strip()
        print(f"# zig {ver} @ {zig}")
    opt_levels = OPT_LEVELS if args.opt == "all" else [args.opt]

    failures = build_all(zig, args.targets, opt_levels)
    # Shared libraries are built for every lane: they are never run, so they cost
    # only the compile, and export-table consumers need them per target.
    failures += build_shared(zig, args.targets, opt_levels)
    failures += build_cross(zig, find_llvm_objdump(args.objdump))
    failures += build_function_starts(zig, find_ld64(args.ld64), find_llvm_strip(args.llvm_strip))
    failures += build_lua(zig)

    if args.host_samples:
        copy_host_samples()

    if args.run:
        wine = find_wine(args.wine)

        if wine:
            print(f"# wine {run([wine, '--version']).stdout.strip()} @ {wine}")

        failures += smoke_run(args.targets, opt_levels, wine)

    if failures:
        print(f"build_fixtures: {failures} failure(s)")
        return 1

    print("build_fixtures: all green")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
