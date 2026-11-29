#!/usr/bin/env python3
"""Regenerate the LoongArch lifter's wide oracle from llvm itself.

Assembles 190-odd instructions with `llvm-mc`, reads them back with `llvm-objdump`, and
writes `bytes<TAB>text` — the same shape as the fixture reference, covering what one
sample cannot: negative branch offsets, every conditional branch, every operand order of
`jirl`, the register table's ends, signed long immediates. `tests/llvm_oracle.rs` holds
the lifter to this file. Needs llvm-19 (see AGENTS.md for where it is unpacked).

    python3 tools/loongarch_oracle.py --objdump /path/to/llvm-19/llvm-objdump
"""

import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent / "crates" / "lift-loongarch" / "tests" / "llvm-oracle.ref.txt"


def instructions() -> list[str]:
    out: list[str] = []
    for m in ["addi.w", "addi.d", "ld.w", "ld.d", "st.w", "st.d"]:
        for imm in [-2048, -3, -1, 0, 1, 7, 2047]:
            out.append(f"{m} $a0, $sp, {imm}")
    for imm in [0, 1, 7, 4095]:  # andi is unsigned
        out.append(f"andi $a0, $sp, {imm}")
    for m in ["pcalau12i", "pcaddu18i"]:
        for imm in [-524288, -1, 0, 1, 16, 524287]:
            out.append(f"{m} $a0, {imm}")
    for rd, rj, rk in [("$s8", "$t8", "$r21"), ("$fp", "$s0", "$zero"), ("$t0", "$a7", "$s7"), ("$zero", "$ra", "$tp")]:
        out += [f"add.w {rd}, {rj}, {rk}", f"or {rd}, {rj}, {rk}"]
    for m in ["beq", "bne", "blt", "bge", "bltu", "bgeu"]:
        for off in [-131072, -4096, -20, -4, 0, 4, 8, 48, 131068]:
            out.append(f"{m} $s0, $s2, {off}")
    for off in [-131072, -4, 8, 131068]:
        out += [f"b {off}", f"bl {off}"]
    for rd in ["$zero", "$ra", "$a0", "$t0"]:
        for rj in ["$ra", "$a0", "$sp", "$zero"]:
            for off in [-116, -4, 0, 4]:
                out.append(f"jirl {rd}, {rj}, {off}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--objdump", required=True, help="llvm-objdump that registers LoongArch")
    ap.add_argument("--mc", help="llvm-mc (defaults to llvm-objdump's sibling)")
    args = ap.parse_args()
    objdump = pathlib.Path(args.objdump).resolve()
    mc = pathlib.Path(args.mc) if args.mc else objdump.parent / "llvm-mc"  # the wrapper beside the objdump wrapper
    with tempfile.TemporaryDirectory() as tmp:
        obj = pathlib.Path(tmp) / "oracle.o"
        proc = subprocess.run([str(mc), "-triple=loongarch64", "-filetype=obj", "-o", str(obj)], input="\n".join(instructions()) + "\n", capture_output=True, text=True)
        errors = [l for l in proc.stderr.splitlines() if "error" in l]
        if errors:
            print("\n".join(errors[:4]))
            return 1
        listing = subprocess.run([str(objdump), "-d", str(obj)], capture_output=True, text=True).stdout
    lines: list[str] = []
    seen: set[str] = set()
    for line in listing.splitlines():
        m = re.match(r"^\s+[0-9a-f]+:\s+((?:[0-9a-f]{2} )+)\s*(\S.*)$", line)
        if not m:
            continue
        raw = m.group(1).replace(" ", "")
        text = re.sub(r"\s+", " ", m.group(2).split(" <")[0]).strip()
        mn, _, ops = text.partition(" ")
        text = mn + ("\t" + ops if ops else "")
        if raw in seen:
            continue
        seen.add(raw)
        lines.append(f"{raw}\t{text}")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"ok   {OUT.relative_to(HERE.parent)} ({len(lines)} instructions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
