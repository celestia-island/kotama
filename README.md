<p align="center"><img src="https://raw.githubusercontent.com/celestia-island/celestia-island.github.io/main/res/logos/kotama.webp" alt="Kotama" width="180"/></p>

<h1 align="center">Kotama</h1>

<div align="center">
<strong>Reverse-engineering toolkit: dissect binaries into readable C, then read, scan and freeze live sessions — packaged into per-platform injection libraries</strong>
</div>

<br />

<div align="center">

[![CI](https://img.shields.io/github/actions/workflow/status/celestia-island/kotama/ci.yml?label=CI)](https://github.com/celestia-island/kotama/actions/workflows/ci.yml)
[![depspec](https://img.shields.io/github/actions/workflow/status/celestia-island/kotama/depspec-lint.yml?label=depspec)](https://github.com/celestia-island/kotama/actions/workflows/depspec-lint.yml)
[![License: SySL 1.0](https://img.shields.io/badge/license-SySL%201.0-blue)](LICENSE)

</div>

<br />

<div align="center">

**English** · [简体中文](docs/zh-Hans/README.md) · [繁體中文](docs/zh-Hant/README.md) · [日本語](docs/ja/README.md) · [한국어](docs/ko/README.md) · [Español](docs/es/README.md) · [Français](docs/fr/README.md) · [Русский](docs/ru/README.md) · [العربية](docs/ar/README.md)

</div>

A reverse-engineering toolkit: load an ELF or PE file, discover its functions and decompile
them to readable pseudo-C, then read, scan and freeze live sessions through per-platform
injection libraries. Both a CLI and a library — and a view inside shittim-chest / hikari.

## Capability map

| Area | Content | Stage |
| --- | --- | --- |
| Static | load → function discovery → basic-block decompilation → SEH/RTTI/PDB evidence and Ghidra differential ✅ / type inference · structs | P0 ✅ / P1 |
| Dynamic | Windows injection (named pipe / TCP) → memory / stack snapshots → scan / freeze ✅; hook / trace and Linux injection matrix pending | P2–P4 |
| Packaging | per-platform agent + manifest lanes for GNU x64/x86 and MSVC ✅; lossless PE export facts + buildable forwarding mirrors ✅; selected export overrides and entry logging ✅ (alias groups refused); `hooks.toml` hook ABI pending | P4 |
| Surface | services (REST / WS / MCP) + hikari web UI + evernight remote nodes | P5–P6 |

Two foundations, everything else stands on them:

1. **One address-space abstraction.** File images, live processes and memory snapshots
   implement the same `AddressSpace`; function discovery and decompilation run one pipeline
   against all three.
1. **Content-addressed function identity.** `kotama://<module-fingerprint>/<rva>` stays stable
   across ASLR, restarts and machines — so annotations and conclusions can travel between nodes.

## Quick start

```bash
just gate                                  # fmt + clippy + test + deny
cargo run -p kotama-cli -- --version       # version + payload ABI version
cargo run -p kotama-cli -- analyze <file>  # function table as JSON (with evidence)
cargo run -p kotama-cli -- analyze <file> --decompile --limit 8   # plus pseudo-C
cargo run -p kotama-cli -- analyze <file> --rtti                # MSVC RTTI/vtable facts
cargo run -p kotama-cli -- cfg <file> --function <rva>          # control-flow graph as kotama.cfg/1 JSON (docs/kotama.cfg.md)
cargo run -p kotama-cli -- analyze <file> --extract-resource 12 --resource-output manifest.xml  # raw PE resource payload
cargo run -p kotama-cli -- live inject --payload dist/x86_64-pc-windows-gnu/kotama_agent.dll -- <target>  # Windows: launch + inject + handshake
cargo run -p kotama-cli -- live inject --payload dist/x86_64-pc-windows-gnu/kotama_agent.dll --pid <pid>       # Windows: attach to a running target
cargo run -p kotama-cli -- live inject --payload my_hook.dll --pid <pid> --load-only                # Windows: load a self-initializing DLL without the agent protocol
cargo run -p kotama-cli -- proxy inspect <dll>                                                      # complete PE export facts (aliases, ordinals, forwarders)
cargo run -p kotama-cli -- proxy generate <dll> --output out --build                                # buildable forwarding mirror + manifest
cargo run -p kotama-cli -- proxy generate <dll> --output out --override <name> --hooks hooks.c --build  # selected local overrides; every other export still forwards
cargo run -p kotama-cli -- proxy generate <dll> --output out --log-regex '^MessageBox' --log-exclude-regex 'Timeout' --build  # entry logging with a regex allow/deny list
cargo run -p kotama-cli --features resource-swf,resource-vbs,resource-dos-com,resource-dds,resource-tga -- resource identify <file>   # SWF / VBS / DOS COM / DDS / TGA
cargo run -p kotama-cli --features resource-swf,resource-vbs,resource-dos-com,resource-dds,resource-tga -- resource info <file>       # format metadata as JSON
cargo run -p kotama-cli --features resource-dds,resource-tga -- resource dds <surface.dds>                                 # DDS header
cargo run -p kotama-cli --features resource-dds,resource-tga -- resource tga <image.tga>                                   # TGA header
cargo run -p kotama-cli -- resource strings <file> --min-len 8 --limit 20                                                  # printable runs
cargo run -p kotama-cli --features resource-swf,resource-vbs,resource-dos-com -- resource extract <file> --output out.bin # decompressed body
cargo test -p kotama-overlay                # platform-neutral hover-toolbar model
just bench-windows                          # native Windows bench (add --oracle for Ghidra)
KOTAMA_IDA=/path/to/idat.exe just bench-windows --oracle --ida   # optional IDA cross-check
python3 tools/build_fixtures.py --run --host-samples   # fixture matrix + run smoke
```

Mirror backing modes: the default `--backing <stem>_original.dll` expects the caller to rename or
copy the original to that name (drop-in replacement). For a DLL that cannot load under a new name
(KnownDLLs such as `user32.dll`), pass `--backing user32.dll` instead and load the generated
`mirror.dll` explicitly under its own name — the mirror then forwards to the real system module.

Selected overrides need `--hooks <file.c>`; the generated manifest lists the exact
`KOTAMA_OVERRIDE_<ordinal>` symbol for every overridden export group, records
`action: override|log|forward` per export, and hashes the hooks source. No function ABI is
guessed: the hooks file must declare the correct signature.

An export name that is also a module-definition directive (`DATA`, `VERSION`, `NAME`, …) is quoted
in the generated `.def`, because lld otherwise reads it as a directive and stops at
`unknown directive: DATA`; a name that differs only in case needs no quoting. An input that gives
one ordinal more than one name is refused, naming the ordinal and its names: a `.def` cannot state
more than one name on one ordinal, and dropping the ordinal only moves the alias to its own (lld
exits 0 and the mirror is no longer the plan's).

Selected entry logging (`--log-all`, `--log`, `--log-ordinal`, `--log-regex`, narrowed by
`--log-exclude*`) generates `KOTAMA_LOG_STUB_<ordinal>` assembly: general registers, flags and
XMM0–5 are saved, an ordinal/thread/tick record is published to a fixed 1024-entry ring, then the
original body is tail-jumped. The ring is drained by a worker thread to `KOTAMA_PROXY_LOG` (or
`kotama-proxy.log`); the callback itself allocates, locks and performs no I/O. Logging is
best-effort and may drop records under a full ring; it records entry ordinals only, never guessed
argument values.

Overrides and logs may share one mirror when their ordinals are disjoint: selected exports are
overridden, other selected exports are logged, and the rest forward. An ordinal selected for both
is rejected, so the manifest never has two actions on one export.

`kotama-overlay` is the shared, I/O-free model behind the Tauri 2 and egui shells in
`ui/` (separate workspace; Hikari Vue frontend + egui shell, both consume the same action JSON):
hover expand/collapse, row hit testing, shortcut normalization, deterministic frame snapshots,
and a capability gate that denies write actions until the host explicitly grants them. It holds no
platform handles and executes no actions; game-specific ids and effects stay in the host.

Resource parsers are opt-in and **vendor-neutral only**: SWF (`resource-swf`, pure-Rust zlib; ZWS/LZMA is recognized
but not extracted), VBScript text (`resource-vbs`; strict UTF-8/UTF-16 decoding, no execution), DDS (`resource-dds`),
TGA (`resource-tga`) and DOS COM (`resource-dos-com`; verbatim bytes, load/entry `0x100`). The library is I/O-free and
deterministic; the CLI owns file access, refuses to overwrite outputs, and caps extraction at 256 MiB by default.

Parsers tied to a particular engine or studio (APT, BIG, W3D, CSF, asset tables, import tables, VP6, FESL) live in
`examples/engine-formats` as a **non-published study crate** with its own `engine-formats-cli` binary. They are
deliberately kept out of the published toolkit so nobody reads the toolkit as targeting any specific product:

    cargo run -p kotama-engine-formats --all-features --bin engine-formats-cli -- resource identify <file>

Fixture matrix: `x86_64-linux-gnu / x86-linux-gnu / x86_64-windows-gnu / x86-windows-gnu`
× `-O2/-O0`, plus native `x86_64-windows-msvc / x86-windows-msvc` with `/Zi` PDBs.
ELF runs natively; PE runs under wine on Linux (`KOTAMA_WINE`) or natively on Windows.
See the repository AGENTS for local runtime dependencies.

## Status

**The P0 static pipeline is working** (first commit 2026-11-23, single `master` trunk).
`kotama analyze <file>` loads an ELF/PE file → discovers functions → decompiles them to
basic-block-level pseudo-C.

**The native Windows lanes are implemented** (2026-11-23, Win10 Pro x64): native host
attach/scan/write/freeze, LoadLibrary injection over named pipes or loopback TCP, PE
exception/unwind and MSVC RTTI recovery, RSDS-authenticated PDBs cross-checked with dbghelp,
and GNU/MSVC fixture plus packaging lanes. Run `just bench-windows` on Windows (append
`--oracle` for the real Ghidra differential, `--ida` plus `KOTAMA_IDA` for the IDA one).

Remaining for this phase: a persistent Windows CI runner (not registered yet) and the
GUI/service surface (P5–P6). Tasks are tracked in PR #1.

Proven scope:

| Dimension | State |
| --- | --- |
| Containers | ELF32 / ELF64 / PE32 / PE64 (x86 and x64) |
| Function discovery | Five evidence channels (symtab / dynsym / PE exception directory or `.pdata` / entry / direct call targets), each row carries provenance |
| PE metadata | Exception directory + `.xdata` unwind/handler/chain facts, MSVC vtable/RTTI classes and inheritance offsets, RSDS-authenticated companion PDBs, resource directory leaves (type/name/id/language/code page/RVA/size), RT_VERSION fixed file/product version + StringFileInfo |
| Live Windows | Toolhelp modules, native memory scan/freeze, LoadLibrary injection over named pipes or loopback TCP, thread stacks walked with StackWalk64 + dbghelp |
| Boundaries | Exact boundaries first (symbol lengths, exception directory, PDB); inferred boundaries refined by linear sweep — shared tail blocks no longer truncate real functions |
| Decompilation | Basic blocks + address-anchor comments; **jump tables of dense switches are recovered** (10/10 branches on the ELF64 fixture matrix, 100% confidence) |
| Determinism | Same input, byte-identical output on every run (the precondition for diffing and knowledge reuse) |
| Verified on | the full fixture matrix plus stripped system binaries such as `/bin/true` and `/bin/ls` |

Known limits: type inference and struct recovery are still P1; PDB-less PE boundaries rely on
the exception directory plus call targets; the generic vtable scan stays narrower than MSVC
RTTI; Windows injection is x64-to-x64; `--pid` attach is same-user, expects no non-empty
`KOTAMA_PAYLOAD_*` in the target, and resolves the main `.exe` by path; the forwarding mirror
preserves exports, ordinals and original forwarders and can override or log selected export
groups, but an input that gives one ordinal more than one name is refused rather than mirrored
(a `.def` cannot express it); the GUI/service surface is not started.

Design decisions and process records live in pull-request descriptions (design documents do
not enter the source tree).

## Boundaries

Use it only on authorized targets: your own software, your own devices, or research samples
you have been explicitly granted. This repository does **not** do evasion, anti-detection,
persistence, credential theft or anti-cheat bypass. Memory writes and freezing are off by
default and require an explicit capability grant — read-only analysis is the default posture.

## Contributing

High merge bar; focused contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
For security issues do **not** open public issues — see [SECURITY.md](SECURITY.md).

## The name

The name comes from **Kotama** (音瀬コタマ) of the Veritas club at Millennium Science School in
*Blue Archive* — the club's communications and intelligence specialist, an expert listener.
For this repository it reads as: *see the program clearly, and record what it says.*

## License

[SySL 1.0](LICENSE).
