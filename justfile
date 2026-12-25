set shell := ["bash", "-c"]
set windows-shell := ["pwsh", "-NoProfile", "-Command"]

_default:
    @just --list

# Type-check all targets.
check:
    cargo check --workspace --all-targets

# Lint with clippy (deny warnings).
lint:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p kotama-resource --all-targets --all-features -- -D warnings
    cargo clippy -p kotama-cli --all-targets --all-features -- -D warnings
    cargo clippy -p kotama-engine-formats --all-targets --all-features -- -D warnings

# Run all tests.
# A missing fixture fails the tests that read one instead of skipping them: the
# LoongArch lifter's reference check is one, and a bare `just gate` that skipped it
# would pass on a clean checkout with the crate's reason for existing unrun.
#
# The variable is set with just's `export`, not a `VAR=1 cmd` prefix: that prefix
# is POSIX shell syntax, and under the windows shell it becomes a command name.
# `export` emits the right form for either shell.
export KOTAMA_REQUIRE_FIXTURES := "1"

test:
    cargo test --workspace
    cargo test -p kotama-resource --all-features
    cargo test -p kotama-cli --all-features
    cargo test -p kotama-engine-formats --all-features

# Format check.
fmt:
    cargo fmt --all -- --check
# Genericity: no product, series, studio or engine-generation names outside
# examples/engine-formats. The mechanical half of the AGENTS.md rule.
genericity:
    python tools/genericity_scan.py
    python tools/genericity_selftest.py
    python tools/mutate_selftest.py

# Dependency licences: permissive only, no AGPL/GPL/LGPL in the tree.
licenses:
    cargo deny check licenses bans sources

# Mutation: replay a spec of one-token mutations the tests are required to
# catch. A surviving mutant that is not a documented equivalence is a hole in
# the tests. Not part of `gate` — it edits source files while it runs, so it
# must not overlap a build.
mutate-selftest:
    python tools/mutate_selftest.py

mutate *specs:
    python tools/mutate.py {{specs}}

# Survey: which Rust-ecosystem script engines expose a C ABI a hook plan can
# address. Reads crates.io and the local registry; needs the network once per
# crate. The table is the research record — re-run to refresh it.
# Fixture reproducibility: build every lane twice, hash between. Not in `gate`
# (minutes, and the fixture directory is shared across worktrees). Run it when a
# lane changes.
fixture-repro:
    python tools/fixture_reproducibility.py

# Skip audit: which tests skipped under the gate env, and whether each skip is an
# accounted exception. Run after \`gate\`; fails on an unaccounted skip.
# Hook-body lint: a declarative table of hook bodies and the calls each must not
# make. A new hook body is a row, not a new test. In gate.
hook-body-lint:
    python tools/hook_body_lint.py

# Fixture builder self-test: the unpack guard must unpack a release and refuse a path
# outside the destination and anything that is not a plain file or directory. In gate,
# on every Python the hosts have; the build itself only feeds it trusted tarballs.
fixture-selftest:
    python tools/build_fixtures.py --selftest

skip-audit:
    python tools/skip_audit.py

# Skip-audit self-test: the allow-list must admit the skips it names and refuse
# everything near them — a fixture or a toolchain "not on this machine" is not a
# Windows system library — and the audit must refuse a run that is not green:
# a red exit status, a `FAILED` summary under a zero status, a dead lane's
# `error: <lane> failed`, a split summary, or no test at all.
# In gate; the audit itself runs after it.
skip-audit-selftest:
    python tools/skip_audit.py --selftest

# Zero-drift gate's own baseline-resolution logic (it has regressed repeatedly).
zerodrift-selftest:
    python tools/zerodrift.py --selftest

# Refresh dist/ from current source: both C agents and the Rust payload. Nothing else
# does; the bench refuses a dist/ the source has moved past and names this recipe, so
# run it before the live e2e or the bench will not start.
dist-refresh:
    python tools/dist_refresh.py

# The bench's staleness rule, on a temporary tree: it must accept a fresh artefact,
# call a source-newer one stale, report a missing one as missing, leave an undeclared
# one alone, and refuse the run naming `dist-refresh`. Runs on any host; in gate.
bench-selftest:
    python tools/windows_bench.py --selftest

engine-survey:
    python tools/engine_survey.py
    python tools/engine_survey_selftest.py
# One-shot gate.
gate: fmt lint genericity hook-body-lint fixture-selftest skip-audit-selftest bench-selftest zerodrift-selftest test licenses

# Build the optional desktop shells (Tauri frontend must be built first).
ui-build:
    cargo build --manifest-path ui/Cargo.toml --workspace

# Check the optional desktop shells (format, clippy, tests).
# A tracked dist/.gitkeep lets Tauri codegen resolve frontendDist on a clean
# checkout; ui-build still refuses to package that placeholder.
ui-check:
    cargo fmt --all --manifest-path ui/Cargo.toml -- --check
    cargo clippy --manifest-path ui/Cargo.toml --workspace --all-targets -- -D warnings
    cargo test --manifest-path ui/Cargo.toml --workspace

# The desktop shell's Vue + hikari view (crates/desktop/ui): install from the
# committed lockfile, typecheck against the generated bindings, unit-test the
# pure helpers, build into the gitignored ui-dist/. Not part of `gate`: the
# cargo gate must stay runnable on a clean checkout without pnpm, and the
# committed crates/desktop/dist/ placeholder is what keeps it that way.
# `COREPACK_HOME` is set with `export` above for the same reason as
# `KOTAMA_REQUIRE_FIXTURES`: a `VAR=value cmd` prefix is POSIX-only.
export COREPACK_HOME := "/mnt/work/corepack"
desktop-ui:
    corepack pnpm@11.18.0 --config.verify-deps-before-run=false --dir crates/desktop/ui install --frozen-lockfile
    corepack pnpm@11.18.0 --config.verify-deps-before-run=false --dir crates/desktop/ui typecheck
    corepack pnpm@11.18.0 --config.verify-deps-before-run=false --dir crates/desktop/ui test
    corepack pnpm@11.18.0 --config.verify-deps-before-run=false --dir crates/desktop/ui build

# Native Windows bench: fixtures, gate, pack/load and live e2e.
bench-windows *args:
    python tools/windows_bench.py {{args}}

# Cross-check the PDB lane against the system dbghelp oracle.
pdb-crosscheck:
    python tools/pdb_crosscheck.py

# Cross-check function discovery against an IDA headless oracle.
ida-crosscheck:
    python tools/ida_crosscheck.py

# Run the real Ghidra differential on a PDB-less fixture.
ghidra-crosscheck:
    python tools/ghidra_crosscheck.py