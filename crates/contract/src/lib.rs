//! The cross-language contract.
//!
//! The desktop shell reads a CFG and a function's text through Tauri's
//! `invoke`; the TypeScript that receives them is **generated here**, from the
//! Rust types, and never written by hand. That is the workspace's one-way
//! rule: the contract is declared once, in Rust, and the `.ts` under
//! `bindings/` is a build artefact with a drift test behind it.
//!
//! `kotama-decomp` carries the `#[derive(TS)]` behind its `ts` feature and does
//! not depend on ts-rs unless this crate is in the graph — the analysis
//! pipeline keeps exporting facts, not serialisation derives.
//!
//! Numbers stay what they are: `u64` exports as `bigint`, because an address
//! does not fit in a JSON number and a tool that silently loses the top bits
//! is worse than one that makes the caller handle a `bigint`.

#![forbid(unsafe_code)]

pub use kotama_decomp::cfg::{ChainedFacts, UnwindFacts};
pub use kotama_decomp::{
    Block,
    Bounds,
    Edge,
    EdgeKind,
    EdgeVia,
    ExceptionFacts,
    FunctionCfg,
    FunctionText,
    Hole,
    // mutate: M4 (a re-export dropped)
    HoleReason,
    Insn,
    Table,
    Terminator,
    TerminatorKind,
};

#[cfg(test)]
mod tests;
