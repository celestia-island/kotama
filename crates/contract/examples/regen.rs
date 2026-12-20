//! Regenerates `bindings/` from the Rust types.
//!
//! Run with `cargo run -p kotama-contract --example regen`. The drift test
//! compares the tree against a fresh export; this writes the fresh one in.

use kotama_contract::{FunctionCfg, FunctionText};
use ts_rs::TS;

fn main() {
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("bindings");
    std::fs::create_dir_all(&out).expect("mkdir bindings");
    let cfg = ts_rs::Config::default().with_out_dir(out.clone());
    // FunctionCfg pulls its whole closure; FunctionText stands alone.
    FunctionCfg::export_all(&cfg).expect("export the CFG closure");
    FunctionText::export(&cfg).expect("export FunctionText");
    println!("wrote {}", out.display());
}
