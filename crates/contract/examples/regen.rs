//! Regenerates `bindings/` from the `kotama.cfg/1`, `kotama.functions/1` and
//! `kotama.pseudo/1` DTOs.
//!
//! Run with `cargo run -p kotama-contract --example regen`. The drift test
//! compares the committed tree against a fresh export through the same
//! [`kotama_contract::export_bindings`].

fn main() {
    let out = kotama_contract::default_out_dir();
    kotama_contract::export_bindings(&out).expect("export the contract bindings");
    println!("wrote {}", out.display());
}
