//! The desktop shell.
//!
//! One Tauri command per thing the view needs, each a thin wrapper over the
//! CLI's library half so the shell and `kotama cfg` cannot drift: [`cfg`] calls
//! [`kotama_cli::cfg::cfg_document`] and returns the `kotama.cfg/1` document
//! as-is — the same DTOs the TypeScript bindings are generated from.
//!
//! Nothing here touches a live process. The shell reads files; sessions,
//! capability and audit belong to `kotama-registry` behind `kotama-server`,
//! and reach this crate only when that face exists.
//!
//! The argument logic lives in [`params`], free of Tauri, so it is tested
//! without a webview.
#![forbid(unsafe_code)]

pub mod params;

#[cfg(test)]
mod tests;

use kotama_cli::cfg::{cfg_document, PageRequest};
use kotama_contract::CfgJson;
use params::request_from;

/// Project one function's control-flow graph as a `kotama.cfg/1` document.
///
/// The frontend calls `invoke("cfg", { path, function?, cursor?, page_size? })`
/// — flat, not nested under `args`. Addresses are `0x` hex or decimal, the
/// CLI's spelling; absent fields take the CLI's defaults.
///
/// # Errors
/// Argument errors and every failure `kotama cfg` reports, as text — the
/// frontend has no Rust error type to match on, and the messages are the
/// CLI's.
pub fn cfg_for(args: &params::CfgArgs) -> Result<CfgJson, String> {
    let request: PageRequest = request_from(args).map_err(|err| err.to_string())?;
    cfg_document(&args.path, &request).map_err(|err| err.to_string())
}

/// The Tauri command: [`cfg_for`] behind `invoke("cfg", …)`.
///
/// Private on purpose: a `pub` command makes the macro re-export its wrapper
/// macro with a bare `pub use`, which in edition 2021 collides with the
/// `#[macro_export]` copy at the crate root (E0255). `generate_handler!` reaches
/// it fine without `pub`. The wire name stays `cfg`; the Rust name differs
/// because the macro derives identifiers from it and `cfg` collides.
#[tauri::command(rename = "cfg")]
fn cfg_command(
    path: String,
    function: Option<String>,
    cursor: Option<String>,
    page_size: Option<usize>,
) -> Result<CfgJson, String> {
    cfg_for(&params::CfgArgs {
        path,
        function,
        cursor,
        page_size,
    })
}

/// The one place the binary enters; kept in the lib so mobile entry points
/// can share it later.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![cfg_command])
        .run(tauri::generate_context!())
        .expect("tauri should start");
}
