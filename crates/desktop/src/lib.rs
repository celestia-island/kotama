//! The desktop shell.
//!
//! One Tauri command per thing the view needs, each a thin wrapper over
//! `kotama-cfg` so the shell and `kotama cfg` cannot drift: [`cfg_for`] calls
//! [`kotama_cfg::project`] and returns the `kotama.cfg/1` document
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
mod scan;
mod server;

#[cfg(test)]
mod tests;

use kotama_cfg::{load_module, project, PageRequest};
use kotama_contract::{CfgJson, FunctionsJson, HexJson, PseudoJson, ScanJson};
use params::request_from;

/// Project one function's control-flow graph as a `kotama.cfg/1` document.
///
/// The frontend calls `invoke("cfg", { path, function?, cursor?, page_size? })`
/// — flat, not nested under `args`, and **snake_case**: `rename_all` below pins
/// that, because Tauri's default is camelCase and a misspelled optional key is
/// silently `None` (the page size would quietly stay at the default). Addresses
/// are `0x` hex or decimal, the CLI's spelling; absent fields take the CLI's
/// defaults.
///
/// # Errors
/// Argument errors and every failure `kotama cfg` reports, as text — the
/// frontend has no Rust error type to match on, and the messages are the
/// CLI's.
pub fn cfg_for(args: &params::CfgArgs) -> Result<CfgJson, String> {
    // mutate: M8 (argument errors defaulted)
    let request: PageRequest = request_from(args).map_err(|err| err.to_string())?;
    // Load diagnostics (companion PDB notes) are dropped: the shell has no
    // stderr anyone reads, and the document is the contract.
    let (module, _diagnostics) = load_module(&args.path).map_err(|err| err.to_string())?;
    project(&module, &request).map_err(|err| err.to_string())
}

/// The Tauri command: [`cfg_for`] behind `invoke("cfg", …)`.
///
/// Private on purpose: a `pub` command makes the macro re-export its wrapper
/// macro with a bare `pub use`, which in edition 2021 collides with the
/// `#[macro_export]` copy at the crate root (E0255). `generate_handler!` reaches
/// it fine without `pub`. The wire name stays `cfg`; the Rust name differs
/// because the macro derives identifiers from it and `cfg` collides.
#[tauri::command(rename_all = "snake_case", rename = "cfg")]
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

/// Project the module's function table as a `kotama.functions/1` document.
///
/// The frontend calls `invoke("functions", { path })` — one flat argument, the
/// wire's own spelling. Load diagnostics (companion PDB notes) are dropped for
/// the same reason [`cfg_for`] drops them.
///
/// # Errors
/// An empty path, or every failure `kotama functions` reports, as text.
pub fn functions_for(args: &params::FunctionsArgs) -> Result<FunctionsJson, String> {
    let path = params::functions_path(args).map_err(|err| err.to_string())?;
    let (module, _diagnostics) = load_module(path).map_err(|err| err.to_string())?;
    Ok(kotama_cfg::functions(&module))
}

/// The Tauri command: [`functions_for`] behind `invoke("functions", …)`.
///
/// Private for the same reason as [`cfg_command`]; the wire name is `functions`.
#[tauri::command(rename_all = "snake_case", rename = "functions")]
fn functions_command(path: String) -> Result<FunctionsJson, String> {
    functions_for(&params::FunctionsArgs { path })
}

/// Project one function's pseudo-C as a `kotama.pseudo/1` document.
///
/// The frontend calls `invoke("pseudo", { path, function? })` — the same flat
/// spelling as `cfg`. Load diagnostics are dropped for the same reason.
///
/// # Errors
/// Argument errors, load failures, and the shared `CfgError` text (`no function
/// at …`), as text.
pub fn pseudo_for(args: &params::PseudoArgs) -> Result<PseudoJson, String> {
    let (path, function) = params::pseudo_request(args).map_err(|err| err.to_string())?;
    let (module, _diagnostics) = load_module(path).map_err(|err| err.to_string())?;
    kotama_cfg::pseudo(&module, function).map_err(|err| err.to_string())
}

/// The Tauri command: [`pseudo_for`] behind `invoke("pseudo", …)`.
///
/// Private for the same reason as [`cfg_command`]; the wire name is `pseudo`.
#[tauri::command(rename_all = "snake_case", rename = "pseudo")]
fn pseudo_command(path: String, function: Option<String>) -> Result<PseudoJson, String> {
    pseudo_for(&params::PseudoArgs { path, function })
}

/// Project a window of the image as a `kotama.hex/1` document.
///
/// The frontend calls `invoke("hex", { path, rva, len? })` — the same flat
/// spelling as the other commands. Load diagnostics are dropped.
///
/// # Errors
/// Argument errors, load failures, and the projection's own `HexError`
/// (`len wants …`), as text.
pub fn hex_for(args: &params::HexArgs) -> Result<HexJson, String> {
    let (path, rva, len) = params::hex_request(args).map_err(|err| err.to_string())?;
    let (module, _diagnostics) = load_module(path).map_err(|err| err.to_string())?;
    kotama_cfg::hex_window(&module, rva, len).map_err(|err| err.to_string())
}

/// The Tauri command: [`hex_for`] behind `invoke("hex", …)`.
///
/// Private for the same reason as [`cfg_command`]; the wire name is `hex`.
#[tauri::command(rename_all = "snake_case", rename = "hex")]
fn hex_command(path: String, rva: Option<String>, len: Option<usize>) -> Result<HexJson, String> {
    hex_for(&params::HexArgs { path, rva, len })
}

/// The server link's health check: drives `invoke("server_health")` and
/// starts the child on first use.
///
/// Private for the same reason as [`cfg_command`]; the wire name is `server_health`.
#[tauri::command(rename_all = "snake_case", rename = "server_health")]
async fn server_health_command(
    state: tauri::State<'_, server::ServerHost>,
) -> Result<serde_json::Value, String> {
    let host = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || host.health())
        .await
        .map_err(|error| format!("server health task: {error}"))?
}

/// Start a scan on one target pid through the server child.
///
/// The frontend calls `invoke("scan_start", { pid, kind, value })`; both
/// scans and the session open run in the blocking pool. Private like the
/// other commands; the wire name keeps snake_case.
#[tauri::command(rename_all = "snake_case", rename = "scan_start")]
async fn scan_start_command(
    state: tauri::State<'_, server::ServerHost>,
    pid: String,
    kind: String,
    value: String,
) -> Result<ScanJson, String> {
    let request = params::scan_start_request(&params::ScanStartArgs { pid, kind, value })
        .map_err(|error| error.to_string())?;
    let host = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || scan::start(&host, &request))
        .await
        .map_err(|error| format!("scan start task: {error}"))?
}

/// Narrow an existing scan through the server child.
///
/// The frontend calls `invoke("scan_next", { scan_id, kind, times? })`.
#[tauri::command(rename_all = "snake_case", rename = "scan_next")]
async fn scan_next_command(
    state: tauri::State<'_, server::ServerHost>,
    scan_id: String,
    kind: String,
    times: Option<u32>,
) -> Result<ScanJson, String> {
    let request = params::scan_next_request(&params::ScanNextArgs {
        scan_id,
        kind,
        times,
    })
    .map_err(|error| error.to_string())?;
    let host = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || scan::next(&host, &request))
        .await
        .map_err(|error| format!("scan next task: {error}"))?
}

/// Register the commands on any builder. `run` hands it the real runtime's
/// default builder; the tests hand it Tauri's `mock_builder` and drive
/// `invoke` through the same handler — so the registration line itself is
/// under test, not only the functions behind it.
fn register<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    // mutate: M6 (no command registered)
    builder
        .manage(server::ServerHost::default())
        .invoke_handler(tauri::generate_handler![
            cfg_command,
            functions_command,
            pseudo_command,
            hex_command,
            server_health_command,
            scan_start_command,
            scan_next_command
        ])
}

/// The one place the binary enters; kept in the lib so mobile entry points
/// can share it later.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    register(tauri::Builder::default())
        .run(tauri::generate_context!())
        .expect("tauri should start");
}
