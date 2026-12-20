//! The command-line surface's library half.
//!
//! The `kotama` binary owns argument parsing and exit codes; what it *does*
//! with a module lives here so that the desktop shell can do the same thing
//! over Tauri's `invoke` without re-implementing it. [`cfg::document`] is the
//! `kotama.cfg/1` projection the CLI prints and the shell returns.
#![forbid(unsafe_code)]

pub mod cfg;

use kotama_image::LoadedModule;
use std::path::Path;

fn companion_pdb(path: &str) -> Option<std::path::PathBuf> {
    let base = Path::new(path);
    [
        base.with_extension("pdb"),
        std::path::PathBuf::from(format!("{path}.pdb")),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

/// 装载一个二进制（含伴生 PDB 的自动发现；PDB 只提升证据，没有也不失败）。
///
/// 伴生 PDB 的发现会往 stderr 打一行诊断——这是 CLI 的既有行为，桌面壳复用同一函数
/// 时同样会出现；它不是契约的一部分。
pub fn load_module(path: &str) -> Result<LoadedModule, String> {
    let data = std::fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
    let mut module = LoadedModule::parse(&data).map_err(|err| format!("{path}: {err}"))?;
    if let Some(pdb) = companion_pdb(path) {
        match module.load_pdb(&pdb) {
            Ok(added) => eprintln!("# pdb: {} (+{added} procedures)", pdb.display()),
            Err(err) => eprintln!("# pdb: {pdb:?} ignored: {err}"),
        }
    }
    Ok(module)
}
