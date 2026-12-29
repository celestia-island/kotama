//! `kotama-server`: the server child the desktop shell spawns.
//!
//! The shell passes `--socket <path>`; the face is the local JSON-RPC socket on a
//! registry that starts empty, exactly what `kotama serve --socket` binds. Deployment
//! parameters come from the family config file (`KOTAMA_CONFIG`) through the same
//! [`service_config_from_config`] the CLI uses. The command is kept to one transport
//! because that is what the shell consumes; stdio and HTTP stay on `kotama serve`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use kotama_registry::Registry;
use kotama_server::{serve_local, service_config_from_config};

const USAGE: &str = "  kotama-server --socket <path>  Serve the local JSON-RPC socket.";

fn main() -> ExitCode {
    run(std::env::args().skip(1).collect())
}

/// One parsed command line.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Serve(PathBuf),
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut socket: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--socket" => {
                let Some(next) = args.get(index + 1) else {
                    return Err(format!("--socket needs a path\n{USAGE}"));
                };
                if next.is_empty() || next.starts_with('-') {
                    return Err(format!("--socket needs a path\n{USAGE}"));
                }
                if socket.is_some() {
                    return Err(format!("--socket given twice\n{USAGE}"));
                }
                socket = Some(PathBuf::from(next));
                index += 1;
            }
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
        index += 1;
    }
    socket
        .map(Command::Serve)
        .ok_or_else(|| format!("--socket <path> is required\n{USAGE}"))
}

fn run(args: Vec<String>) -> ExitCode {
    let command = match parse_args(&args) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("kotama-server: {message}");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Serve(path) => serve_socket(&path),
    }
}

fn serve_socket(path: &Path) -> ExitCode {
    let config = match service_config_from_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("kotama-server: configuration: {error}");
            return ExitCode::FAILURE;
        }
    };
    let registry = Arc::new(Registry::with_parse_cache_cap(config.parse_cache_bytes));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("kotama-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(serve_until_shutdown(registry, path))
}

async fn serve_until_shutdown(registry: Arc<Registry>, path: &Path) -> ExitCode {
    let server = match serve_local(registry, path).await {
        Ok(server) => server,
        Err(error) => {
            eprintln!("kotama-server: socket {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "kotama-server: serving on socket {}",
        server.path().display()
    );
    wait_for_ctrl_c().await;
    let bound = server.path().to_path_buf();
    server.shutdown().await;
    // The shell removes the path on Drop too; a graceful stop leaves nothing behind.
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&bound);
    }
    #[cfg(not(unix))]
    let _ = &bound;
    ExitCode::SUCCESS
}

async fn wait_for_ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("kotama-server: cannot listen for Ctrl-C; serving until killed");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_path_is_the_one_flag() {
        let args = vec!["--socket".to_string(), "/tmp/k.sock".to_string()];
        assert_eq!(
            parse_args(&args),
            Ok(Command::Serve(PathBuf::from("/tmp/k.sock")))
        );
    }

    #[test]
    fn a_missing_socket_is_refused() {
        assert!(parse_args(&[])
            .unwrap_err()
            .contains("--socket <path> is required"));
    }

    #[test]
    fn a_flag_without_a_path_is_refused() {
        let args = vec!["--socket".to_string()];
        assert!(parse_args(&args)
            .unwrap_err()
            .contains("--socket needs a path"));
        let args = vec!["--socket".to_string(), "--http".to_string()];
        assert!(parse_args(&args)
            .unwrap_err()
            .contains("--socket needs a path"));
    }

    #[test]
    fn a_second_socket_flag_is_refused() {
        let args = vec![
            "--socket".to_string(),
            "/tmp/a.sock".to_string(),
            "--socket".to_string(),
            "/tmp/b.sock".to_string(),
        ];
        assert!(parse_args(&args)
            .unwrap_err()
            .contains("--socket given twice"));
    }

    #[test]
    fn help_and_unknown_arguments() {
        assert_eq!(parse_args(&["--help".to_string()]), Ok(Command::Help));
        assert!(parse_args(&["--bogus".to_string()])
            .unwrap_err()
            .contains("unknown argument"));
    }
}
