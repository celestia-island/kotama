//! `kotama serve`: start the service surface - the MCP face over stdio, HTTP or
//! a local socket - on a registry that starts empty. A session is opened through
//! the face itself (`tools/call` `session_open`), never from the command line.
//!
//! The deployment parameters come from the family config file (`KOTAMA_CONFIG`)
//! for all transports: `registry.parse_cache.bytes` caps the parse cache the
//! registry starts with. A file that is there and wrong stops the command before
//! anything is served.
//!
//! `--stdio` (the default) reads one JSON-RPC request per line on stdin and
//! writes one reply per line on stdout until stdin ends. It binds no address, so
//! the bind policy is not used (the config file is read and validated either
//! way); stderr stays free for diagnostics.
//!
//! `--http <addr>` binds the address through the bind policy (`lan_only` unless
//! the family config file names more, #259): loopback and the private ranges
//! are accepted, anything public is refused before the socket is opened.
//!
//! `--socket <path>` binds plana's hardened local socket: a Unix-domain socket on
//! Unix and a named pipe on Windows, through the interprocess listener. It binds
//! no TCP address, so the bind policy is not asked. On Unix the path must not
//! already exist, the socket lands 0o600, and the parent directory must either be
//! yours at 0o700 or not exist (the bind creates it 0o700; an existing directory
//! wider than 0o700 is refused, not narrowed - serving directly from /tmp is
//! refused). Accepted connections must come from the same uid.
//!
//! The transports share the answers, not the plumbing: stdio runs the line loop
//! to `face::handle`, the local socket runs the same `handle` over plana's
//! transport, HTTP runs plana's router over `http::method_map`, and all route
//! `tools/list` / `tools/call` / the `kotama.*` methods (and the MCP handshake)
//! to the same functions. What a method answers does not depend on how the
//! request arrived.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use kotama_registry::Registry;
use kotama_server::{
    serve_http, serve_local, serve_stdio, service_config_from_config, BindPolicy, ServiceConfig,
};

pub const USAGE: &str = concat!(
    "  serve [--stdio] [--http <addr>] [--socket <path>]  Start the service surface (MCP over stdio, HTTP or a local socket).\n",
    "                           Default --stdio: JSON-RPC, one request per line until stdin\n",
    "                           ends. --http binds through the policy (lan_only unless the\n",
    "                           config names more). --socket binds plana's local socket.",
);

/// Run `serve`. The stdio transport returns when stdin ends; the HTTP and socket
/// ones serve until Ctrl-C, returning only on a failed start. HTTP's shutdown
/// drains in-flight requests; the socket stops accepting and does not join open
/// connections.
pub fn run(args: &[String]) -> ExitCode {
    let mut target = Target::Stdio;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--stdio" => target = Target::Stdio,
            "--http" => {
                let Some(next) = args.get(index + 1) else {
                    eprintln!("kotama: --http needs an address (host:port)");
                    return ExitCode::from(2);
                };
                match next.parse::<SocketAddr>() {
                    Ok(address) => target = Target::Http(address),
                    Err(_) => {
                        eprintln!("kotama: --http address `{next}` is not host:port");
                        return ExitCode::from(2);
                    }
                }
                index += 1;
            }
            "--socket" => {
                let Some(next) = args.get(index + 1) else {
                    eprintln!("kotama: --socket needs a path");
                    return ExitCode::from(2);
                };
                if next.is_empty() || next.starts_with('-') {
                    eprintln!("kotama: --socket needs a path");
                    return ExitCode::from(2);
                }
                target = Target::Socket(PathBuf::from(next));
                index += 1;
            }
            other => {
                eprintln!("kotama: unknown serve argument `{other}`\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }
    let config = match service_config_from_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("kotama: serve: configuration: {error}");
            return ExitCode::FAILURE;
        }
    };
    let registry = Arc::new(registry_from(&config));
    match target {
        Target::Stdio => match serve_stdio(&registry) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("kotama: serve --stdio: {error}");
                ExitCode::FAILURE
            }
        },
        Target::Http(address) => {
            let runtime = match multi_thread_runtime() {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("kotama: serve: {error}");
                    return ExitCode::FAILURE;
                }
            };
            runtime.block_on(serve_on_http(registry, address, &config.bind))
        }
        Target::Socket(path) => {
            let runtime = match multi_thread_runtime() {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("kotama: serve: {error}");
                    return ExitCode::FAILURE;
                }
            };
            runtime.block_on(serve_on_socket(registry, path))
        }
    }
}

/// Which transport the command line picked.
enum Target {
    Stdio,
    Http(SocketAddr),
    Socket(PathBuf),
}

fn multi_thread_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())
}

/// Serve HTTP until Ctrl-C; `shutdown` drains requests already in flight.
async fn serve_on_http(
    registry: Arc<Registry>,
    address: SocketAddr,
    policy: &BindPolicy,
) -> ExitCode {
    let server = match serve_http(registry, address, policy).await {
        Ok(server) => server,
        Err(error) => {
            eprintln!("kotama: serve --http {}: {error}", address);
            return ExitCode::FAILURE;
        }
    };
    eprintln!("kotama: serving MCP on http://{}", server.local_addr());
    wait_for_ctrl_c().await;
    server.shutdown().await;
    ExitCode::SUCCESS
}

/// Serve the local socket until Ctrl-C; `shutdown` stops the accept loop and open
/// connection tasks end when the runtime drops.
async fn serve_on_socket(registry: Arc<Registry>, path: PathBuf) -> ExitCode {
    let server = match serve_local(registry, &path).await {
        Ok(server) => server,
        Err(error) => {
            eprintln!("kotama: serve --socket {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    eprintln!("kotama: serving MCP on socket {}", server.path().display());
    wait_for_ctrl_c().await;
    server.shutdown().await;
    ExitCode::SUCCESS
}

/// Wait for Ctrl-C; if the handler cannot be installed, serve until killed. What
/// shutdown does to work in flight is the caller's: HTTP drains it, the local
/// socket stops accepting and leaves open connections to the runtime drop.
async fn wait_for_ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("kotama: serve: cannot listen for Ctrl-C; serving until killed");
        std::future::pending::<()>().await;
    }
}

/// The registry `serve` starts from: an empty one carrying the configured cap.
fn registry_from(config: &ServiceConfig) -> Registry {
    Registry::with_parse_cache_cap(config.parse_cache_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 配置里的上限必须真的到达 registry：`serve` 若退回 `Registry::new()`，这里
    /// 断言的值会是编译期默认而不是配置里的那个。
    #[test]
    fn the_configured_parse_cache_cap_reaches_the_registry() {
        let config = ServiceConfig {
            parse_cache_bytes: 1234,
            ..ServiceConfig::default()
        };
        assert_eq!(registry_from(&config).parse_cache_cap(), 1234);
    }
}
