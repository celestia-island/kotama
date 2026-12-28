//! `kotama serve`: start the service surface - the MCP face over stdio or
//! HTTP - on a registry that starts empty. A session is opened through the
//! face itself (`tools/call` `session_open`), never from the command line.
//!
//! The deployment parameters come from the family config file (`KOTAMA_CONFIG`)
//! for both transports: `registry.parse_cache.bytes` caps the parse cache the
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
//! The two transports share the answers, not the plumbing: stdio runs the line
//! loop to `face::handle`, HTTP runs plana's router over `http::method_map`, and
//! both route `tools/list` / `tools/call` / the `kotama.*` methods to the same
//! functions. What a method answers does not depend on how the request arrived. What neither face takes today is the MCP handshake's own
//! methods - `initialize`, `notifications/initialized`, `ping` - which are
//! answered `-32601` on both; a stock MCP client sends `initialize` first, so
//! wiring that handshake is the next slice, not a property of either transport.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use kotama_registry::Registry;
use kotama_server::{serve_http, serve_stdio, service_config_from_config, ServiceConfig};

pub const USAGE: &str = concat!(
    "  serve [--stdio] [--http <addr>]  Start the service surface (MCP over stdio or HTTP).\n",
    "                           Default --stdio: JSON-RPC, one request per line until stdin\n",
    "                           ends. --http binds through the policy (lan_only unless the\n",
    "                           config names more).",
);

/// Run `serve`. The stdio transport returns when stdin ends; the HTTP one serves
/// until Ctrl-C and then shuts down gracefully, returning only on a failed start.
pub fn run(args: &[String]) -> ExitCode {
    let mut stdio = true;
    let mut http: Option<SocketAddr> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--stdio" => stdio = true,
            "--http" => {
                let Some(next) = args.get(index + 1) else {
                    eprintln!("kotama: --http needs an address (host:port)");
                    return ExitCode::from(2);
                };
                match next.parse::<SocketAddr>() {
                    Ok(address) => http = Some(address),
                    Err(_) => {
                        eprintln!("kotama: --http address `{next}` is not host:port");
                        return ExitCode::from(2);
                    }
                }
                index += 1;
                stdio = false;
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
    if stdio {
        return match serve_stdio(&registry) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("kotama: serve --stdio: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let Some(address) = http else {
        eprintln!("kotama: serve needs --stdio or --http <addr>");
        return ExitCode::from(2);
    };
    let policy = config.bind;
    // A multi-thread runtime, belt and braces with the face's own offload: the
    // handlers run on the blocking pool (`http.rs`'s `blocking`), so a slow
    // call - an `xref_query` over a large image is 80 s - never holds a runtime
    // worker; should one ever run inline again, the workers keep the stall to
    // one of them instead of the whole runtime, as a current-thread one would.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("kotama: serve: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let server = match serve_http(registry, address, &policy).await {
            Ok(server) => server,
            Err(error) => {
                eprintln!("kotama: serve --http {}: {error}", address);
                return ExitCode::FAILURE;
            }
        };
        eprintln!("kotama: serving MCP on http://{}", server.local_addr());
        // Serve until the process is interrupted; then stop accepting and let
        // the requests in flight finish. A signal that is not Ctrl-C (a kill)
        // ends the process without reaching the graceful path, which is right:
        // there is nothing the face owes a caller at that point.
        if tokio::signal::ctrl_c().await.is_err() {
            eprintln!("kotama: serve: cannot listen for Ctrl-C; serving until killed");
            std::future::pending::<()>().await;
        }
        server.shutdown().await;
        ExitCode::SUCCESS
    })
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
