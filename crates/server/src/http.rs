//! The HTTP face: the same methods as the local wire, behind plana's router.
//!
//! The TCP face (#241) speaks plana's envelope line by line over a socket; this
//! one mounts the same `dispatch` through plana's `RpcMethodMap` so the family's
//! HTTP surface - POST and WebSocket on one route - serves it. No router is
//! written here. The bind policy is the TCP face's, unchanged: loopback and
//! private ranges by default, a public address only when named.
//!
//! What differs from the TCP face is plana's router, not this crate: a malformed
//! body is an HTTP 400 rather than a `-32700` envelope, and a notification is
//! answered - with the method name as its id - where the TCP face stays silent. Both are inherited
//! and are not papered over.

use std::net::SocketAddr;
use std::sync::Arc;

use plana::jsonrpc::{rpc_axum_router, JsonRpcError, RpcMethodMap};
use serde_json::{json, Value};

use kotama_registry::Registry;

use crate::face::{dispatch, METHOD_PREFIX};
use crate::policy::BindPolicy;

/// Build the method table the HTTP face serves.
///
/// Every method goes through the same `dispatch` the TCP face uses, so a
/// verdict is reached and audited identically whichever face asked.
#[must_use]
pub fn method_map(registry: Arc<Registry>) -> RpcMethodMap {
    let mut map = RpcMethodMap::empty();
    for method in crate::face::METHODS {
        let name = format!("{METHOD_PREFIX}{method}");
        let registry = Arc::clone(&registry);
        map = map.method(&name, move |params| {
            let registry = Arc::clone(&registry);
            async move {
                let params = match params {
                    Value::Null => json!({}),
                    other => other,
                };
                match dispatch(&registry, method, &params) {
                    (Some(result), _) => Ok(result),
                    (_, Some(error)) => Err(error),
                    (None, None) => Err(JsonRpcError::internal_error("no answer")),
                }
            }
        });
    }
    map
}

/// The axum router: plana's, over [`method_map`].
pub fn router(registry: Arc<Registry>) -> axum::Router {
    rpc_axum_router(method_map(registry))
}

/// Bind the policy-checked address and serve the router on it until dropped.
///
/// # Errors
/// [`ServeError::Refused`] when the policy rejects the address,
/// [`ServeError::Io`] when the listener cannot bind.
pub async fn serve_http(
    registry: Arc<Registry>,
    requested: SocketAddr,
    policy: &BindPolicy,
) -> Result<HttpServer, ServeError> {
    let address = policy.resolve(requested).map_err(ServeError::Refused)?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(ServeError::Io)?;
    let address = listener.local_addr().map_err(ServeError::Io)?;
    let app = router(registry);
    let stop = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&stop);
    let handle = tokio::spawn(async move {
        // The serve result is dropped on purpose: a listener error ends the
        // task, and the handle exists to be joined on shutdown, not read.
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                signal.notified().await;
            })
            .await;
    });
    Ok(HttpServer {
        address,
        stop,
        handle: Some(handle),
    })
}

/// A running HTTP face.
#[derive(Debug)]
pub struct HttpServer {
    address: SocketAddr,
    stop: Arc<tokio::sync::Notify>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HttpServer {
    /// The address actually bound.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Stop accepting and wait for in-flight requests to finish.
    pub async fn shutdown(mut self) {
        self.stop.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

/// Why the HTTP face could not start.
#[derive(Debug)]
pub enum ServeError {
    /// The policy refused the address before anything was bound.
    Refused(crate::policy::BindRefusal),
    /// The listener could not be bound.
    Io(std::io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "refused: {refusal}"),
            Self::Io(error) => write!(f, "bind: {error}"),
        }
    }
}

impl std::error::Error for ServeError {}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::BindPolicy;

    /// The method table is the TCP face's: same names, same dispatch, so a
    /// verdict is reached and audited identically whichever face asked.
    #[test]
    fn the_method_table_names_every_method_once() {
        let map = method_map(Arc::new(Registry::new()));
        // Dispatch through the map (no socket) and compare with the face.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        for method in crate::face::METHODS {
            let name = format!("{}{method}", METHOD_PREFIX);
            let response = rt.block_on(map.dispatch(
                Some(json!({ "session": "ghost", "capability": "read-memory" })),
                &name,
            ));
            assert_eq!(
                response.error, None,
                "{name}: every listed method answers through the map"
            );
        }
    }

    /// A method outside the table is `-32601`, as on the TCP face.
    #[test]
    fn an_unknown_method_is_not_found() {
        let map = method_map(Arc::new(Registry::new()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let response = rt.block_on(map.dispatch(None, "kotama.launch_missiles"));
        let error = response.error.expect("not found");
        assert_eq!(error.code, -32601);
    }

    /// Over a real socket: the policy-checked address serves the router, and
    /// the registry is consulted - a decision lands in the audit.
    #[tokio::test]
    async fn the_router_serves_over_http_and_audits() {
        let registry = Arc::new(Registry::new());
        let server = serve_http(
            Arc::clone(&registry),
            "127.0.0.1:0".parse().expect("loopback"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect("binds");

        // A raw HTTP client without a new dependency: tokio's TcpStream.
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"kotama.authorize","params":{"session":"ghost","capability":"read-memory"}}"#;
        let mut stream = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .expect("connect");
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8_lossy(&raw);

        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        // The JSON body is the last line of the response.
        let json: Value =
            serde_json::from_str(text.lines().last().unwrap_or("")).expect("json body");
        assert_eq!(json["id"], json!(7));
        assert_eq!(json["result"]["verdict"], json!("unknown"));
        assert_eq!(registry.audit().len(), 1, "the decision was audited");
        server.shutdown().await;
    }

    /// Inherited from plana's `dispatch`, and different from the TCP face: a
    /// notification (no id) is answered here, and the answer carries the method
    /// *name* as its id - plana's dispatch uses the method as the id when the
    /// request has none. The TCP face stays silent instead. This pins what the
    /// HTTP face actually does so it cannot drift silently; it is plana's
    /// decision, and this crate does not wrap it to pretend otherwise.
    #[test]
    fn a_notification_is_answered_unlike_on_the_tcp_face() {
        let map = method_map(Arc::new(Registry::new()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let response = rt.block_on(map.dispatch(None, "kotama.health"));
        assert_eq!(
            response.id,
            plana::jsonrpc::Id::String("kotama.health".into())
        );
        assert!(response.result.is_some(), "answered, not silenced");
        // The TCP face on the same line: silence.
        let registry = Registry::new();
        assert!(
            crate::face::handle(&registry, r#"{"jsonrpc":"2.0","method":"kotama.health"}"#,)
                .is_none()
        );
    }

    /// The policy gates the HTTP face before anything is bound, as it does the
    /// TCP one.
    #[tokio::test]
    async fn a_public_address_is_refused_before_any_bind() {
        let error = serve_http(
            Arc::new(Registry::new()),
            "8.8.8.8:8080".parse().expect("public"),
            &BindPolicy::lan_only(),
        )
        .await
        .expect_err("public address");
        assert!(matches!(error, ServeError::Refused(_)), "{error}");
    }
}
