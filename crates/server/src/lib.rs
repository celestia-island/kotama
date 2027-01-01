//! The faces over the session registry.
//!
//! `kotama-registry` answers "may this id do that", and nothing above it may
//! answer again. What is missing without this crate is the *place* that answer
//! is asked from: a socket a shell or an MCP peer connects to.
//!
//! Four things live here:
//!
//! - [`policy`] — the deployment parameters the family config file carries: where
//!   the face is allowed to listen (binding a listener is the moment a capability
//!   surface becomes reachable, so the decision is a value that can be tested on
//!   its own, not a line inside a bind call) and the parse cache's byte cap.
//! - [`face`] — the local wire. JSON-RPC 2.0 over plana's local socket, one
//!   message per line: a Unix-domain socket on Unix and a named pipe on Windows,
//!   through plana's hardened interprocess listener (`bind_interprocess_tokio_with`
//!   with `unix_private` plus the uid peer gate) - clients use
//!   `JsonRpcTransport::connect_local`. The envelope is plana's
//!   (`JsonRpcRequest` / `JsonRpcResponse` / `JsonRpcError`), not one written
//!   here. Every decision in it goes through the registry, which records it in
//!   the audit.
//!
//! - [`http`] - the same methods behind plana's HTTP router: POST and WebSocket
//!   on one route, mounted through `RpcMethodMap`. No router is written here. The
//!   bind policy is the network listener's: loopback and private ranges by
//!   default, a public address only when the config names it. Where plana's router
//!   differs from the line face - a malformed body is an HTTP 400, a notification
//!   is answered - that difference is inherited and documented in the module, not
//!   papered over.
//!
//! - [`mcp_face`] - `tools/list`: the catalog as the session's grant reaches it.
//! - [`mcp_call`] - `tools/call`: `session_open`, `session_status`, `live_modules`, `live_read`, `module_overview`, `func_list`, `func_detail`, `xref_query`, `write_plan`, `write_apply`, `scan_start`, `scan_next`, `snapshot_diff`, `ptr_scan`, `live_stacks`, `live_trace`, `hook_plan`, `evidence_get` and `schema_get` run - each checked against the
//!   catalogue's schema before it is dispatched; the other three are refused by name. Results are the protocol's
//!   `CallToolResult` - one text block - not a bare object.
//!
//! Both are served by [`http`] and by [`face`] (the local socket and `kotama
//! serve`'s stdio) under their protocol names; the grant is the registry's
//! record either way.
//!
//! Not here yet: the two tools that need the host's
//! writers (calling them is the work itself), and `session_close`, which #240
//! took off every wire until there is an authentication model - it changes the
//! registry without a grant gate or an audit entry, and a different route does
//! not change that; a session header on the route (today `session` is a
//! parameter, which stock MCP clients do not send); and that authentication
//! model. A public address can now be *named* - the policy reads the names from
//! the family config file (#259) - but nothing may *bind* one until that model
//! exists: whatever next wires a listener to this policy has to refuse a public
//! one while there is no authentication, because the naming is a deployment
//! statement and the binding is the exposure. The network listener here is
//! `serve_http`, and it refuses nothing beyond what the bind policy says. The
//! local socket face binds no network address at all - the socket path is its
//! whole address. `kotama serve` wires both, plus stdio.

#![forbid(unsafe_code)]

pub mod face;
pub mod http;
pub mod mcp_call;
pub mod mcp_face;
pub mod policy;

pub use face::{serve_local, serve_stdio, LocalServer, ServeError};
pub use http::{router, serve_http, HttpServer, ServeError as HttpServeError};
pub use mcp_call::{tools_call, TOOLS_CALL};
pub use mcp_face::{tools_list, TOOLS_LIST};
pub use policy::{
    parse_cache_bytes_from_store, service_config_from_config, service_config_from_file,
    service_config_from_store, BindPolicy, BindRefusal, PolicyConfigError, ServiceConfig,
    PARSE_CACHE_KEY,
};
