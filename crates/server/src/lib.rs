//! The faces over the session registry.
//!
//! `kotama-registry` answers "may this id do that", and nothing above it may
//! answer again. What is missing without this crate is the *place* that answer
//! is asked from: a socket a shell or an MCP peer connects to.
//!
//! Four things live here:
//!
//! - [`policy`] — where the face is allowed to listen. Binding a listener is
//!   the moment a capability surface becomes reachable, so the decision is a
//!   value that can be tested on its own, not a line inside a bind call.
//! - [`face`] — the local wire. JSON-RPC 2.0 over a TCP socket, one message per
//!   line; the envelope is plana's (`JsonRpcRequest` / `JsonRpcResponse` /
//!   `JsonRpcError`), not one written here. Every decision in it goes through the
//!   registry, which records it in the audit.
//!
//! - [`http`] - the same methods behind plana's HTTP router: POST and WebSocket
//!   on one route, mounted through `RpcMethodMap`. No router is written here. The
//!   bind policy is the TCP face's, unchanged. Where plana's router differs from
//!   the TCP face - a malformed body is an HTTP 400, a notification is answered -
//!   that difference is inherited and documented in the module, not papered over.
//!
//! - [`mcp_face`] - the MCP methods, `tools/list` so far, served by [`http`] under
//!   their protocol names. The grant it filters by is the registry's record.
//!
//! Not here yet: `tools/call` (calling a tool is the work itself), a session
//! header on the route (today `session` is a parameter, which stock MCP clients
//! do not send), and an authentication model, without which no public address
//! should be named.

#![forbid(unsafe_code)]

pub mod face;
pub mod http;
pub mod mcp_call;
pub mod mcp_face;
pub mod policy;

pub use face::{serve, ServeError, Server};
pub use http::{router, serve_http, HttpServer, ServeError as HttpServeError};
pub use mcp_call::{tools_call, TOOLS_CALL};
pub use mcp_face::{tools_list, TOOLS_LIST};
pub use policy::{BindPolicy, BindRefusal};
