//! The faces over the session registry.
//!
//! `kotama-registry` answers "may this id do that", and nothing above it may
//! answer again. What is missing without this crate is the *place* that answer
//! is asked from: a socket a shell or an MCP peer connects to.
//!
//! Two things live here:
//!
//! - [`policy`] — where the face is allowed to listen. Binding a listener is
//!   the moment a capability surface becomes reachable, so the decision is a
//!   value that can be tested on its own, not a line inside a bind call.
//! - [`face`] — the local wire. Newline-delimited JSON over a TCP socket; every
//!   decision in it goes through the registry, which records it in the audit.
//!
//! Not here yet: the HTTP listener that carries the MCP transport, and plana's
//! JSON-RPC envelope. Both sit on top of this crate rather than inside it — the
//! policy and the registry hand-off are what they need from it.

#![forbid(unsafe_code)]

pub mod face;
pub mod policy;

pub use face::{serve, ServeError, Server};
pub use policy::{BindPolicy, BindRefusal};
