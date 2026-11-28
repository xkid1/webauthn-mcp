//! # webauthn-mcp
//!
//! A security-first WebAuthn / passkeys relying party, usable as a Rust library and
//! exposed as a Model Context Protocol server (`webauthn-mcp` binary).
//!
//! Layers (dependency direction `apps → libs → utils → types`):
//! - [`apps`]  – MCP server, relying-party ceremonies, Android helpers
//! - [`libs`]  – CBOR, COSE, crypto, ASN.1/X.509, authenticatorData, clientData, attestation
//! - [`utils`] – base64url, bytes, guards, randomness, time, errors
//! - [`types`] – shared data types

#![forbid(unsafe_code)]

pub mod apps;
pub mod libs;
pub mod types;
pub mod utils;

pub use apps::server_side::{RelyingParty, ResolvedConfig};
pub use types::ErrorCode;
pub use utils::WebAuthnError;
