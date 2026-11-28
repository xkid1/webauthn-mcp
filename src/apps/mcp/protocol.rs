//! MCP wire constants and JSON-RPC 2.0 envelopes.
//!
//! Dual-era server:
//! - **modern** (2026-07-28): stateless; every request carries
//!   `_meta["io.modelcontextprotocol/protocolVersion"]`; results carry `resultType`.
//! - **legacy** (2025-11-25 and earlier): `initialize` handshake scoped to the stdio process.

use serde_json::{Value, json};

pub const SERVER_NAME: &str = "webauthn-mcp";
pub const SERVER_TITLE: &str = "WebAuthn / Passkeys Relying Party";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MODERN_VERSIONS: &[&str] = &["2026-07-28"];
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// JSON-RPC / MCP error codes.
pub mod code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
}

pub const INSTRUCTIONS: &str = "WebAuthn relying party for the configured rpId. Registration: call \
webauthn_generate_registration_options, give `options` to the browser/app (navigator.credentials.create or \
Android Credential Manager), then pass its JSON response and the returned `ceremonyId` to \
webauthn_verify_registration. Sign-in: webauthn_generate_authentication_options → navigator.credentials.get → \
webauthn_verify_authentication; the signed-in account is its `userId` (absent = owner unknown, nobody \
identified), never `userHandle` (an unverified client claim). The server store is authoritative: a \
caller-supplied `credential` is accepted only when allowCallerCredentials is enabled (off by default) and never \
for a user with stored or deleted credentials; a deleted credential ID cannot sign in or be registered again \
while it is on the revocation list. Nothing is evicted from the revocation or tombstone lists: when one is \
full, webauthn_delete_credential fails closed with STORE_LIMIT_REACHED until an operator prunes it. To add a passkey to a user who already \
has one, sign them in first and pass the returned `enrollmentGrant` (single use, 5 minutes, a secret: never log \
or show it) to webauthn_generate_registration_options; with existingUserEnrollment \"deny\" this is refused. \
Deleting a user's last passkey tombstones the user: no new passkey until an operator clears it. \
A grant is issued only after a user-verified sign-in with no counter warning. requireUserVerification can \
only strengthen the server's configured requirement. Security events are logged to the server's stderr as \
sanitized key=value lines. webauthn_verify_registration adds a sign-in method to an account: confirm with the user first. \
ceremonyIds are single-use and expire; expectedChallenge is refused unless the operator enables \
allowExplicitChallenge. Errors carry stable codes; see the \
webauthn://error-codes resource. Never invent or modify credential responses.";

pub fn all_versions() -> Vec<&'static str> {
    MODERN_VERSIONS
        .iter()
        .chain(LEGACY_VERSIONS)
        .copied()
        .collect()
}

pub fn server_info() -> Value {
    json!({ "name": SERVER_NAME, "title": SERVER_TITLE, "version": SERVER_VERSION })
}

pub fn capabilities() -> Value {
    json!({ "tools": { "listChanged": false }, "resources": { "listChanged": false } })
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn unsupported_version(requested: &str) -> Self {
        Self::new(
            code::UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
        )
        .with_data(json!({ "supported": all_versions(), "requested": requested }))
    }
}

pub fn success(id: &Value, result: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn failure(id: &Value, error: &RpcError) -> Value {
    let mut err = json!({ "code": error.code, "message": error.message });
    if let (Some(data), Some(obj)) = (&error.data, err.as_object_mut()) {
        obj.insert("data".into(), data.clone());
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err })
}
