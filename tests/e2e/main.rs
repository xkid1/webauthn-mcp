//! End-user e2e suite: drives the REAL `webauthn-mcp` binary over stdio exactly like an MCP
//! client (Claude Desktop, Claude Code, MCP Inspector) with a software authenticator playing
//! the browser. Every stdout line is validated as JSON-RPC 2.0 and every read has a timeout, so
//! a broken server fails the test instead of hanging it.
//!
//! Run it:
//! ```text
//! cargo test --locked --test e2e
//! ```
//! Against a release binary:
//! ```text
//! cargo build --release --locked
//! WEBAUTHN_MCP_CMD=target/release/webauthn-mcp cargo test --locked --test e2e
//! ```
//! Against the Docker image. Configuration travels in `WEBAUTHN_*` variables set on the
//! `docker` process (`-e VAR` without a value inherits them), so list every variable the
//! tests set. Tests that need host files (credentials file, config file, restarts) print a
//! SKIPPED note unless `WEBAUTHN_MCP_E2E_HOST_FILES=1` says the runner mounted them:
//! ```text
//! WEBAUTHN_MCP_CMD="docker run --rm -i -e WEBAUTHN_RP_ID -e WEBAUTHN_RP_NAME \
//!   -e WEBAUTHN_ORIGINS -e WEBAUTHN_TIMEOUT_MS -e WEBAUTHN_USER_VERIFICATION \
//!   -e WEBAUTHN_REQUIRE_USER_VERIFICATION -e WEBAUTHN_ATTESTATION -e WEBAUTHN_ALGORITHMS \
//!   -e WEBAUTHN_COUNTER_POLICY -e WEBAUTHN_ALLOW_CALLER_CREDENTIALS \
//!   -e WEBAUTHN_EXISTING_USER_ENROLLMENT -e WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE \
//!   ghcr.io/xkid1/webauthn-mcp:test" cargo test --locked --test e2e
//! ```
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

#[path = "../common/mod.rs"]
mod common;

mod config;
mod credentials;
mod errors;
mod flows;
mod log_safety;
mod passkeys;
mod persistence;
mod session;
