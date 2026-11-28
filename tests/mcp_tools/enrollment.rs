//! Adding a passkey to an existing user over MCP: the single-use `enrollmentGrant` issued by
//! `webauthn_verify_authentication`, its refusals (`ENROLLMENT_NOT_AUTHORIZED`), the `deny`
//! policy and the sign-ins that never earn a grant. Library-level rules (expiry, races) are in
//! `tests/enrollment.rs`.

use serde_json::{Value, json};
use webauthn_mcp::ErrorCode;
use webauthn_mcp::apps::mcp::McpServer;
use webauthn_mcp::types::{CreationOptionsJson, ExistingUserEnrollment, RequestOptionsJson};
use webauthn_mcp::utils::{base64url, random_bytes};

use crate::common::{Alg, Overrides, SoftAuthenticator};
use crate::harness::{
    GEN_AUTH, GEN_REG, GET_CONFIG, LIST, Outcome, VERIFY_AUTH, VERIFY_REG, call_tool,
    caller_credential, caller_credentials_server, catalogue, classify, error_message, expect_code,
    expect_success, explicit_challenge_server, handle, new_server, register, server_with,
    sign_in_grant, sign_in_reply, structured, try_register, try_register_with,
};

fn listed_count(server: &mut McpServer, owner: &str) -> u64 {
    let reply = call_tool(server, LIST, json!({ "userId": owner }));
    expect_success(&reply)["count"].as_u64().unwrap()
}

fn deny_server() -> McpServer {
    server_with(|cfg| cfg.existing_user_enrollment = Some(ExistingUserEnrollment::Deny))
}

/// A well-formed grant-shaped token the server never issued.
fn unissued_grant() -> String {
    base64url::encode(&random_bytes(16).unwrap())
}

// ---------------------------------------------------------------------------
// Grant flow
// ---------------------------------------------------------------------------

#[test]
fn sign_in_returns_a_grant_with_a_future_expiry() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);

    let result = expect_success(&sign_in_reply(&mut server, &mut auth, &owner));

    let grant = result["enrollmentGrant"].as_str().unwrap();
    assert_eq!(base64url::decode(grant).unwrap().len(), 16);
    let expires = result["enrollmentGrantExpiresAtMs"].as_i64().unwrap();
    assert!(expires > 1_700_000_000_000, "{expires}");
}

#[test]
fn second_passkey_registers_with_the_grant_from_a_sign_in() {
    let mut server = new_server();
    let owner = handle(1);
    let (mut first, mut second) = (
        SoftAuthenticator::new(Alg::Es256),
        SoftAuthenticator::new(Alg::Es256),
    );
    register(&mut server, &mut first, &owner);
    let grant = sign_in_grant(&mut server, &mut first, &owner);

    let reply = try_register_with(&mut server, &mut second, &owner, Some(&grant));

    let done = expect_success(&reply);
    assert_eq!(done["stored"], true);
    assert_eq!(listed_count(&mut server, &owner), 2);
}

#[test]
fn second_passkey_without_a_grant_is_enrollment_not_authorized() {
    let mut server = new_server();
    let owner = handle(1);
    let mut first = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut first, &owner);

    let reply = try_register(&mut server, &mut SoftAuthenticator::new(Alg::Es256), &owner);

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
    assert!(error_message(&reply).contains("enrollmentGrant"));
    assert_eq!(listed_count(&mut server, &owner), 1);
}

#[test]
fn error_code_text_is_the_stable_wire_value() {
    assert_eq!(
        ErrorCode::EnrollmentNotAuthorized.as_str(),
        "ENROLLMENT_NOT_AUTHORIZED"
    );
}

#[test]
fn a_reused_grant_is_refused() {
    let mut server = new_server();
    let owner = handle(1);
    let mut first = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut first, &owner);
    let grant = sign_in_grant(&mut server, &mut first, &owner);
    expect_success(&try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    ));

    let reply = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    );

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(listed_count(&mut server, &owner), 2);
}

#[test]
fn a_grant_for_another_user_is_refused() {
    let mut server = new_server();
    let (alice, bob) = (handle(1), handle(2));
    let (mut alice_auth, mut bob_auth) = (
        SoftAuthenticator::new(Alg::Es256),
        SoftAuthenticator::new(Alg::Es256),
    );
    register(&mut server, &mut alice_auth, &alice);
    register(&mut server, &mut bob_auth, &bob);
    let alice_grant = sign_in_grant(&mut server, &mut alice_auth, &alice);

    let reply = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &bob,
        Some(&alice_grant),
    );

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(listed_count(&mut server, &bob), 1);
}

#[test]
fn an_unissued_grant_is_refused() {
    let mut server = new_server();
    let owner = handle(1);
    register(&mut server, &mut SoftAuthenticator::new(Alg::Es256), &owner);

    let reply = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&unissued_grant()),
    );

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn a_new_user_needs_no_grant() {
    let mut server = new_server();

    let reply = try_register(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &handle(7),
    );

    assert_eq!(expect_success(&reply)["stored"], true);
}

#[test]
fn a_grant_after_the_issuing_passkey_was_deleted_is_refused() {
    let mut server = new_server();
    let owner = handle(1);
    let (mut issuer, mut keeper) = (
        SoftAuthenticator::new(Alg::Es256),
        SoftAuthenticator::new(Alg::Es256),
    );
    register(&mut server, &mut issuer, &owner);
    let first_grant = sign_in_grant(&mut server, &mut issuer, &owner);
    expect_success(&try_register_with(
        &mut server,
        &mut keeper,
        &owner,
        Some(&first_grant),
    ));
    let stale_grant = sign_in_grant(&mut server, &mut issuer, &owner);
    let deleted = call_tool(
        &mut server,
        crate::harness::DELETE,
        json!({ "credentialId": issuer.id() }),
    );
    expect_success(&deleted);

    let reply = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&stale_grant),
    );

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
}

// ---------------------------------------------------------------------------
// Grants are secrets: never echoed
// ---------------------------------------------------------------------------

#[test]
fn refusal_messages_never_echo_the_grant() {
    let mut server = new_server();
    let (alice, bob) = (handle(1), handle(2));
    let (mut alice_auth, mut bob_auth) = (
        SoftAuthenticator::new(Alg::Es256),
        SoftAuthenticator::new(Alg::Es256),
    );
    register(&mut server, &mut alice_auth, &alice);
    register(&mut server, &mut bob_auth, &bob);
    let real = sign_in_grant(&mut server, &mut alice_auth, &alice);
    let unissued = unissued_grant();

    let wrong_user = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &bob,
        Some(&real),
    );
    let unknown = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &bob,
        Some(&unissued),
    );

    assert!(!wrong_user.to_string().contains(&real), "{wrong_user}");
    assert!(!unknown.to_string().contains(&unissued), "{unknown}");
}

#[test]
fn start_reply_does_not_echo_the_grant_it_consumed() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let grant = sign_in_grant(&mut server, &mut auth, &owner);

    let started = call_tool(
        &mut server,
        GEN_REG,
        json!({ "user": { "id": owner, "name": "o@example.com" }, "enrollmentGrant": grant }),
    );

    let reply = expect_success(&started);
    assert!(
        !reply.to_string().contains(&grant),
        "the start reply returns the grant: {reply}"
    );
}

// ---------------------------------------------------------------------------
// Input schema
// ---------------------------------------------------------------------------

#[test]
fn enrollment_grant_schema_pins_the_exact_encoded_length_and_the_server_enforces_it() {
    let mut server = new_server();
    let tools = catalogue(&mut server);
    let schema = tools
        .iter()
        .find(|t| t["name"] == GEN_REG)
        .map(|t| t["inputSchema"]["properties"]["enrollmentGrant"].clone())
        .unwrap();
    let exact = base64url::max_encoded_len(16);
    assert_eq!(schema["type"], "string", "{schema}");
    assert_eq!(schema["minLength"], exact, "{schema}");
    assert_eq!(schema["maxLength"], exact, "{schema}");

    let mut accepted = Vec::new();
    for bad in [
        "A".repeat(exact - 1),
        "A".repeat(exact + 1),
        "*".repeat(exact),
    ] {
        let reply = call_tool(
            &mut server,
            GEN_REG,
            json!({ "user": { "name": "x@example.com" }, "enrollmentGrant": bad }),
        );
        match classify(&reply) {
            Outcome::ToolError(code) if code == "INVALID_INPUT" || code == "ENCODING_ERROR" => {}
            other => accepted.push(format!("{} chars: {other:?}", bad.len())),
        }
    }
    assert!(
        accepted.is_empty(),
        "enrollmentGrant values the schema forbids reached the enrollment check: {accepted:?}"
    );
}

#[test]
fn non_string_enrollment_grant_is_invalid_input() {
    let mut server = new_server();

    let reply = call_tool(
        &mut server,
        GEN_REG,
        json!({ "user": { "name": "x@example.com" }, "enrollmentGrant": 5 }),
    );

    expect_code(&reply, ErrorCode::InvalidInput);
}

// ---------------------------------------------------------------------------
// Sign-ins that never earn a grant
// ---------------------------------------------------------------------------

#[test]
fn explicit_challenge_sign_in_issues_no_grant() {
    let mut server = explicit_challenge_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let started = structured(&call_tool(&mut server, GEN_AUTH, json!({})));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response =
        serde_json::to_value(auth.authenticate(&options, &Overrides::default())).unwrap();

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "expectedChallenge": options.challenge, "response": response }),
    );

    let result = expect_success(&reply);
    assert_eq!(result["userId"], owner);
    assert!(result.get("enrollmentGrant").is_none(), "{result}");
    assert!(
        result.get("enrollmentGrantExpiresAtMs").is_none(),
        "{result}"
    );
}

#[test]
fn caller_credential_sign_in_issues_no_grant() {
    let mut server = caller_credentials_server();
    let declared = handle(6);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = crate::harness::signed_in(&mut server, &mut newcomer, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&newcomer),
            "expectedUserHandle": declared
        }),
    );

    let result = expect_success(&reply);
    assert!(result.get("enrollmentGrant").is_none(), "{result}");
    assert!(
        result.get("enrollmentGrantExpiresAtMs").is_none(),
        "{result}"
    );
}

#[test]
fn a_failed_sign_in_issues_no_grant() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let started = structured(&call_tool(&mut server, GEN_AUTH, json!({})));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let forged = Overrides {
        corrupt_signature: true,
        ..Overrides::default()
    };
    let response = serde_json::to_value(auth.authenticate(&options, &forged)).unwrap();

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": started["ceremonyId"], "response": response }),
    );

    expect_code(&reply, ErrorCode::SignatureInvalid);
    assert!(
        !reply.to_string().contains("enrollmentGrant\":\""),
        "{reply}"
    );
}

// ---------------------------------------------------------------------------
// Policy: deny
// ---------------------------------------------------------------------------

#[test]
fn deny_policy_issues_no_grant() {
    let mut server = deny_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);

    let result = expect_success(&sign_in_reply(&mut server, &mut auth, &owner));

    assert!(result.get("enrollmentGrant").is_none(), "{result}");
}

#[test]
fn deny_policy_refuses_an_existing_user_even_with_a_grant() {
    let mut server = deny_server();
    let owner = handle(1);
    register(&mut server, &mut SoftAuthenticator::new(Alg::Es256), &owner);

    let reply = try_register_with(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&unissued_grant()),
    );

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
    assert!(error_message(&reply).contains("existingUserEnrollment"));
    assert_eq!(listed_count(&mut server, &owner), 1);
}

#[test]
fn deny_policy_still_lets_a_new_user_register() {
    let mut server = deny_server();

    let reply = try_register(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &handle(3),
    );

    assert_eq!(expect_success(&reply)["stored"], true);
}

// ---------------------------------------------------------------------------
// Tombstoned users (all passkeys deleted)
// ---------------------------------------------------------------------------

#[test]
fn user_whose_last_passkey_was_deleted_cannot_enroll_over_mcp() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    expect_success(&call_tool(
        &mut server,
        crate::harness::DELETE,
        json!({ "credentialId": auth.id() }),
    ));

    let reply = try_register(&mut server, &mut SoftAuthenticator::new(Alg::Es256), &owner);

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(listed_count(&mut server, &owner), 0);
}

// ---------------------------------------------------------------------------
// Config reporting
// ---------------------------------------------------------------------------

#[test]
fn get_config_reports_the_secure_defaults() {
    let mut server = new_server();

    let config = expect_success(&call_tool(&mut server, GET_CONFIG, json!({})));

    assert_eq!(config["existingUserEnrollment"], "grant", "{config}");
    assert_eq!(config["allowExplicitChallenge"], false, "{config}");
}

#[test]
fn get_config_reports_the_opted_in_values() {
    let mut server = server_with(|cfg| {
        cfg.existing_user_enrollment = Some(ExistingUserEnrollment::Deny);
        cfg.allow_explicit_challenge = Some(true);
    });

    let config = expect_success(&call_tool(&mut server, GET_CONFIG, json!({})));

    assert_eq!(config["existingUserEnrollment"], "deny", "{config}");
    assert_eq!(config["allowExplicitChallenge"], true, "{config}");
}

// ---------------------------------------------------------------------------
// Explicit challenge: off by default, 16..=1024 bytes when on
// ---------------------------------------------------------------------------

/// A registration response for a start whose challenge was replaced by `len` random bytes,
/// plus that challenge.
fn registration_with_challenge_of(server: &mut McpServer, len: usize) -> (String, Value) {
    let started = structured(&call_tool(
        server,
        GEN_REG,
        json!({ "user": { "name": "erin@example.com" } }),
    ));
    let mut options: CreationOptionsJson =
        serde_json::from_value(started["options"].clone()).unwrap();
    options.challenge = base64url::encode(&random_bytes(len).unwrap());
    let response = SoftAuthenticator::new(Alg::Es256).register(&options, &Overrides::default());
    (options.challenge, serde_json::to_value(response).unwrap())
}

#[test]
fn explicit_registration_challenge_is_refused_by_default() {
    let mut server = new_server();
    let (challenge, response) = registration_with_challenge_of(&mut server, 32);

    let reply = call_tool(
        &mut server,
        VERIFY_REG,
        json!({ "expectedChallenge": challenge, "response": response }),
    );

    expect_code(&reply, ErrorCode::InvalidInput);
    assert!(error_message(&reply).contains("allowExplicitChallenge"));
}

#[test]
fn explicit_authentication_challenge_is_refused_by_default() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let started = structured(&call_tool(&mut server, GEN_AUTH, json!({})));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response =
        serde_json::to_value(auth.authenticate(&options, &Overrides::default())).unwrap();

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "expectedChallenge": options.challenge, "response": response }),
    );

    expect_code(&reply, ErrorCode::InvalidInput);
    assert!(error_message(&reply).contains("allowExplicitChallenge"));
}

#[test]
fn enabled_explicit_challenge_of_15_bytes_is_refused() {
    let mut server = explicit_challenge_server();
    let (challenge, response) = registration_with_challenge_of(&mut server, 15);

    let reply = call_tool(
        &mut server,
        VERIFY_REG,
        json!({ "expectedChallenge": challenge, "response": response }),
    );

    expect_code(&reply, ErrorCode::InvalidInput);
}

#[test]
fn enabled_explicit_challenge_of_16_bytes_is_accepted_but_never_stored() {
    let mut server = explicit_challenge_server();
    let (challenge, response) = registration_with_challenge_of(&mut server, 16);

    let reply = call_tool(
        &mut server,
        VERIFY_REG,
        json!({ "expectedChallenge": challenge, "response": response }),
    );

    let done = expect_success(&reply);
    assert_eq!(done["stored"], false);
    assert!(done.get("userId").is_none(), "{done}");
}
