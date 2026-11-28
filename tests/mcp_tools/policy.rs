//! `allowCallerCredentials` policy over MCP: off by default, and when on, a caller-supplied
//! credential can never take over a user the server already holds credentials for.

use serde_json::json;
use webauthn_mcp::ErrorCode;

use crate::common::{Alg, SoftAuthenticator};
use crate::harness::{
    DELETE, VERIFY_AUTH, call_tool, caller_credential, caller_credentials_server, error_message,
    expect_code, expect_success, handle, new_server, register, signed_in,
};

// ---------------------------------------------------------------------------
// Default: off
// ---------------------------------------------------------------------------

#[test]
fn caller_credential_for_an_id_not_in_the_store_is_credential_not_found_by_default() {
    let mut server = new_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": caller_credential(&auth) }),
    );

    expect_code(&reply, ErrorCode::CredentialNotFound);
}

#[test]
fn stored_credential_signs_in_by_default_and_ignores_a_caller_credential() {
    let mut server = new_server();
    let owner = handle(4);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&owner));
    // A bogus public key: the store is the authority, so it must not matter.
    let mut bogus = caller_credential(&auth);
    bogus["publicKey"] = json!(handle(7));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": bogus }),
    );

    let result = expect_success(&reply);
    assert_eq!(result["userId"], owner);
    assert_eq!(result["storeUpdated"], true);
}

// ---------------------------------------------------------------------------
// Opted in
// ---------------------------------------------------------------------------

#[test]
fn opted_in_declared_owner_with_stored_credentials_is_user_handle_mismatch() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut stored = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut stored, &owner);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut newcomer, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&newcomer),
            "expectedUserHandle": owner
        }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert_stored_credentials_refusal(&reply);
}

#[test]
fn opted_in_restricted_ceremony_with_a_different_declared_owner_is_user_handle_mismatch() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut stored = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut stored, &owner);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut newcomer, Some(&owner), None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&newcomer),
            "expectedUserHandle": handle(2)
        }),
    );

    // The declared owner differs from the ceremony's user: refused before the stored
    // credentials policy is reached.
    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert!(error_message(&reply).contains("restricted"), "{reply}");
}

#[test]
fn opted_in_restricted_ceremony_without_a_declared_owner_is_user_handle_mismatch() {
    let mut server = caller_credentials_server();
    let restricted_to = handle(5);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut newcomer, Some(&restricted_to), None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": caller_credential(&newcomer) }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert!(error_message(&reply).contains("restricted"), "{reply}");
}

#[test]
fn opted_in_fresh_owner_signs_in_as_the_declared_owner() {
    let mut server = caller_credentials_server();
    let declared = handle(6);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut newcomer, None, None);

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
    assert_eq!(result["userId"], declared);
    assert_eq!(
        result["storeUpdated"], false,
        "a caller credential is never written to the store"
    );
}

#[test]
fn opted_in_caller_credential_does_not_override_the_store_for_a_stored_id() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&owner));
    let mut bogus = caller_credential(&auth);
    bogus["publicKey"] = json!(handle(7));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": bogus, "expectedUserHandle": handle(8) }),
    );

    // The declared owner is checked against the stored owner, not trusted.
    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert!(
        error_message(&reply).contains("expectedUserHandle"),
        "{reply}"
    );
}

#[test]
fn opted_in_restricted_ceremony_reaches_the_stored_credentials_check_for_a_declared_owner() {
    let mut server = caller_credentials_server();
    let victim = handle(1);
    let mut victim_auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut victim_auth, &victim);
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    // The attacker's ceremony is restricted to the victim, the claim and the declared owner
    // are the victim, so every ownership comparison passes and only the policy can refuse.
    let (ceremony, response) = signed_in(&mut server, &mut attacker, Some(&victim), Some(&victim));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&attacker),
            "expectedUserHandle": victim
        }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert_stored_credentials_refusal(&reply);
}

#[test]
fn opted_in_restricted_ceremony_for_a_user_without_credentials_signs_in_the_declared_owner() {
    // Control for the test above: the same request shape succeeds when the user has no
    // stored credentials, so the refusal there comes from the stored credentials policy.
    let mut server = caller_credentials_server();
    let fresh = handle(1);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut newcomer, Some(&fresh), Some(&fresh));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&newcomer),
            "expectedUserHandle": fresh
        }),
    );

    assert_eq!(expect_success(&reply)["userId"], fresh);
}

#[test]
fn opted_in_declared_owner_whose_credentials_were_all_deleted_is_user_handle_mismatch() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut original = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut original, &owner);
    expect_success(&call_tool(
        &mut server,
        DELETE,
        json!({ "credentialId": original.id() }),
    ));
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut attacker, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&attacker),
            "expectedUserHandle": owner
        }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert_stored_credentials_refusal(&reply);
}

/// The refusal comes from the caller-credential policy (a user with stored or deleted
/// credentials), not from an owner comparison.
fn assert_stored_credentials_refusal(reply: &serde_json::Value) {
    let message = error_message(reply);
    assert!(
        message.contains("caller-supplied") && message.contains("stored"),
        "{message}"
    );
}
