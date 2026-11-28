//! H-1 over MCP: the signed-in user is the credential's owner, never the unauthenticated
//! `response.userHandle` claim.
//!
//! Tests that sign in with a caller-supplied `credential` opt in to `allowCallerCredentials`;
//! the secure default is covered in `policy.rs`.

use serde_json::json;
use webauthn_mcp::ErrorCode;

use crate::common::{Alg, SoftAuthenticator};
use crate::harness::{
    VERIFY_AUTH, call_tool, caller_credential, caller_credentials_server, error_message,
    expect_code, expect_success, handle, new_server, register, signed_in,
};

#[test]
fn restricted_ceremony_rejects_a_different_credential_that_forges_the_user_handle() {
    let mut server = caller_credentials_server();
    let victim = handle(1);
    // The victim has a stored credential; the attacker's key is unknown to the server and is
    // vouched for by the caller while claiming the victim's handle.
    let mut victim_auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut victim_auth, &victim);
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut attacker, Some(&victim), Some(&victim));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&attacker)
        }),
    );

    // No declared owner: the ceremony's user cannot be matched.
    expect_code(&reply, ErrorCode::UserHandleMismatch);
    assert!(error_message(&reply).contains("restricted"), "{reply}");
}

#[test]
fn restricted_ceremony_rejects_a_stored_credential_of_another_user() {
    let mut server = new_server();
    let (victim, other) = (handle(1), handle(2));
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &other);
    let (ceremony, response) = signed_in(&mut server, &mut auth, Some(&victim), Some(&victim));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
}

#[test]
fn caller_supplied_credential_never_yields_a_user_id_from_the_unverified_user_handle() {
    let mut server = caller_credentials_server();
    let claimed = handle(9);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&claimed));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": caller_credential(&auth) }),
    );

    let result = expect_success(&reply);
    assert!(
        result.get("userId").is_none(),
        "userId was taken from userHandle: {result}"
    );
    assert_eq!(
        result["userHandle"], claimed,
        "the claim is only echoed, labelled by its own field"
    );
}

#[test]
fn stored_credential_signs_in_as_its_owner_when_the_claim_matches() {
    let mut server = new_server();
    let owner = handle(2);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, Some(&owner), Some(&owner));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    assert_eq!(expect_success(&reply)["userId"], owner);
}

#[test]
fn stored_credential_signs_in_as_its_owner_when_the_assertion_carries_no_user_handle() {
    let mut server = new_server();
    let owner = handle(2);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    let result = expect_success(&reply);
    assert_eq!(
        result["userId"], owner,
        "userId comes from the store record"
    );
    assert!(
        result.get("userHandle").is_none(),
        "no claim was made, so none is echoed: {result}"
    );
}

#[test]
fn stored_credential_with_a_forged_user_handle_is_rejected() {
    let mut server = new_server();
    let (owner, forged) = (handle(2), handle(3));
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&forged));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    expect_code(&reply, ErrorCode::UserHandleMismatch);
}
