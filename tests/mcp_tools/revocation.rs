//! Deleting a credential revokes its ID over MCP: it can no longer sign in (via the store or a
//! caller-supplied `credential`) and cannot be registered again.

use serde_json::json;
use webauthn_mcp::ErrorCode;

use crate::common::{Alg, SoftAuthenticator};
use crate::harness::{
    DELETE, VERIFY_AUTH, call_tool, caller_credential, caller_credentials_server, error_message,
    expect_code, expect_success, handle, register, sign_in_grant, signed_in, try_register,
    try_register_with,
};

fn delete(server: &mut webauthn_mcp::apps::mcp::McpServer, auth: &SoftAuthenticator) {
    let reply = call_tool(server, DELETE, json!({ "credentialId": auth.id() }));
    assert_eq!(expect_success(&reply)["deleted"], true);
}

#[test]
fn deleted_credential_can_no_longer_sign_in_through_the_store() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&owner));
    let first = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );
    assert_eq!(expect_success(&first)["userId"], owner);

    delete(&mut server, &auth);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, Some(&owner));
    let again = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    expect_code(&again, ErrorCode::CredentialNotFound);
}

#[test]
fn deleted_credential_cannot_sign_in_through_a_caller_supplied_credential_even_when_enabled() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    delete(&mut server, &auth);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&auth),
            "expectedUserHandle": owner
        }),
    );

    expect_code(&reply, ErrorCode::CredentialNotFound);
    assert!(error_message(&reply).contains("deleted"), "{reply}");
}

#[test]
fn deleted_credential_id_cannot_be_registered_again_for_a_new_user() {
    let mut server = caller_credentials_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));
    delete(&mut server, &auth);

    // A different, never-seen user passes the enrollment rules, so only the revocation list
    // can refuse the ID.
    let reply = try_register(&mut server, &mut auth, &handle(2));

    expect_code(&reply, ErrorCode::InvalidInput);
    assert!(error_message(&reply).contains("deleted"), "{reply}");
}

#[test]
fn owner_of_a_deleted_credential_is_tombstoned_and_cannot_register_it_again() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    delete(&mut server, &auth);

    let reply = try_register(&mut server, &mut auth, &owner);

    expect_code(&reply, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn deleting_one_credential_does_not_revoke_another() {
    let mut server = caller_credentials_server();
    let owner = handle(1);
    let (mut gone, mut kept) = (
        SoftAuthenticator::new(Alg::Es256),
        SoftAuthenticator::new(Alg::Es256),
    );
    register(&mut server, &mut gone, &owner);
    let grant = sign_in_grant(&mut server, &mut gone, &owner);
    expect_success(&try_register_with(
        &mut server,
        &mut kept,
        &owner,
        Some(&grant),
    ));
    delete(&mut server, &gone);
    let (ceremony, response) = signed_in(&mut server, &mut kept, None, Some(&owner));

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    assert_eq!(expect_success(&reply)["userId"], owner);
}
