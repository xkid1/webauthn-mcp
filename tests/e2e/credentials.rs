//! Deleting passkeys: revocation, tombstones and what an end user sees afterwards.

use std::time::Duration;

use serde_json::json;

use crate::common::process::Client;
use crate::flows::{
    authenticator, config, delete, first_passkey, grant_from_sign_in, list, register, sign_in,
};

#[test]
fn deleted_passkey_cannot_sign_in_and_its_owner_cannot_enroll_again() {
    let mut client = Client::start();
    let mut auth = authenticator();
    let owner = first_passkey(&mut client, &mut auth);

    let deleted = delete(&mut client, &auth).ok();
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["credentialId"], auth.id());
    assert_eq!(list(&mut client, Some(&owner))["count"], 0);

    let sign_in_message = sign_in(&mut client, &mut auth).expect_error("CREDENTIAL_NOT_FOUND");
    assert!(sign_in_message.contains("deleted"), "{sign_in_message}");

    let enroll = register(&mut client, &mut authenticator(), Some(&owner), None);
    let enroll_message = enroll.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    assert!(enroll_message.contains("operator"), "{enroll_message}");
    client.finish(Duration::from_secs(2));
}

#[test]
fn deleted_credential_id_cannot_be_registered_again_even_for_a_new_user() {
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);
    delete(&mut client, &auth).ok();

    let reply = register(&mut client, &mut auth, None, None);

    let message = reply.expect_error("INVALID_INPUT");
    assert!(message.contains("deleted"), "{message}");
    assert_eq!(list(&mut client, None)["count"], 0);
    client.finish(Duration::from_secs(2));
}

#[test]
fn deleting_one_of_two_passkeys_keeps_the_user_able_to_sign_in_and_to_add_another() {
    let mut client = Client::start();
    let (mut phone, mut laptop) = (authenticator(), authenticator());
    let owner = first_passkey(&mut client, &mut phone);
    let grant = grant_from_sign_in(&mut client, &mut phone);
    register(&mut client, &mut laptop, Some(&owner), Some(&grant)).ok();

    assert_eq!(delete(&mut client, &phone).ok()["deleted"], true);

    assert_eq!(sign_in(&mut client, &mut laptop).ok()["userId"], owner);
    sign_in(&mut client, &mut phone).expect_error("CREDENTIAL_NOT_FOUND");
    let grant = grant_from_sign_in(&mut client, &mut laptop);
    register(
        &mut client,
        &mut authenticator(),
        Some(&owner),
        Some(&grant),
    )
    .ok();
    assert_eq!(list(&mut client, Some(&owner))["count"], 2);
    client.finish(Duration::from_secs(2));
}

#[test]
fn deleting_an_unknown_credential_is_a_harmless_no_op() {
    let mut client = Client::start();
    let before = config(&mut client)["revokedCredentials"].clone();

    let reply = client.tool(
        "webauthn_delete_credential",
        &json!({ "credentialId": "AQIDBA" }),
    );

    assert_eq!(reply.ok()["deleted"], false);
    assert_eq!(config(&mut client)["revokedCredentials"], before);
    client.finish(Duration::from_secs(2));
}

#[test]
fn revoked_count_in_the_config_follows_deletes() {
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);
    assert_eq!(config(&mut client)["revokedCredentials"], 0);

    delete(&mut client, &auth).ok();

    assert_eq!(config(&mut client)["revokedCredentials"], 1);
    client.finish(Duration::from_secs(2));
}

#[test]
fn list_credentials_filters_by_user_and_never_exposes_key_material_beyond_the_public_key() {
    let mut client = Client::start();
    let (mut alice, mut bob) = (authenticator(), authenticator());
    let alice_id = first_passkey(&mut client, &mut alice);
    first_passkey(&mut client, &mut bob);

    let all = list(&mut client, None);
    let alices = list(&mut client, Some(&alice_id));

    assert_eq!(all["count"], 2);
    assert_eq!(alices["count"], 1);
    assert_eq!(alices["credentials"][0]["credential"]["id"], alice.id());
    let text = alices.to_string();
    assert!(
        !text.contains("privateKey") && !text.contains("enrollmentGrant"),
        "{text}"
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn destructive_tools_are_annotated_so_clients_can_ask_before_calling_them() {
    let mut client = Client::start();

    let tools = client.modern("tools/list", &json!({}));

    let annotation = |name: &str| {
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["annotations"]
            .clone()
    };
    assert_eq!(
        annotation("webauthn_delete_credential")["destructiveHint"],
        true
    );
    assert_eq!(
        annotation("webauthn_verify_registration")["destructiveHint"],
        true
    );
    assert_eq!(annotation("webauthn_get_config")["readOnlyHint"], true);
    assert_eq!(
        annotation("webauthn_list_credentials")["readOnlyHint"],
        true
    );
    client.finish(Duration::from_secs(2));
}
