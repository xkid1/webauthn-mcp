//! The everyday journeys of an end user: first passkey, sign-in, adding a second passkey, and
//! the refusals along the way.

use serde_json::json;

use crate::common::process::{Client, ServerOptions};
use crate::common::{Alg, Overrides, SoftAuthenticator, flags};
use crate::flows::{
    authenticator, first_passkey, grant_from_sign_in, handle, list, register, register_with,
    sign_in, sign_in_with,
};

#[test]
fn first_passkey_then_sign_in_identifies_the_owner_and_issues_a_grant() {
    let mut client = Client::start();
    let mut auth = authenticator();

    let registered = register(&mut client, &mut auth, None, None).ok();
    let owner = registered["userId"].as_str().unwrap().to_owned();
    assert_eq!(registered["stored"], true);
    assert_eq!(registered["credential"]["id"], auth.id());
    assert_eq!(registered["userVerified"], true);

    let signed_in = sign_in(&mut client, &mut auth).ok();
    assert_eq!(
        signed_in["userId"], owner,
        "the account is the credential's owner"
    );
    assert_eq!(signed_in["credentialId"], auth.id());
    assert_eq!(signed_in["storeUpdated"], true);
    assert_eq!(signed_in["userVerified"], true);
    assert_eq!(signed_in["newCounter"], 1);
    assert!(signed_in["enrollmentGrant"].is_string(), "{signed_in}");
    assert!(signed_in["enrollmentGrantExpiresAtMs"].as_i64().unwrap() > 0);

    let listed = list(&mut client, Some(&owner));
    assert_eq!(listed["count"], 1);
    let record = &listed["credentials"][0];
    assert_eq!(
        record["credential"]["counter"], 1,
        "the stored counter advanced"
    );
    assert!(record["lastUsedAtMs"].as_i64().unwrap() > 0);
    assert_eq!(record["userName"], "alice@example.com");

    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn every_supported_algorithm_registers_and_signs_in() {
    let mut client = Client::start();

    for alg in [Alg::Es256, Alg::EdDsa, Alg::Rs256] {
        let mut auth = SoftAuthenticator::new(alg);
        let owner = first_passkey(&mut client, &mut auth);

        let signed_in = sign_in(&mut client, &mut auth).ok();

        assert_eq!(signed_in["userId"], owner, "{alg:?}");
    }
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn discoverable_sign_in_needs_no_user_id_or_allow_list() {
    let mut client = Client::start();
    let mut auth = authenticator();
    let owner = first_passkey(&mut client, &mut auth);

    let started = client
        .tool("webauthn_generate_authentication_options", &json!({}))
        .ok();
    assert_eq!(
        started["options"]["allowCredentials"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "no allow list: the authenticator offers its discoverable credential"
    );
    let signed_in = sign_in(&mut client, &mut auth).ok();

    assert_eq!(signed_in["userId"], owner);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn sign_in_without_a_user_handle_in_the_response_still_identifies_the_owner() {
    let mut client = Client::start();
    let mut auth = authenticator();
    let owner = first_passkey(&mut client, &mut auth);
    let no_handle = Overrides {
        user_handle: Some(None),
        ..Overrides::default()
    };

    let signed_in = sign_in_with(&mut client, &mut auth, None, &no_handle, &json!({})).ok();

    assert_eq!(signed_in["userId"], owner);
    assert!(signed_in.get("userHandle").is_none(), "{signed_in}");
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn sign_in_restricted_to_a_user_accepts_that_users_passkey_and_refuses_anothers() {
    let mut client = Client::start();
    let (mut alice, mut bob) = (authenticator(), authenticator());
    let alice_id = first_passkey(&mut client, &mut alice);
    let bob_id = first_passkey(&mut client, &mut bob);

    let ok = sign_in_with(
        &mut client,
        &mut alice,
        Some(&alice_id),
        &Overrides::default(),
        &json!({}),
    );
    let wrong = sign_in_with(
        &mut client,
        &mut bob,
        Some(&alice_id),
        &Overrides::default(),
        &json!({}),
    );

    assert_eq!(ok.ok()["userId"], alice_id);
    wrong.expect_error("USER_HANDLE_MISMATCH");
    assert_ne!(alice_id, bob_id);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn second_passkey_registers_with_the_grant_from_a_sign_in_and_both_sign_in() {
    let mut client = Client::start();
    let (mut phone, mut laptop) = (authenticator(), authenticator());
    let owner = first_passkey(&mut client, &mut phone);
    let grant = grant_from_sign_in(&mut client, &mut phone);

    let added = register(&mut client, &mut laptop, Some(&owner), Some(&grant)).ok();

    assert_eq!(added["stored"], true);
    assert_eq!(added["userId"], owner);
    assert_eq!(list(&mut client, Some(&owner))["count"], 2);
    assert_eq!(sign_in(&mut client, &mut laptop).ok()["userId"], owner);
    assert_eq!(sign_in(&mut client, &mut phone).ok()["userId"], owner);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn second_passkey_without_a_grant_is_refused_with_a_message_that_says_what_to_do() {
    let mut client = Client::start();
    let mut phone = authenticator();
    let owner = first_passkey(&mut client, &mut phone);

    let refused = register(&mut client, &mut authenticator(), Some(&owner), None);

    let message = refused.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    assert!(message.contains("enrollmentGrant"), "{message}");
    assert!(message.contains("sign-in"), "{message}");
    assert_eq!(list(&mut client, Some(&owner))["count"], 1);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn a_grant_works_once_and_only_for_the_user_it_was_issued_for() {
    let mut client = Client::start();
    let (mut alice, mut bob) = (authenticator(), authenticator());
    let alice_id = first_passkey(&mut client, &mut alice);
    let bob_id = first_passkey(&mut client, &mut bob);
    let grant = grant_from_sign_in(&mut client, &mut alice);

    let for_bob = register(
        &mut client,
        &mut authenticator(),
        Some(&bob_id),
        Some(&grant),
    );
    let again = register(
        &mut client,
        &mut authenticator(),
        Some(&alice_id),
        Some(&grant),
    );

    for_bob.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    again.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    assert_eq!(list(&mut client, None)["count"], 2, "nothing was added");

    let fresh = grant_from_sign_in(&mut client, &mut alice);
    register(
        &mut client,
        &mut authenticator(),
        Some(&alice_id),
        Some(&fresh),
    )
    .ok();
    let reused = register(
        &mut client,
        &mut authenticator(),
        Some(&alice_id),
        Some(&fresh),
    );
    reused.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn user_present_only_sign_in_works_but_earns_no_grant() {
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);
    let up_only = Overrides {
        flags: Some(flags::UP),
        ..Overrides::default()
    };

    let result = sign_in_with(&mut client, &mut auth, None, &up_only, &json!({})).ok();

    assert_eq!(result["userVerified"], false);
    assert!(result.get("enrollmentGrant").is_none(), "{result}");
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn deny_policy_never_issues_grants_and_never_adds_a_passkey_to_an_existing_user() {
    let mut client =
        Client::spawn(&ServerOptions::new().env("WEBAUTHN_EXISTING_USER_ENROLLMENT", "deny"));
    let mut phone = authenticator();
    let owner = first_passkey(&mut client, &mut phone);

    let signed_in = sign_in(&mut client, &mut phone).ok();
    let refused = register(&mut client, &mut authenticator(), Some(&owner), None);
    let new_user = register(&mut client, &mut authenticator(), Some(&handle(9)), None);

    assert!(signed_in.get("enrollmentGrant").is_none(), "{signed_in}");
    let message = refused.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    assert!(message.contains("existingUserEnrollment"), "{message}");
    assert_eq!(new_user.ok()["stored"], true, "new users are unaffected");
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn replayed_ceremony_wrong_origin_and_counter_regression_are_refused_without_echoing_input() {
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);

    let evil = Overrides {
        origin: Some("https://evil-marker.example".to_owned()),
        ..Overrides::default()
    };
    let wrong_origin = sign_in_with(&mut client, &mut auth, None, &evil, &json!({}));
    let message = wrong_origin.expect_error("ORIGIN_MISMATCH");
    assert!(!message.contains("evil-marker"), "{message}");

    sign_in(&mut client, &mut auth).ok();
    let regressed = Overrides {
        sign_count: Some(0),
        ..Overrides::default()
    };
    sign_in_with(&mut client, &mut auth, None, &regressed, &json!({}))
        .expect_error("COUNTER_REGRESSION");

    // Replay: verify the same ceremony twice (the counter must move forward first).
    auth.sign_count = 100;
    let started = client
        .tool("webauthn_generate_authentication_options", &json!({}))
        .ok();
    let options: webauthn_mcp::types::RequestOptionsJson =
        serde_json::from_value(started["options"].clone()).unwrap();
    let response =
        serde_json::to_value(auth.authenticate(&options, &Overrides::default())).unwrap();
    let args = json!({ "ceremonyId": started["ceremonyId"], "response": response });
    client.tool("webauthn_verify_authentication", &args).ok();
    let replay = client.tool("webauthn_verify_authentication", &args);
    let message = replay.expect_error("CHALLENGE_NOT_FOUND");
    assert!(
        !message.contains(started["ceremonyId"].as_str().unwrap()),
        "{message}"
    );
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn registering_the_same_authenticator_twice_is_refused() {
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);

    let again = register_with(
        &mut client,
        &mut auth,
        Some(&handle(4)),
        "mallory@example.com",
        None,
        &Overrides::default(),
        &json!({}),
    );

    again.expect_error("INVALID_INPUT");
    assert_eq!(list(&mut client, None)["count"], 1);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn a_newer_grant_supersedes_the_users_previous_one() {
    let mut client = Client::start();
    let mut phone = authenticator();
    let owner = first_passkey(&mut client, &mut phone);
    let old = grant_from_sign_in(&mut client, &mut phone);
    let new = grant_from_sign_in(&mut client, &mut phone);

    let with_old = register(&mut client, &mut authenticator(), Some(&owner), Some(&old));
    let with_new = register(&mut client, &mut authenticator(), Some(&owner), Some(&new));

    with_old.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    assert_eq!(with_new.ok()["stored"], true);
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn required_user_verification_is_advertised_even_when_the_call_asks_for_discouraged() {
    let mut client =
        Client::spawn(&ServerOptions::new().env("WEBAUTHN_REQUIRE_USER_VERIFICATION", "true"));

    let sign_in_options = client
        .tool(
            "webauthn_generate_authentication_options",
            &json!({ "userVerification": "discouraged" }),
        )
        .ok();
    let registration_options = client
        .tool(
            "webauthn_generate_registration_options",
            &json!({
                "user": { "name": "uv@example.com" },
                "authenticatorSelection": { "userVerification": "discouraged" }
            }),
        )
        .ok();

    assert_eq!(sign_in_options["options"]["userVerification"], "required");
    assert_eq!(
        registration_options["options"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    client.finish(std::time::Duration::from_secs(2));
}

#[test]
fn without_the_config_requirement_a_discouraged_request_stays_discouraged() {
    let mut client = Client::start();

    let options = client
        .tool(
            "webauthn_generate_authentication_options",
            &json!({ "userVerification": "discouraged" }),
        )
        .ok();

    assert_eq!(options["options"]["userVerification"], "discouraged");
    client.finish(std::time::Duration::from_secs(2));
}
