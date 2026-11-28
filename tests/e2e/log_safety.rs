//! The security log on stderr: it records what happened but never contains a raw user handle,
//! credential id, grant, challenge, ceremony id or user name, across a full set of journeys.

use std::time::Duration;

use serde_json::json;
use webauthn_mcp::types::{CreationOptionsJson, RequestOptionsJson};

use crate::common::Overrides;
use crate::common::process::Client;
use crate::flows::{
    AUTH, REG, VERIFY_AUTH, VERIFY_REG, authenticator, delete, first_passkey, grant_from_sign_in,
    handle, register, register_with, sign_in,
};

const SECRET_NAME: &str = "e2e-secret-person-name";

#[test]
fn stderr_never_contains_identifiers_grants_challenges_or_names_across_the_journeys() {
    let mut client = Client::start();
    let mut secrets: Vec<(&str, String)> = vec![("user name", SECRET_NAME.to_owned())];

    // Registration, driven by hand to see the challenge and ceremony id.
    let mut phone = authenticator();
    let started = client
        .tool(
            REG,
            &json!({ "user": { "name": SECRET_NAME, "displayName": SECRET_NAME } }),
        )
        .ok();
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    secrets.push(("registration challenge", options.challenge.clone()));
    secrets.push((
        "registration ceremony id",
        started["ceremonyId"].as_str().unwrap().to_owned(),
    ));
    secrets.push(("user handle", options.user.id.clone()));
    let response = serde_json::to_value(phone.register(&options, &Overrides::default())).unwrap();
    let done = client
        .tool(
            VERIFY_REG,
            &json!({ "ceremonyId": started["ceremonyId"], "response": response }),
        )
        .ok();
    assert_eq!(done["stored"], true);
    secrets.push(("credential id", phone.id()));

    // Sign-in, by hand.
    let started = client.tool(AUTH, &json!({})).ok();
    let request: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    secrets.push(("sign-in challenge", request.challenge.clone()));
    secrets.push((
        "sign-in ceremony id",
        started["ceremonyId"].as_str().unwrap().to_owned(),
    ));
    let assertion =
        serde_json::to_value(phone.authenticate(&request, &Overrides::default())).unwrap();
    let signed_in = client
        .tool(
            VERIFY_AUTH,
            &json!({ "ceremonyId": started["ceremonyId"], "response": assertion }),
        )
        .ok();
    secrets.push((
        "grant",
        signed_in["enrollmentGrant"].as_str().unwrap().to_owned(),
    ));

    // A second passkey, a refused enrollment, a wrong-user grant, deletes, bad input.
    let owner = options.user.id.clone();
    let mut laptop = authenticator();
    let grant = grant_from_sign_in(&mut client, &mut phone);
    secrets.push(("second grant", grant.clone()));
    register(&mut client, &mut laptop, Some(&owner), Some(&grant)).ok();
    secrets.push(("second credential id", laptop.id()));
    register(&mut client, &mut authenticator(), Some(&owner), None)
        .expect_error("ENROLLMENT_NOT_AUTHORIZED");
    let mut other = authenticator();
    let other_owner = first_passkey(&mut client, &mut other);
    secrets.push(("other user handle", other_owner));
    secrets.push(("other credential id", other.id()));
    let stolen = grant_from_sign_in(&mut client, &mut other);
    secrets.push(("other grant", stolen.clone()));
    register(
        &mut client,
        &mut authenticator(),
        Some(&owner),
        Some(&stolen),
    )
    .expect_error("ENROLLMENT_NOT_AUTHORIZED");
    register_with(
        &mut client,
        &mut authenticator(),
        Some(&handle(7)),
        SECRET_NAME,
        Some("not-a-grant-marker"),
        &Overrides::default(),
        &json!({}),
    )
    .expect_error("INVALID_INPUT");
    sign_in(&mut client, &mut laptop).ok();
    let evil = Overrides {
        origin: Some("https://evil-marker.example".to_owned()),
        ..Overrides::default()
    };
    crate::flows::sign_in_with(&mut client, &mut laptop, None, &evil, &json!({}))
        .expect_error("ORIGIN_MISMATCH");
    delete(&mut client, &phone).ok();
    delete(&mut client, &laptop).ok();
    client
        .tool("webauthn_list_credentials", &json!({ "userId": 5 }))
        .expect_error("INVALID_INPUT");
    sign_in(&mut client, &mut phone).expect_error("CREDENTIAL_NOT_FOUND");

    let finished = client.finish(Duration::from_secs(2));

    assert!(finished.status.success());
    for event in [
        "event=credential_registered",
        "event=enrollment_grant_issued",
        "event=enrollment_grant_redeemed",
        "event=credential_deleted",
        "event=user_tombstoned",
        "event=authentication_succeeded",
        "event=authentication_failed",
        "event=revoked_credential_used",
    ] {
        assert!(
            finished.stderr.contains(event),
            "missing {event}:\n{}",
            finished.stderr
        );
    }
    for (what, secret) in secrets {
        assert!(
            !finished.stderr.contains(&secret),
            "stderr leaks the {what}:\n{}",
            finished.stderr
        );
    }
    assert!(
        !finished.stderr.contains("evil-marker"),
        "stderr echoes the rejected origin"
    );
    assert!(
        !finished.stderr.contains("not-a-grant-marker"),
        "stderr echoes a client value"
    );
    assert!(!finished.stderr.contains("panicked"));
    for line in finished.stderr.lines().filter(|l| l.contains("security")) {
        assert!(line.starts_with("[webauthn-mcp] security event="), "{line}");
    }
}

#[test]
fn stdout_carries_only_json_rpc_for_the_whole_journey() {
    // Every stdout line of every Client is validated as JSON-RPC 2.0 as it is read, and
    // `finish` fails on unread output, so a full journey passing proves stdout hygiene.
    let mut client = Client::start();
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);
    sign_in(&mut client, &mut auth).ok();
    delete(&mut client, &auth).ok();

    let finished = client.finish(Duration::from_secs(2));

    assert!(finished.status.success());
}
