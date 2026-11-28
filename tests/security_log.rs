//! The server binary's stderr security log, observed over a real stdio session: it records
//! register / sign-in / delete events and never contains a raw user handle, credential ID,
//! grant or challenge. (The broader journey version is `tests/e2e/log_safety.rs`.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use std::time::Duration;

use common::process::Client;
use common::{Alg, Overrides, SoftAuthenticator};
use serde_json::json;
use webauthn_mcp::types::{CreationOptionsJson, RequestOptionsJson};
use webauthn_mcp::utils::base64url;

#[test]
fn register_sign_in_delete_session_logs_events_without_raw_identifiers() {
    let mut client = Client::start();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let user_handle = base64url::encode(&[0x5A; 16]);

    let started = client
        .tool(
            "webauthn_generate_registration_options",
            &json!({ "user": { "id": user_handle, "name": "log-test-user-name" } }),
        )
        .ok();
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let registration_challenge = options.challenge.clone();
    let response = serde_json::to_value(auth.register(&options, &Overrides::default())).unwrap();
    client
        .tool(
            "webauthn_verify_registration",
            &json!({ "ceremonyId": started["ceremonyId"], "response": response }),
        )
        .ok();
    let started = client
        .tool("webauthn_generate_authentication_options", &json!({}))
        .ok();
    let request: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let assertion =
        serde_json::to_value(auth.authenticate(&request, &Overrides::default())).unwrap();
    let signed_in = client
        .tool(
            "webauthn_verify_authentication",
            &json!({ "ceremonyId": started["ceremonyId"], "response": assertion }),
        )
        .ok();
    let grant = signed_in["enrollmentGrant"].as_str().unwrap().to_owned();
    client
        .tool(
            "webauthn_delete_credential",
            &json!({ "credentialId": auth.id() }),
        )
        .ok();

    let log = client.finish(Duration::from_secs(2)).stderr;

    for event in [
        "event=credential_registered",
        "event=enrollment_grant_issued",
        "event=credential_deleted",
        "event=user_tombstoned",
    ] {
        assert!(log.contains(event), "missing {event} in:\n{log}");
    }
    let secrets = [
        ("user handle", user_handle),
        ("credential id", auth.id()),
        ("grant", grant),
        ("registration challenge", registration_challenge),
        ("sign-in challenge", request.challenge),
        ("user name", "log-test-user-name".to_owned()),
    ];
    for (what, secret) in secrets {
        assert!(!log.contains(&secret), "the log leaks the {what}:\n{log}");
    }
    for line in log.lines().filter(|l| l.contains("security event=")) {
        assert!(line.starts_with("[webauthn-mcp] security event="), "{line}");
    }
}
