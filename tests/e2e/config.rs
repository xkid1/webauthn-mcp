//! Configuration as an operator sets it (file and environment) and as a client sees it through
//! `webauthn_get_config`.

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::process::{Client, ServerOptions, TempDir, host_files_available, run_cli};
use crate::common::{Alg, Overrides, SoftAuthenticator};
use crate::flows::{authenticator, config, register_with, sign_in};

const FINGERPRINT: &str = "FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C";
const ANDROID_ORIGIN: &str = "android:apk-key-hash:-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w";

#[test]
fn defaults_are_the_secure_ones_and_visible_in_get_config() {
    let mut client = Client::start();

    let cfg = config(&mut client);

    assert_eq!(cfg["rpId"], "example.com");
    assert_eq!(cfg["rpName"], "Example");
    assert_eq!(cfg["origins"], json!(["https://example.com"]));
    assert_eq!(cfg["allowCallerCredentials"], false);
    assert_eq!(cfg["allowExplicitChallenge"], false);
    assert_eq!(cfg["existingUserEnrollment"], "grant");
    assert_eq!(cfg["counterPolicy"], "strict");
    assert_eq!(cfg["requireUserVerification"], false);
    if !crate::common::process::uses_external_command() {
        // The Docker image sets WEBAUTHN_CREDENTIALS_FILE=/data/credentials.json itself.
        assert_eq!(cfg["persistentCredentialStore"], false);
    }
    assert_eq!(cfg["attestation"], "none");
    assert_eq!(cfg["timeoutMs"], 300_000);
    client.finish(Duration::from_secs(2));
}

#[test]
fn every_policy_toggle_set_by_environment_is_reported() {
    let options = ServerOptions::new()
        .env("WEBAUTHN_ALLOW_CALLER_CREDENTIALS", "true")
        .env("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", "yes")
        .env("WEBAUTHN_EXISTING_USER_ENROLLMENT", "deny")
        .env("WEBAUTHN_COUNTER_POLICY", "lenient")
        .env("WEBAUTHN_REQUIRE_USER_VERIFICATION", "1")
        .env("WEBAUTHN_USER_VERIFICATION", "required")
        .env("WEBAUTHN_ATTESTATION", "direct")
        .env("WEBAUTHN_TIMEOUT_MS", "120000")
        .env("WEBAUTHN_ALGORITHMS", "-7,-8");
    let mut client = Client::spawn(&options);

    let cfg = config(&mut client);

    assert_eq!(cfg["allowCallerCredentials"], true);
    assert_eq!(cfg["allowExplicitChallenge"], true);
    assert_eq!(cfg["existingUserEnrollment"], "deny");
    assert_eq!(cfg["counterPolicy"], "lenient");
    assert_eq!(cfg["requireUserVerification"], true);
    assert_eq!(cfg["userVerification"], "required");
    assert_eq!(cfg["attestation"], "direct");
    assert_eq!(cfg["timeoutMs"], 120_000);
    assert_eq!(cfg["supportedAlgorithms"], json!(["ES256", "EdDSA"]));
    client.finish(Duration::from_secs(2));
}

#[test]
fn restricting_algorithms_refuses_a_passkey_with_another_algorithm() {
    let mut client = Client::spawn(&ServerOptions::new().env("WEBAUTHN_ALGORITHMS", "-7"));

    let refused = crate::flows::register(
        &mut client,
        &mut SoftAuthenticator::new(Alg::EdDsa),
        None,
        None,
    );
    let accepted = crate::flows::register(&mut client, &mut authenticator(), None, None);

    assert!(refused.is_error(), "{}", refused.raw);
    assert_eq!(accepted.ok()["stored"], true);
    client.finish(Duration::from_secs(2));
}

#[test]
fn file_values_apply_and_environment_overrides_them() {
    if !host_files_available("file_values_apply_and_environment_overrides_them") {
        return;
    }
    let dir = TempDir::new("config");
    std::fs::write(
        dir.join("config.json"),
        json!({
            "rpId": "file.example",
            "rpName": "From file",
            "origins": ["https://file.example"],
            "timeoutMs": 90_000,
            "counterPolicy": "lenient"
        })
        .to_string(),
    )
    .unwrap();
    let options = ServerOptions::bare()
        .arg("--config")
        .arg(&dir.path_str("config.json"))
        .env("WEBAUTHN_RP_ID", "env.example")
        .env("WEBAUTHN_ORIGINS", "https://env.example");
    let mut client = Client::spawn(&options);

    let cfg = config(&mut client);

    assert_eq!(cfg["rpId"], "env.example", "the environment wins");
    assert_eq!(cfg["origins"], json!(["https://env.example"]));
    assert_eq!(
        cfg["rpName"], "From file",
        "unset variables keep the file's value"
    );
    assert_eq!(cfg["timeoutMs"], 90_000);
    assert_eq!(cfg["counterPolicy"], "lenient");
    client.finish(Duration::from_secs(2));
}

#[test]
fn unreadable_missing_or_malformed_config_files_exit_78_with_a_clear_message() {
    if !host_files_available("unreadable_missing_or_malformed_config_files_exit_78") {
        return;
    }
    let dir = TempDir::new("badconfig");
    std::fs::write(dir.join("bad.json"), "{ \"rpId\": ").unwrap();
    std::fs::write(
        dir.join("unknown.json"),
        json!({ "rpId": "a.example", "rpName": "A", "origins": ["https://a.example"], "bogusKey": 1 })
            .to_string(),
    )
    .unwrap();

    for (file, fragment) in [
        ("missing.json", "onfig"),
        ("bad.json", "onfig"),
        ("unknown.json", "bogusKey"),
    ] {
        let run = run_cli(
            &ServerOptions::bare()
                .arg("--config")
                .arg(&dir.path_str(file)),
        );

        assert_eq!(run.code, Some(78), "{file}: {run:?}");
        assert_eq!(run.stdout, "", "{file}");
        assert!(run.stderr.contains(fragment), "{file}: {}", run.stderr);
    }
}

#[test]
fn invalid_values_are_rejected_at_startup_not_at_first_use() {
    for (var, value) in [
        ("WEBAUTHN_ORIGINS", "not-an-origin"),
        ("WEBAUTHN_ATTESTATION", "sometimes"),
        ("WEBAUTHN_COUNTER_POLICY", "relaxed"),
        ("WEBAUTHN_EXISTING_USER_ENROLLMENT", "maybe"),
        ("WEBAUTHN_ALLOW_CALLER_CREDENTIALS", "perhaps"),
        ("WEBAUTHN_TIMEOUT_MS", "5"),
        ("WEBAUTHN_ALGORITHMS", "-1"),
    ] {
        let run = run_cli(&ServerOptions::new().env(var, value));

        assert_eq!(run.code, Some(78), "{var}={value}: {run:?}");
        assert_eq!(run.stdout, "", "{var}");
        assert!(!run.stderr.trim().is_empty(), "{var}: no message");
        assert!(!run.stderr.contains("panicked"), "{var}: {}", run.stderr);
    }
}

#[test]
fn rp_id_must_match_the_origins() {
    let run = run_cli(
        &ServerOptions::new()
            .env("WEBAUTHN_RP_ID", "example.com")
            .env("WEBAUTHN_ORIGINS", "https://other.test"),
    );

    assert_eq!(run.code, Some(78), "{run:?}");
}

#[test]
fn android_origin_is_configurable_reported_and_accepted_in_a_registration() {
    let origins = format!("https://example.com,{ANDROID_ORIGIN}");
    let mut client = Client::spawn(&ServerOptions::new().env("WEBAUTHN_ORIGINS", &origins));
    assert_eq!(
        config(&mut client)["origins"],
        json!(["https://example.com", ANDROID_ORIGIN])
    );

    let from_fingerprint = client
        .tool(
            "webauthn_android_origin",
            &json!({ "fingerprint": FINGERPRINT }),
        )
        .ok();
    assert_eq!(from_fingerprint["origin"], ANDROID_ORIGIN);
    let from_origin = client
        .tool(
            "webauthn_android_origin",
            &json!({ "origin": ANDROID_ORIGIN }),
        )
        .ok();
    assert_eq!(from_origin["fingerprint"], FINGERPRINT);

    let android = Overrides {
        origin: Some(ANDROID_ORIGIN.to_owned()),
        ..Overrides::default()
    };
    let mut auth = authenticator();
    let registered = register_with(
        &mut client,
        &mut auth,
        None,
        "android-user",
        None,
        &android,
        &json!({}),
    )
    .ok();
    assert_eq!(registered["origin"], ANDROID_ORIGIN);
    assert_eq!(registered["stored"], true);
    assert_eq!(
        sign_in(&mut client, &mut auth).ok()["origin"],
        "https://example.com"
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn android_origin_not_in_the_config_is_refused() {
    let mut client = Client::start();
    let android = Overrides {
        origin: Some(ANDROID_ORIGIN.to_owned()),
        ..Overrides::default()
    };

    let reply = register_with(
        &mut client,
        &mut authenticator(),
        None,
        "android-user",
        None,
        &android,
        &json!({}),
    );

    let message = reply.expect_error("ORIGIN_MISMATCH");
    assert!(!message.contains("android:apk-key-hash"), "{message}");
    client.finish(Duration::from_secs(2));
}

#[test]
fn asset_links_document_matches_the_configured_rp_id() {
    let mut client = Client::start();

    let doc: Value = client
        .tool(
            "webauthn_build_asset_links",
            &json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": [FINGERPRINT] }] }),
        )
        .ok();

    assert_eq!(
        doc["url"],
        "https://example.com/.well-known/assetlinks.json"
    );
    assert_eq!(
        doc["assetlinks"][0]["target"]["package_name"],
        "com.example.app"
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn guide_and_error_code_resources_are_readable_markdown() {
    let mut client = Client::start();

    for (uri, needle) in [
        ("webauthn://guide", "webauthn_"),
        ("webauthn://error-codes", "ENROLLMENT_NOT_AUTHORIZED"),
        ("webauthn://error-codes", "STORE_LIMIT_REACHED"),
        ("webauthn://config", "existingUserEnrollment"),
    ] {
        let reply = client.modern("resources/read", &json!({ "uri": uri }));

        let text = reply["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(text.contains(needle), "{uri} lacks {needle}: {reply}");
    }
    let missing = client.modern("resources/read", &json!({ "uri": "webauthn://nope" }));
    assert_eq!(missing["error"]["code"], -32602);
    client.finish(Duration::from_secs(2));
}

#[test]
fn a_non_default_rp_id_is_used_in_options_and_a_passkey_for_another_rp_is_refused() {
    let options = ServerOptions::new()
        .env("WEBAUTHN_RP_ID", "login.example.net")
        .env("WEBAUTHN_ORIGINS", "https://login.example.net");
    let mut client = Client::spawn(&options);
    let mut auth = authenticator();

    let started = client
        .tool(
            "webauthn_generate_registration_options",
            &json!({ "user": { "name": "x" } }),
        )
        .ok();

    assert_eq!(started["options"]["rp"]["id"], "login.example.net");
    // The software authenticator signs for example.com, so the server must refuse it.
    let refused = crate::flows::register(&mut client, &mut auth, None, None);
    assert!(refused.is_error());
    client.finish(Duration::from_secs(2));
}

#[test]
fn get_config_reports_store_usage_and_limits() {
    let mut client = Client::start();
    let mut auth = authenticator();
    crate::flows::first_passkey(&mut client, &mut auth);
    let before = config(&mut client);
    assert_eq!(before["tombstonedUsers"], 0, "{before}");
    assert_eq!(before["maxRevokedCredentials"], 10_000);
    assert_eq!(before["maxTombstonedUsers"], 10_000);

    crate::flows::delete(&mut client, &auth).ok();

    let after = config(&mut client);
    assert_eq!(after["revokedCredentials"], 1);
    assert_eq!(
        after["tombstonedUsers"], 1,
        "the owner was tombstoned: {after}"
    );
    client.finish(Duration::from_secs(2));
}
