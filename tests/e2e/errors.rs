//! Error UX: bad input of every kind gets a structured, non-leaking answer, and the same
//! process keeps serving afterwards.

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::process::{Client, ToolReply};

const MARKER: &str = "leak-marker-7f3a";

struct BadCall {
    tool: &'static str,
    label: &'static str,
    args: Value,
}

fn bad(tool: &'static str, label: &'static str, args: Value) -> BadCall {
    BadCall { tool, label, args }
}

/// A value of the wrong type that carries a marker, so an echo would be visible.
fn wrong() -> Value {
    json!({ MARKER: MARKER })
}

fn oversized() -> String {
    "Z".repeat(600_000)
}

fn bad_calls() -> Vec<BadCall> {
    let big = oversized();
    let unknown = json!({ "definitelyNotAnArgument": MARKER });
    let with_unknown = |mut base: Value| {
        base["definitelyNotAnArgument"] = json!(MARKER);
        base
    };
    vec![
        bad(
            "webauthn_generate_registration_options",
            "missing user",
            json!({}),
        ),
        bad(
            "webauthn_generate_registration_options",
            "user of the wrong type",
            json!({ "user": wrong() }),
        ),
        bad(
            "webauthn_generate_registration_options",
            "user as positional array",
            json!({ "user": [null, MARKER] }),
        ),
        bad(
            "webauthn_generate_registration_options",
            "oversized name",
            json!({ "user": { "name": big } }),
        ),
        bad(
            "webauthn_generate_registration_options",
            "unknown field",
            with_unknown(json!({ "user": { "name": "a" } })),
        ),
        bad(
            "webauthn_generate_registration_options",
            "bad user id encoding",
            json!({ "user": { "id": "***", "name": "a" } }),
        ),
        bad(
            "webauthn_verify_registration",
            "missing everything",
            json!({}),
        ),
        bad(
            "webauthn_verify_registration",
            "ceremonyId of the wrong type",
            json!({ "ceremonyId": wrong(), "response": {} }),
        ),
        bad(
            "webauthn_verify_registration",
            "oversized ceremonyId",
            json!({ "ceremonyId": big, "response": {} }),
        ),
        bad(
            "webauthn_verify_registration",
            "unknown field",
            with_unknown(json!({ "ceremonyId": "x", "response": {} })),
        ),
        bad(
            "webauthn_verify_registration",
            "response is a string",
            json!({ "ceremonyId": "x", "response": MARKER }),
        ),
        bad(
            "webauthn_generate_authentication_options",
            "userId of the wrong type",
            json!({ "userId": wrong() }),
        ),
        bad(
            "webauthn_generate_authentication_options",
            "oversized userId",
            json!({ "userId": big }),
        ),
        bad(
            "webauthn_generate_authentication_options",
            "unknown field",
            unknown.clone(),
        ),
        bad(
            "webauthn_verify_authentication",
            "missing everything",
            json!({}),
        ),
        bad(
            "webauthn_verify_authentication",
            "response of the wrong type",
            json!({ "ceremonyId": "x", "response": [MARKER] }),
        ),
        bad(
            "webauthn_verify_authentication",
            "oversized expectedUserHandle",
            json!({ "ceremonyId": "x", "response": {}, "expectedUserHandle": big }),
        ),
        bad(
            "webauthn_verify_authentication",
            "unknown field",
            with_unknown(json!({ "ceremonyId": "x", "response": {} })),
        ),
        bad(
            "webauthn_list_credentials",
            "userId of the wrong type",
            json!({ "userId": wrong() }),
        ),
        bad(
            "webauthn_list_credentials",
            "oversized userId",
            json!({ "userId": big }),
        ),
        bad(
            "webauthn_list_credentials",
            "unknown field",
            unknown.clone(),
        ),
        bad(
            "webauthn_delete_credential",
            "missing credentialId",
            json!({}),
        ),
        bad(
            "webauthn_delete_credential",
            "credentialId of the wrong type",
            json!({ "credentialId": wrong() }),
        ),
        bad(
            "webauthn_delete_credential",
            "oversized credentialId",
            json!({ "credentialId": big }),
        ),
        bad(
            "webauthn_delete_credential",
            "unknown field",
            with_unknown(json!({ "credentialId": "AQID" })),
        ),
        bad("webauthn_inspect", "nothing to inspect", json!({})),
        bad(
            "webauthn_inspect",
            "attestationObject of the wrong type",
            json!({ "attestationObject": wrong() }),
        ),
        bad(
            "webauthn_inspect",
            "oversized authenticatorData",
            json!({ "authenticatorData": big }),
        ),
        bad("webauthn_inspect", "unknown field", unknown.clone()),
        bad(
            "webauthn_android_origin",
            "neither fingerprint nor origin",
            json!({}),
        ),
        bad(
            "webauthn_android_origin",
            "fingerprint of the wrong type",
            json!({ "fingerprint": wrong() }),
        ),
        bad(
            "webauthn_android_origin",
            "oversized fingerprint",
            json!({ "fingerprint": big }),
        ),
        bad(
            "webauthn_android_origin",
            "malformed fingerprint",
            json!({ "fingerprint": MARKER }),
        ),
        bad("webauthn_android_origin", "unknown field", unknown.clone()),
        bad("webauthn_build_asset_links", "missing apps", json!({})),
        bad(
            "webauthn_build_asset_links",
            "apps of the wrong type",
            json!({ "apps": wrong() }),
        ),
        bad(
            "webauthn_build_asset_links",
            "oversized package name",
            json!({ "apps": [{ "packageName": big, "sha256CertFingerprints": ["AA"] }] }),
        ),
        bad(
            "webauthn_build_asset_links",
            "unknown field",
            with_unknown(json!({ "apps": [] })),
        ),
        bad("webauthn_get_config", "unknown field", unknown),
    ]
}

fn assert_helpful_and_not_echoing(call: &BadCall, reply: &ToolReply) {
    let name = format!("[{} / {}]", call.tool, call.label);
    assert!(reply.is_error(), "{name} was accepted: {}", reply.raw);
    let code = reply.code();
    assert!(
        matches!(code.as_str(), "INVALID_INPUT" | "ENCODING_ERROR"),
        "{name} gave {code}: {}",
        reply.raw
    );
    let message = reply.message();
    assert!(
        message.len() > 8,
        "{name} message is not helpful: {message:?}"
    );
    assert!(
        message.len() < 1000,
        "{name} message is huge ({} bytes)",
        message.len()
    );
    let whole = reply.raw.to_string();
    assert!(!whole.contains(MARKER), "{name} echoes the input: {whole}");
    assert!(!whole.contains("ZZZZZZZZ"), "{name} echoes the input");
    assert_eq!(
        reply.raw["result"]["content"][0]["text"],
        format!("{code}: {message}"),
        "{name} text content differs from the structured error"
    );
}

#[test]
fn every_tool_answers_bad_input_with_a_structured_non_echoing_error_and_keeps_serving() {
    let mut client = Client::start();

    for call in bad_calls() {
        let reply = client.tool(call.tool, &call.args);

        assert_helpful_and_not_echoing(&call, &reply);
        let alive = client.tool("webauthn_get_config", &json!({}));
        assert_eq!(
            alive.ok()["rpId"],
            "example.com",
            "after [{} / {}]",
            call.tool,
            call.label
        );
    }
    let finished = client.finish(Duration::from_secs(2));
    assert!(finished.status.success());
    assert!(!finished.stderr.contains("panicked"), "{}", finished.stderr);
    assert!(
        !finished.stderr.contains(MARKER),
        "the log echoes input: {}",
        finished.stderr
    );
}

#[test]
fn missing_field_errors_name_the_missing_field() {
    let mut client = Client::start();
    let cases = [
        ("webauthn_generate_registration_options", json!({}), "user"),
        ("webauthn_delete_credential", json!({}), "credentialId"),
        (
            "webauthn_verify_registration",
            json!({ "ceremonyId": "x" }),
            "response",
        ),
        ("webauthn_build_asset_links", json!({}), "apps"),
    ];

    for (tool, args, field) in cases {
        let message = client.tool(tool, &args).expect_error("INVALID_INPUT");

        assert!(message.contains(field), "{tool}: {message}");
    }
    client.finish(Duration::from_secs(2));
}

#[test]
fn wrong_type_errors_say_what_type_was_expected() {
    let mut client = Client::start();

    for (tool, args) in [
        ("webauthn_list_credentials", json!({ "userId": 5 })),
        (
            "webauthn_delete_credential",
            json!({ "credentialId": true }),
        ),
        (
            "webauthn_generate_authentication_options",
            json!({ "userId": [1] }),
        ),
    ] {
        let message = client.tool(tool, &args).expect_error("INVALID_INPUT");

        assert!(message.contains("expected"), "{tool}: {message}");
    }
    client.finish(Duration::from_secs(2));
}

#[test]
fn unknown_tool_and_non_object_arguments_are_protocol_errors_naming_the_problem() {
    let mut client = Client::start();

    let unknown = client.tool_rpc("webauthn_rm_rf", &json!({}));
    let not_object = client.tool_rpc("webauthn_get_config", &json!([MARKER]));
    let no_name = client.modern("tools/call", &json!({ "arguments": {} }));

    assert_eq!(unknown["error"]["code"], -32602);
    assert!(
        unknown["error"]["message"]
            .as_str()
            .unwrap()
            .contains("webauthn_rm_rf")
    );
    assert_eq!(not_object["error"]["code"], -32602);
    assert!(!not_object.to_string().contains(MARKER));
    assert_eq!(no_name["error"]["code"], -32602);
    assert!(client.tool("webauthn_get_config", &json!({})).ok()["rpId"].is_string());
    client.finish(Duration::from_secs(2));
}

#[test]
fn inspect_decodes_garbage_without_trusting_it_or_crashing() {
    let mut client = Client::start();

    for value in ["AAAA", "gA", "/////", "o2NmbXRkbm9uZQ"] {
        let reply = client.tool("webauthn_inspect", &json!({ "attestationObject": value }));

        assert!(
            reply.is_error() || reply.ok().is_object(),
            "{value}: {}",
            reply.raw
        );
        assert!(!reply.raw.to_string().contains(MARKER));
    }
    assert!(client.tool("webauthn_get_config", &json!({})).ok()["rpId"].is_string());
    client.finish(Duration::from_secs(2));
}

#[test]
fn oversized_inspect_fields_are_invalid_input_naming_the_field() {
    let mut client = Client::start();
    let big = oversized();

    for field in ["attestationObject", "authenticatorData", "clientDataJSON"] {
        let message = client
            .tool("webauthn_inspect", &json!({ field: big }))
            .expect_error("INVALID_INPUT");

        assert!(message.contains(field), "{field}: {message}");
    }
    assert!(client.tool("webauthn_get_config", &json!({})).ok()["rpId"].is_string());
    client.finish(Duration::from_secs(2));
}

#[test]
fn enrollment_grant_of_the_wrong_length_says_exactly_16_bytes() {
    let mut client = Client::start();

    for bad in ["A".repeat(21), "A".repeat(23)] {
        let message = client
            .tool(
                "webauthn_generate_registration_options",
                &json!({ "user": { "name": "x@example.com" }, "enrollmentGrant": bad }),
            )
            .expect_error("INVALID_INPUT");

        assert!(message.contains("enrollmentGrant"), "{message}");
        assert!(message.contains("16 bytes"), "{message}");
        assert!(
            !message.contains("1..="),
            "the range is not exact: {message}"
        );
    }
    client.finish(Duration::from_secs(2));
}
