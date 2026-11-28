//! Library argument types deserialise from JSON objects only: a positional array (which serde
//! derives would otherwise accept) is rejected, so field order can never be abused.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use webauthn_mcp::types::{
    AuthenticationOptionsInput, CredentialDescriptorInput, RegistrationOptionsInput,
    StoredCredential, UserInput,
};

fn rejects_array<T: serde::de::DeserializeOwned>(array: Value) {
    assert!(array.is_array());
    let outcome = serde_json::from_value::<T>(array);
    assert!(outcome.is_err(), "a positional array was accepted");
}

#[test]
fn registration_options_input_rejects_a_positional_array() {
    rejects_array::<RegistrationOptionsInput>(json!([
        { "name": "alice@example.com" },
        [],
        null,
        null,
        null,
        null,
        null,
        null
    ]));
}

#[test]
fn registration_options_input_rejects_an_empty_array() {
    rejects_array::<RegistrationOptionsInput>(json!([]));
}

#[test]
fn authentication_options_input_rejects_a_positional_array() {
    rejects_array::<AuthenticationOptionsInput>(json!([[], null, null, null, null]));
}

#[test]
fn authentication_options_input_rejects_an_empty_array() {
    rejects_array::<AuthenticationOptionsInput>(json!([]));
}

#[test]
fn stored_credential_rejects_a_positional_array() {
    rejects_array::<StoredCredential>(json!(["AQID", "BAUG", 0, []]));
}

#[test]
fn nested_user_input_and_descriptor_reject_positional_arrays() {
    rejects_array::<UserInput>(json!([null, "alice@example.com", null]));
    rejects_array::<CredentialDescriptorInput>(json!(["AQID", []]));
}

#[test]
fn registration_options_input_accepts_an_object_with_a_grant() {
    let input: RegistrationOptionsInput = serde_json::from_value(json!({
        "user": { "name": "alice@example.com" },
        "enrollmentGrant": "AAAAAAAAAAAAAAAAAAAAAA"
    }))
    .unwrap();

    assert_eq!(
        input.enrollment_grant.as_deref(),
        Some("AAAAAAAAAAAAAAAAAAAAAA")
    );
}

#[test]
fn registration_options_input_without_a_grant_defaults_to_none() {
    let input: RegistrationOptionsInput =
        serde_json::from_value(json!({ "user": { "name": "alice@example.com" } })).unwrap();

    assert!(input.enrollment_grant.is_none());
}

#[test]
fn registration_options_input_rejects_unknown_fields() {
    let outcome = serde_json::from_value::<RegistrationOptionsInput>(json!({
        "user": { "name": "alice@example.com" },
        "enrollmentgrant": "x"
    }));

    assert!(outcome.is_err());
}

#[test]
fn authentication_options_input_and_stored_credential_accept_objects() {
    assert!(serde_json::from_value::<AuthenticationOptionsInput>(json!({})).is_ok());
    let credential: StoredCredential =
        serde_json::from_value(json!({ "id": "AQID", "publicKey": "BAUG", "counter": 3 })).unwrap();
    assert_eq!(credential.counter, 3);
    assert!(
        credential.transports.is_empty(),
        "transports default to none"
    );
}

#[test]
fn stored_credential_rejects_a_non_object_scalar() {
    for scalar in [json!(null), json!("AQID"), json!(5), json!(true)] {
        assert!(serde_json::from_value::<StoredCredential>(scalar).is_err());
    }
}
