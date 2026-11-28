//! Valid input must succeed, including every documented boundary value.

use serde_json::{Value, json};
use webauthn_mcp::utils::base64url;

use crate::harness::{
    ANDROID, ASSET_LINKS, Case, DELETE, FINGERPRINT, Fixture, GEN_AUTH, GEN_REG, GET_CONFIG,
    INSPECT, LIST, VERIFY_AUTH, VERIFY_REG, android_origin_for_fingerprint, padding, with,
};

fn deleted_is_false(v: &Value) -> Result<(), String> {
    if v["deleted"] == json!(false) {
        Ok(())
    } else {
        Err(format!(
            "expected deleted:false for an unknown credential, got {v}"
        ))
    }
}

fn descriptors(n: usize) -> Vec<Value> {
    (0..n).map(|_| json!({ "id": "AQIDBA" })).collect()
}

pub fn cases() -> Vec<Case> {
    vec![
        Case::valid(
            GEN_REG,
            "minimal user",
            |_| json!({ "user": { "name": "carol@example.com" } }),
        ),
        Case::valid(GEN_REG, "all optional fields", |_| {
            json!({
                "user": { "id": "dXNlci0xMjM", "name": "carol", "displayName": "Carol" },
                "excludeCredentials": [{ "id": "AQIDBA", "transports": ["usb"] }],
                "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
                "attestation": "none",
                "hints": ["security-key"],
                "timeoutMs": 60_000,
                "extensions": { "credProps": true }
            })
        }),
        Case::valid(
            GEN_REG,
            "boundary: 256-char user.name",
            |_| json!({ "user": { "name": padding(256) } }),
        ),
        Case::valid(
            GEN_REG,
            "boundary: 64-byte user.id",
            |_| json!({ "user": { "name": "x", "id": base64url::encode(&[7u8; 64]) } }),
        ),
        Case::valid(
            GEN_REG,
            "boundary: 256 excludeCredentials",
            |_| json!({ "user": { "name": "x" }, "excludeCredentials": descriptors(256) }),
        ),
        Case::valid(
            GEN_REG,
            "boundary: timeoutMs 10000",
            |_| json!({ "user": { "name": "x" }, "timeoutMs": 10_000 }),
        ),
        Case::valid(
            GEN_REG,
            "boundary: timeoutMs 600000",
            |_| json!({ "user": { "name": "x" }, "timeoutMs": 600_000 }),
        ),
        Case::valid(
            VERIFY_REG,
            "ceremony + response",
            Fixture::verify_registration_args,
        ),
        Case::valid(GEN_AUTH, "no arguments", |_| json!({})),
        Case::valid(GEN_AUTH, "all optional fields", |_| {
            json!({
                "allowCredentials": [{ "id": "AQIDBA" }],
                "userVerification": "preferred",
                "hints": ["hybrid"],
                "timeoutMs": 10_000,
                "extensions": {}
            })
        }),
        Case::valid(
            GEN_AUTH,
            "boundary: 256 allowCredentials",
            |_| json!({ "allowCredentials": descriptors(256) }),
        ),
        Case::valid(
            GEN_AUTH,
            "boundary: timeoutMs 600000",
            |_| json!({ "timeoutMs": 600_000 }),
        ),
        Case::valid(
            VERIFY_AUTH,
            "ceremony + explicit credential",
            Fixture::verify_authentication_args,
        ),
        Case::valid(LIST, "no filter", |_| json!({})),
        Case::valid(LIST, "user filter", |_| json!({ "userId": "dXNlci0xMjM" })),
        Case::valid(
            DELETE,
            "unknown credential id reports deleted:false",
            |fx| json!({ "credentialId": fx.auth.id() }),
        )
        .check(deleted_is_false),
        Case::valid(
            INSPECT,
            "registrationResponse",
            |fx| json!({ "registrationResponse": fx.reg_response }),
        ),
        Case::valid(
            INSPECT,
            "authenticationResponse",
            |fx| json!({ "authenticationResponse": fx.assertion }),
        ),
        Case::valid(
            INSPECT,
            "attestationObject",
            |fx| json!({ "attestationObject": fx.reg_response["response"]["attestationObject"] }),
        ),
        Case::valid(
            INSPECT,
            "authenticatorData",
            |fx| json!({ "authenticatorData": fx.assertion["response"]["authenticatorData"] }),
        ),
        Case::valid(
            INSPECT,
            "clientDataJSON",
            |fx| json!({ "clientDataJSON": fx.reg_response["response"]["clientDataJSON"] }),
        ),
        Case::valid(
            ANDROID,
            "fingerprint",
            |_| json!({ "fingerprint": FINGERPRINT }),
        ),
        Case::valid(
            ANDROID,
            "origin",
            |_| json!({ "origin": android_origin_for_fingerprint() }),
        )
        .check(|v| {
            if v["fingerprint"] == json!(FINGERPRINT) {
                Ok(())
            } else {
                Err(format!("origin did not round-trip to the fingerprint: {v}"))
            }
        }),
        Case::valid(
            ASSET_LINKS,
            "one app",
            |_| json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::valid(ASSET_LINKS, "boundary: 32 apps", |_| {
            let apps: Vec<Value> = (0..32)
                .map(|_| json!({ "packageName": "com.example.app", "sha256CertFingerprints": [FINGERPRINT] }))
                .collect();
            json!({ "apps": apps })
        }),
        Case::valid(
            GEN_REG,
            "boundary: displayName exactly 256 chars",
            |_| json!({ "user": { "name": "x", "displayName": padding(256) } }),
        ),
        Case::valid(
            DELETE,
            "boundary: credentialId decoding to 1023 bytes",
            |_| json!({ "credentialId": base64url::encode(&[3u8; 1023]) }),
        )
        .check(deleted_is_false),
        Case::valid(
            ASSET_LINKS,
            "boundary: packageName of 255 chars",
            |_| json!({ "apps": [{ "packageName": format!("com.{}", padding(251)), "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::valid(
            ASSET_LINKS,
            "boundary: 32 fingerprints",
            |_| json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": vec![FINGERPRINT; 32] }] }),
        ),
        Case::valid(
            GEN_AUTH,
            "boundary: 64-byte userId",
            |_| json!({ "userId": base64url::encode(&[7u8; 64]) }),
        ),
        Case::valid(VERIFY_AUTH, "boundary: 64-byte expectedUserHandle", |fx| {
            // The assertion's own claim must agree with the declared owner.
            let handle = json!(base64url::encode(&[7u8; 64]));
            let mut args = with(
                fx.verify_authentication_args(),
                "expectedUserHandle",
                handle.clone(),
            );
            args["response"]["response"]["userHandle"] = handle;
            args
        }),
        Case::valid(VERIFY_AUTH, "boundary: 64-byte response.userHandle", |fx| {
            let mut args = fx.verify_authentication_args();
            args["response"]["response"]["userHandle"] = json!(base64url::encode(&[7u8; 64]));
            args
        }),
        Case::valid(
            LIST,
            "boundary: 64-byte userId",
            |_| json!({ "userId": base64url::encode(&[7u8; 64]) }),
        ),
        Case::valid(GET_CONFIG, "no arguments", |_| json!({})),
    ]
}
