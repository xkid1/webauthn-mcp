//! Over-limit inputs must be rejected with a clear error: documented limits (schema and source
//! constants) and values far beyond any sane size. `resilience()` holds the inputs that have
//! no documented limit and only need to be handled gracefully.

use serde_json::{Value, json};
use webauthn_mcp::utils::base64url;

use crate::harness::{
    ANDROID, ASSET_LINKS, Case, DELETE, Expect, FINGERPRINT, GEN_AUTH, GEN_REG, GET_CONFIG,
    INSPECT, LIST, OVERSIZED_FIELD_BYTES as BIG, VERIFY_AUTH, VERIFY_REG,
    android_origin_for_fingerprint, padding, with, with_nested,
};

fn descriptors(n: usize) -> Vec<Value> {
    (0..n).map(|_| json!({ "id": "AQIDBA" })).collect()
}

pub fn cases() -> Vec<Case> {
    let mut cases = gen_reg();
    cases.extend(gen_auth());
    cases.extend(verify());
    cases.extend(read_only());
    cases
}

fn gen_reg() -> Vec<Case> {
    vec![
        Case::oversized(
            GEN_REG,
            "user.name 257 chars",
            |_| json!({ "user": { "name": padding(257) } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.name 512 KiB",
            |_| json!({ "user": { "name": padding(BIG) } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.name empty",
            |_| json!({ "user": { "name": "" } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.name whitespace only",
            |_| json!({ "user": { "name": "   " } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.displayName 257 chars",
            |_| json!({ "user": { "name": "x", "displayName": padding(257) } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.id 65 bytes",
            |_| json!({ "user": { "name": "x", "id": base64url::encode(&[7u8; 65]) } }),
        ),
        Case::oversized(
            GEN_REG,
            "user.id 512 KiB base64url",
            |_| json!({ "user": { "name": "x", "id": padding(BIG) } }),
        ),
        Case::oversized(
            GEN_REG,
            "excludeCredentials 257 entries",
            |_| json!({ "user": { "name": "x" }, "excludeCredentials": descriptors(257) }),
        ),
        Case::oversized(
            GEN_REG,
            "timeoutMs 600001",
            |_| json!({ "user": { "name": "x" }, "timeoutMs": 600_001 }),
        ),
        Case::oversized(
            GEN_REG,
            "timeoutMs 9999",
            |_| json!({ "user": { "name": "x" }, "timeoutMs": 9_999 }),
        ),
        Case::oversized(
            GEN_REG,
            "timeoutMs beyond u64",
            |_| json!({ "user": { "name": "x" }, "timeoutMs": 1.0e30 }),
        ),
    ]
}

fn gen_auth() -> Vec<Case> {
    vec![
        Case::oversized(
            GEN_AUTH,
            "allowCredentials 257 entries",
            |_| json!({ "allowCredentials": descriptors(257) }),
        ),
        Case::oversized(
            GEN_AUTH,
            "timeoutMs 600001",
            |_| json!({ "timeoutMs": 600_001 }),
        ),
        Case::oversized(
            GEN_AUTH,
            "timeoutMs 9999",
            |_| json!({ "timeoutMs": 9_999 }),
        ),
        // User handles are documented as <= 64 bytes (tools.rs `user.id`, registration.rs).
        Case::oversized(
            GEN_AUTH,
            "userId 512 KiB",
            |_| json!({ "userId": padding(BIG) }),
        ),
    ]
}

fn verify() -> Vec<Case> {
    vec![
        Case::oversized(VERIFY_REG, "ceremonyId 512 KiB", |fx| {
            with(
                fx.verify_registration_args(),
                "ceremonyId",
                json!(padding(BIG)),
            )
        })
        .expect(Expect::ToolError(
            webauthn_mcp::ErrorCode::ChallengeNotFound,
        )),
        Case::oversized(VERIFY_REG, "response.clientDataJSON 512 KiB", |fx| {
            let mut args = fx.verify_registration_args();
            args["response"]["response"]["clientDataJSON"] = json!(padding(BIG));
            args
        })
        .expect(Expect::AnyToolError),
        Case::oversized(VERIFY_REG, "response.attestationObject 512 KiB", |fx| {
            let mut args = fx.verify_registration_args();
            args["response"]["response"]["attestationObject"] = json!(padding(BIG));
            args
        })
        .expect(Expect::AnyToolError),
        Case::oversized(VERIFY_AUTH, "ceremonyId 512 KiB", |fx| {
            with(
                fx.verify_authentication_args(),
                "ceremonyId",
                json!(padding(BIG)),
            )
        })
        .expect(Expect::ToolError(
            webauthn_mcp::ErrorCode::ChallengeNotFound,
        )),
        Case::oversized(VERIFY_AUTH, "response.signature 512 KiB", |fx| {
            let mut args = fx.verify_authentication_args();
            args["response"]["response"]["signature"] = json!(padding(BIG));
            args
        })
        .expect(Expect::AnyToolError),
        Case::oversized(VERIFY_AUTH, "credential.counter above u32", |fx| {
            with_nested(
                fx.verify_authentication_args(),
                "credential",
                "counter",
                json!(u64::from(u32::MAX) + 1),
            )
        }),
        Case::oversized(VERIFY_AUTH, "credential.publicKey 512 KiB", |fx| {
            with_nested(
                fx.verify_authentication_args(),
                "credential",
                "publicKey",
                json!(padding(BIG)),
            )
        })
        .expect(Expect::AnyToolError),
    ]
}

fn read_only() -> Vec<Case> {
    vec![
        Case::oversized(
            LIST,
            "userId 512 KiB",
            |_| json!({ "userId": padding(BIG) }),
        ),
        // WebAuthn credential IDs are at most 1023 bytes.
        Case::oversized(
            DELETE,
            "credentialId 512 KiB",
            |_| json!({ "credentialId": padding(BIG) }),
        ),
        Case::oversized(
            INSPECT,
            "clientDataJSON 512 KiB",
            |_| json!({ "clientDataJSON": padding(BIG) }),
        ),
        Case::oversized(
            INSPECT,
            "attestationObject 512 KiB",
            |_| json!({ "attestationObject": padding(BIG) }),
        )
        .expect(Expect::AnyToolError),
        Case::oversized(
            INSPECT,
            "authenticatorData 512 KiB",
            |_| json!({ "authenticatorData": padding(BIG) }),
        )
        .expect(Expect::AnyToolError),
        Case::oversized(
            ANDROID,
            "fingerprint 512 KiB of hex",
            |_| json!({ "fingerprint": "ab".repeat(BIG / 2) }),
        ),
        // Valid `android:apk-key-hash:` prefix and valid base64url, so only the size is wrong.
        Case::oversized(
            ANDROID,
            "origin 512 KiB after a valid prefix",
            |_| json!({ "origin": format!("android:apk-key-hash:{}", padding(BIG)) }),
        ),
        Case::oversized(ASSET_LINKS, "33 apps", |_| {
            let apps: Vec<Value> = (0..33)
                .map(|_| json!({ "packageName": "com.example.app", "sha256CertFingerprints": [FINGERPRINT] }))
                .collect();
            json!({ "apps": apps })
        }),
        // "com." keeps the name format-valid, so only the size is wrong.
        Case::oversized(
            ASSET_LINKS,
            "packageName 512 KiB after a valid prefix",
            |_| json!({ "apps": [{ "packageName": format!("com.{}", padding(BIG)), "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::oversized(
            DELETE,
            "credentialId decoding to 1024 bytes",
            |_| json!({ "credentialId": base64url::encode(&[3u8; 1024]) }),
        ),
        Case::oversized(
            GEN_AUTH,
            "userId 65 bytes",
            |_| json!({ "userId": base64url::encode(&[7u8; 65]) }),
        ),
        Case::oversized(VERIFY_AUTH, "expectedUserHandle 65 bytes", |fx| {
            with(
                fx.verify_authentication_args(),
                "expectedUserHandle",
                json!(base64url::encode(&[7u8; 65])),
            )
        }),
        Case::oversized(VERIFY_AUTH, "response.userHandle 65 bytes", |fx| {
            let mut args = fx.verify_authentication_args();
            args["response"]["response"]["userHandle"] = json!(base64url::encode(&[7u8; 65]));
            args
        }),
        Case::oversized(
            LIST,
            "userId 65 bytes",
            |_| json!({ "userId": base64url::encode(&[7u8; 65]) }),
        ),
        Case::oversized(
            ASSET_LINKS,
            "packageName of 256 chars",
            |_| json!({ "apps": [{ "packageName": format!("com.{}", padding(252)), "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::oversized(
            ASSET_LINKS,
            "33 fingerprints",
            |_| json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": vec![FINGERPRINT; 33] }] }),
        ),
        Case::oversized(INSPECT, "two properties at once", |fx| {
            json!({
                "clientDataJSON": fx.reg_response["response"]["clientDataJSON"],
                "attestationObject": fx.reg_response["response"]["attestationObject"]
            })
        }),
        Case::oversized(
            ANDROID,
            "both fingerprint and origin",
            |_| json!({ "fingerprint": FINGERPRINT, "origin": android_origin_for_fingerprint() }),
        ),
        Case::oversized(
            GET_CONFIG,
            "unknown field carrying 512 KiB",
            |_| json!({ "padding": padding(BIG) }),
        ),
    ]
}

/// Inputs with no documented limit: success or a clear tool error are both acceptable, a
/// protocol failure, panic or empty reply is not.
pub fn resilience() -> Vec<Case> {
    vec![
        Case::resilience(
            ASSET_LINKS,
            "5000 fingerprints in one app",
            |_| json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": vec![FINGERPRINT; 5_000] }] }),
        ),
        Case::resilience(
            INSPECT,
            "10000-entry hints-like extension object in a response",
            |fx| {
                let mut response = fx.reg_response.clone();
                response["clientExtensionResults"] = json!(
                    (0..10_000)
                        .map(|i| (format!("k{i}"), json!(i)))
                        .collect::<serde_json::Map<_, _>>()
                );
                json!({ "registrationResponse": response })
            },
        ),
    ]
}
