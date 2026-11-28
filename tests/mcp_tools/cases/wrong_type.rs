//! Wrong JSON types, invalid enum values and positional-array (tuple-form) arguments must be
//! rejected with `INVALID_INPUT`.

use serde_json::{Value, json};

use crate::harness::{
    ANDROID, ASSET_LINKS, Case, DELETE, Expect, FINGERPRINT, GEN_AUTH, GEN_REG, INSPECT, LIST,
    VERIFY_AUTH, VERIFY_REG, with, with_nested,
};

const USER: fn() -> Value = || json!({ "name": "x" });

fn gen_reg_with(key: &str, value: Value) -> Value {
    with(json!({ "user": USER() }), key, value)
}

pub fn cases() -> Vec<Case> {
    let mut cases = gen_reg();
    cases.extend(verify_registration());
    cases.extend(gen_auth());
    cases.extend(verify_authentication());
    cases.extend(small_tools());
    cases
}

fn gen_reg() -> Vec<Case> {
    vec![
        Case::wrong_type(GEN_REG, "user is a string", |_| json!({ "user": "bob" })),
        Case::wrong_type(GEN_REG, "user is an empty array", |_| json!({ "user": [] })),
        Case::wrong_type(
            GEN_REG,
            "user.name is a number",
            |_| json!({ "user": { "name": 42 } }),
        ),
        Case::wrong_type(
            GEN_REG,
            "user.name is an array",
            |_| json!({ "user": { "name": ["a"] } }),
        ),
        Case::wrong_type(GEN_REG, "excludeCredentials is an object", |_| {
            gen_reg_with("excludeCredentials", json!({}))
        }),
        Case::wrong_type(GEN_REG, "excludeCredentials entries are strings", |_| {
            gen_reg_with("excludeCredentials", json!(["AQID"]))
        }),
        Case::wrong_type(GEN_REG, "timeoutMs is a string", |_| {
            gen_reg_with("timeoutMs", json!("30000"))
        }),
        Case::wrong_type(GEN_REG, "timeoutMs is fractional", |_| {
            gen_reg_with("timeoutMs", json!(30000.5))
        }),
        Case::wrong_type(GEN_REG, "hints is a string", |_| {
            gen_reg_with("hints", json!("security-key"))
        }),
        Case::wrong_type(GEN_REG, "authenticatorSelection is a string", |_| {
            gen_reg_with("authenticatorSelection", json!("platform"))
        }),
        Case::wrong_type(GEN_REG, "extensions is a string", |_| {
            gen_reg_with("extensions", json!("credProps"))
        }),
        // Invalid enum values.
        Case::wrong_type(GEN_REG, "attestation is not in the enum", |_| {
            gen_reg_with("attestation", json!("always"))
        }),
        Case::wrong_type(GEN_REG, "attestation is a number", |_| {
            gen_reg_with("attestation", json!(1))
        }),
        Case::wrong_type(GEN_REG, "hints entry is not in the enum", |_| {
            gen_reg_with("hints", json!(["usb-stick"]))
        }),
        Case::wrong_type(
            GEN_REG,
            "authenticatorSelection.userVerification is not in the enum",
            |_| {
                gen_reg_with(
                    "authenticatorSelection",
                    json!({ "userVerification": "always" }),
                )
            },
        ),
        Case::wrong_type(
            GEN_REG,
            "authenticatorSelection.residentKey is not in the enum",
            |_| {
                gen_reg_with(
                    "authenticatorSelection",
                    json!({ "residentKey": "sometimes" }),
                )
            },
        ),
        Case::wrong_type(
            GEN_REG,
            "authenticatorSelection.authenticatorAttachment is not in the enum",
            |_| {
                gen_reg_with(
                    "authenticatorSelection",
                    json!({ "authenticatorAttachment": "usb" }),
                )
            },
        ),
        Case::wrong_type(
            GEN_REG,
            "authenticatorSelection.requireResidentKey is a string",
            |_| {
                gen_reg_with(
                    "authenticatorSelection",
                    json!({ "requireResidentKey": "yes" }),
                )
            },
        ),
        // Positional (tuple-form) arrays: well-formed in field order, but arrays are not objects.
        Case::wrong_type(
            GEN_REG,
            "positional array: user [id, name, displayName]",
            |_| json!({ "user": [null, "x", null] }),
        ),
        Case::wrong_type(
            GEN_REG,
            "positional array: excludeCredentials entry [id]",
            |_| gen_reg_with("excludeCredentials", json!([["AQID"]])),
        ),
        Case::wrong_type(
            GEN_REG,
            "positional array: excludeCredentials entry [id, transports]",
            |_| gen_reg_with("excludeCredentials", json!([["AQID", []]])),
        ),
        Case::wrong_type(
            GEN_REG,
            "positional array: authenticatorSelection [attachment]",
            |_| gen_reg_with("authenticatorSelection", json!(["platform"])),
        ),
        Case::wrong_type(GEN_REG, "empty array: authenticatorSelection", |_| {
            gen_reg_with("authenticatorSelection", json!([]))
        }),
    ]
}

fn verify_registration() -> Vec<Case> {
    vec![
        Case::wrong_type(VERIFY_REG, "response is a string", |fx| {
            with(fx.verify_registration_args(), "response", json!("nope"))
        }),
        Case::wrong_type(VERIFY_REG, "response is an empty array", |fx| {
            with(fx.verify_registration_args(), "response", json!([]))
        }),
        Case::wrong_type(VERIFY_REG, "response.id is a number", |fx| {
            let mut args = fx.verify_registration_args();
            args["response"]["id"] = json!(5);
            args
        }),
        Case::wrong_type(VERIFY_REG, "ceremonyId is a number", |fx| {
            with(fx.verify_registration_args(), "ceremonyId", json!(42))
        }),
        Case::wrong_type(VERIFY_REG, "store is a string", |fx| {
            with(fx.verify_registration_args(), "store", json!("yes"))
        }),
        Case::wrong_type(VERIFY_REG, "requireUserVerification is a number", |fx| {
            with(
                fx.verify_registration_args(),
                "requireUserVerification",
                json!(1),
            )
        }),
        Case::wrong_type(
            VERIFY_REG,
            "positional array: response [id, rawId, type, response]",
            |fx| {
                let r = &fx.reg_response;
                let positional = json!([r["id"], r["rawId"], r["type"], r["response"]]);
                with(fx.verify_registration_args(), "response", positional)
            },
        ),
    ]
}

fn gen_auth() -> Vec<Case> {
    vec![
        Case::wrong_type(GEN_AUTH, "userId is a number", |_| json!({ "userId": 42 })),
        Case::wrong_type(
            GEN_AUTH,
            "allowCredentials is an object",
            |_| json!({ "allowCredentials": {} }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "allowCredentials entries are numbers",
            |_| json!({ "allowCredentials": [1] }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "userVerification is a number",
            |_| json!({ "userVerification": 5 }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "userVerification is not in the enum",
            |_| json!({ "userVerification": "always" }),
        ),
        Case::wrong_type(GEN_AUTH, "hints is an object", |_| json!({ "hints": {} })),
        Case::wrong_type(
            GEN_AUTH,
            "hints entry is not in the enum",
            |_| json!({ "hints": ["usb-stick"] }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "timeoutMs is negative",
            |_| json!({ "timeoutMs": -1 }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "extensions is an array",
            |_| json!({ "extensions": [] }),
        ),
        Case::wrong_type(
            GEN_AUTH,
            "positional array: allowCredentials entry [id, transports]",
            |_| json!({ "allowCredentials": [["AQID", []]] }),
        ),
    ]
}

fn verify_authentication() -> Vec<Case> {
    vec![
        Case::wrong_type(VERIFY_AUTH, "response is a string", |fx| {
            with(fx.verify_authentication_args(), "response", json!("nope"))
        }),
        Case::wrong_type(VERIFY_AUTH, "credential is a string", |fx| {
            with(fx.verify_authentication_args(), "credential", json!("nope"))
        }),
        Case::wrong_type(VERIFY_AUTH, "credential.counter is a string", |fx| {
            with_nested(
                fx.verify_authentication_args(),
                "credential",
                "counter",
                json!("0"),
            )
        }),
        Case::wrong_type(VERIFY_AUTH, "credential.counter is negative", |fx| {
            with_nested(
                fx.verify_authentication_args(),
                "credential",
                "counter",
                json!(-1),
            )
        }),
        Case::wrong_type(VERIFY_AUTH, "credential.transports is a string", |fx| {
            with_nested(
                fx.verify_authentication_args(),
                "credential",
                "transports",
                json!("usb"),
            )
        }),
        Case::wrong_type(VERIFY_AUTH, "expectedUserHandle is a number", |fx| {
            with(
                fx.verify_authentication_args(),
                "expectedUserHandle",
                json!(5),
            )
        }),
        Case::wrong_type(VERIFY_AUTH, "ceremonyId is an array", |fx| {
            with(fx.verify_authentication_args(), "ceremonyId", json!(["a"]))
        }),
        Case::wrong_type(
            VERIFY_AUTH,
            "positional array: credential [id, publicKey, counter]",
            |fx| {
                let c = &fx.credential;
                let positional = json!([c["id"], c["publicKey"], c["counter"]]);
                with(fx.verify_authentication_args(), "credential", positional)
            },
        ),
        Case::wrong_type(
            VERIFY_AUTH,
            "positional array: credential [\"AQID\", \"AQID\", 0]",
            |fx| {
                with(
                    fx.verify_authentication_args(),
                    "credential",
                    json!(["AQID", "AQID", 0]),
                )
            },
        ),
        Case::wrong_type(
            VERIFY_AUTH,
            "positional array: response [id, rawId, type, response]",
            |fx| {
                let r = &fx.assertion;
                let positional = json!([r["id"], r["rawId"], r["type"], r["response"]]);
                with(fx.verify_authentication_args(), "response", positional)
            },
        ),
    ]
}

fn small_tools() -> Vec<Case> {
    vec![
        Case::wrong_type(LIST, "userId is a number", |_| json!({ "userId": 5 })),
        Case::wrong_type(LIST, "userId is an array", |_| json!({ "userId": ["a"] })),
        Case::wrong_type(LIST, "userId is an object", |_| json!({ "userId": {} })),
        Case::wrong_type(
            DELETE,
            "credentialId is a number",
            |_| json!({ "credentialId": 5 }),
        ),
        Case::wrong_type(
            DELETE,
            "credentialId is an array",
            |_| json!({ "credentialId": ["a"] }),
        ),
        Case::wrong_type(
            DELETE,
            "credentialId is null",
            |_| json!({ "credentialId": null }),
        ),
        Case::wrong_type(
            INSPECT,
            "registrationResponse is a string",
            |_| json!({ "registrationResponse": "x" }),
        ),
        Case::wrong_type(
            INSPECT,
            "attestationObject is a number",
            |_| json!({ "attestationObject": 5 }),
        ),
        Case::wrong_type(
            INSPECT,
            "authenticatorData is an array",
            |_| json!({ "authenticatorData": [] }),
        ),
        Case::wrong_type(
            INSPECT,
            "clientDataJSON is an object",
            |_| json!({ "clientDataJSON": {} }),
        ),
        Case::wrong_type(
            INSPECT,
            "clientDataJSON is not base64url",
            |_| json!({ "clientDataJSON": "***not base64***" }),
        )
        .expect(Expect::ToolError(webauthn_mcp::ErrorCode::EncodingError)),
        Case::wrong_type(
            INSPECT,
            "positional array: registrationResponse [id, rawId, type, response]",
            |fx| {
                let r = &fx.reg_response;
                json!({ "registrationResponse": [r["id"], r["rawId"], r["type"], r["response"]] })
            },
        ),
        Case::wrong_type(
            ANDROID,
            "fingerprint is a number",
            |_| json!({ "fingerprint": 5 }),
        ),
        Case::wrong_type(ANDROID, "origin is an array", |_| json!({ "origin": [] })),
        Case::wrong_type(
            ANDROID,
            "fingerprint is not hex",
            |_| json!({ "fingerprint": "zz:zz" }),
        )
        .expect(Expect::ToolError(webauthn_mcp::ErrorCode::EncodingError)),
        Case::wrong_type(ASSET_LINKS, "apps is an object", |_| json!({ "apps": {} })),
        Case::wrong_type(ASSET_LINKS, "apps is a string", |_| json!({ "apps": "x" })),
        Case::wrong_type(
            ASSET_LINKS,
            "apps entries are strings",
            |_| json!({ "apps": ["x"] }),
        ),
        Case::wrong_type(
            ASSET_LINKS,
            "packageName is a number",
            |_| json!({ "apps": [{ "packageName": 5, "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::wrong_type(
            ASSET_LINKS,
            "sha256CertFingerprints is a string",
            |_| json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": FINGERPRINT }] }),
        ),
        Case::wrong_type(
            ASSET_LINKS,
            "positional array: app [packageName, fingerprints, includeLoginCredentials]",
            |_| json!({ "apps": [["com.example.app", [FINGERPRINT], true]] }),
        ),
        Case::wrong_type(
            ASSET_LINKS,
            "positional array: app [packageName, fingerprints]",
            |_| json!({ "apps": [["com.example.app", [FINGERPRINT]]] }),
        ),
    ]
}
