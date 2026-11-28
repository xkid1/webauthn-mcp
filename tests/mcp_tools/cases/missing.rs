//! Missing required fields must be rejected with `INVALID_INPUT`.

use serde_json::json;

use crate::harness::{
    ANDROID, ASSET_LINKS, Case, DELETE, FINGERPRINT, GEN_REG, INSPECT, VERIFY_AUTH, VERIFY_REG,
};

pub fn cases() -> Vec<Case> {
    vec![
        Case::missing(GEN_REG, "no user", |_| json!({})),
        Case::missing(GEN_REG, "user without name", |_| json!({ "user": {} })),
        Case::missing(
            VERIFY_REG,
            "no response",
            |fx| json!({ "ceremonyId": fx.reg_ceremony }),
        ),
        Case::missing(
            VERIFY_REG,
            "neither ceremonyId nor expectedChallenge",
            |fx| json!({ "response": fx.reg_response }),
        ),
        Case::missing(
            VERIFY_REG,
            "both ceremonyId and expectedChallenge",
            |fx| json!({ "ceremonyId": fx.reg_ceremony, "expectedChallenge": fx.reg_challenge, "response": fx.reg_response }),
        ),
        Case::missing(
            VERIFY_REG,
            "response without id fields",
            |fx| json!({ "ceremonyId": fx.reg_ceremony, "response": {} }),
        ),
        Case::missing(
            VERIFY_AUTH,
            "no response",
            |fx| json!({ "ceremonyId": fx.authn_ceremony, "credential": fx.credential }),
        ),
        Case::missing(
            VERIFY_AUTH,
            "neither ceremonyId nor expectedChallenge",
            |fx| json!({ "response": fx.assertion, "credential": fx.credential }),
        ),
        Case::missing(VERIFY_AUTH, "credential without publicKey", |fx| {
            let mut args = fx.verify_authentication_args();
            args["credential"]
                .as_object_mut()
                .unwrap()
                .remove("publicKey");
            args
        }),
        Case::missing(VERIFY_AUTH, "credential without counter", |fx| {
            let mut args = fx.verify_authentication_args();
            args["credential"]
                .as_object_mut()
                .unwrap()
                .remove("counter");
            args
        }),
        Case::missing(DELETE, "no credentialId", |_| json!({})),
        Case::missing(INSPECT, "nothing to inspect", |_| json!({})),
        Case::missing(ANDROID, "neither fingerprint nor origin", |_| json!({})),
        Case::missing(ASSET_LINKS, "no apps", |_| json!({})),
        Case::missing(
            ASSET_LINKS,
            "app without fingerprints",
            |_| json!({ "apps": [{ "packageName": "com.example.app" }] }),
        ),
        Case::missing(
            ASSET_LINKS,
            "app without packageName",
            |_| json!({ "apps": [{ "sha256CertFingerprints": [FINGERPRINT] }] }),
        ),
        Case::missing(ASSET_LINKS, "empty apps array", |_| json!({ "apps": [] })),
    ]
}
