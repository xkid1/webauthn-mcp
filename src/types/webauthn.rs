//! WebAuthn Level 3 JSON dictionaries (`PublicKeyCredential*JSON`), wire-compatible
//! with browsers, Android Credential Manager and the `@xkid1/webauthn` TS package.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::map_only::map_only_struct;

/// RFC 4648 §5 base64url without padding.
pub type Base64Url = String;

/// IANA COSE algorithm identifier.
pub type CoseAlgorithmIdentifier = i64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticatorTransport {
    Ble,
    Cable,
    Hybrid,
    Internal,
    Nfc,
    SmartCard,
    Usb,
}

impl AuthenticatorTransport {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "ble" => Self::Ble,
            "cable" => Self::Cable,
            "hybrid" => Self::Hybrid,
            "internal" => Self::Internal,
            "nfc" => Self::Nfc,
            "smart-card" => Self::SmartCard,
            "usb" => Self::Usb,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticatorAttachment {
    Platform,
    CrossPlatform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UserVerificationRequirement {
    Required,
    #[default]
    Preferred,
    Discouraged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResidentKeyRequirement {
    Required,
    Preferred,
    Discouraged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AttestationConveyancePreference {
    #[default]
    None,
    Indirect,
    Direct,
    Enterprise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicKeyCredentialHint {
    SecurityKey,
    ClientDevice,
    Hybrid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpEntity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntityJson {
    pub id: Base64Url,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubKeyCredParam {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: CoseAlgorithmIdentifier,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialDescriptorJson {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: Base64Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<AuthenticatorTransport>>,
}

map_only_struct! {
    /// Deserialises from a JSON object only (unknown keys rejected); see [`super::map_only`].
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct AuthenticatorSelectionCriteria {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub authenticator_attachment: Option<AuthenticatorAttachment>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub resident_key: Option<ResidentKeyRequirement>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub require_resident_key: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub user_verification: Option<UserVerificationRequirement>,
    }
}

impl AuthenticatorSelectionCriteria {
    /// Field-wise overlay: values in `other` win.
    #[must_use]
    pub fn merged(&self, other: &Self) -> Self {
        Self {
            authenticator_attachment: other
                .authenticator_attachment
                .or(self.authenticator_attachment),
            resident_key: other.resident_key.or(self.resident_key),
            require_resident_key: other.require_resident_key.or(self.require_resident_key),
            user_verification: other.user_verification.or(self.user_verification),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreationOptionsJson {
    pub rp: RpEntity,
    pub user: UserEntityJson,
    pub challenge: Base64Url,
    pub pub_key_cred_params: Vec<PubKeyCredParam>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub exclude_credentials: Vec<CredentialDescriptorJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_selection: Option<AuthenticatorSelectionCriteria>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub hints: Vec<PublicKeyCredentialHint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<AttestationConveyancePreference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestOptionsJson {
    pub challenge: Base64Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub allow_credentials: Vec<CredentialDescriptorJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<UserVerificationRequirement>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub hints: Vec<PublicKeyCredentialHint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// `AuthenticationExtensionsClientOutputsJSON`: a JSON object, or `null` / absent (both stored
/// as `Value::Null`). Arrays and scalars are rejected; the object's contents are not checked.
fn extension_outputs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
    let outputs: Option<Map<String, Value>> = Option::deserialize(deserializer)?;
    Ok(outputs.map_or(Value::Null, Value::Object))
}

map_only_struct! {
    /// `AuthenticatorAttestationResponseJSON`. Deserialises from a JSON object only; unknown
    /// fields are tolerated (forward compat).
    #[derive(Debug, Clone, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct AttestationResponseJson {
        #[serde(rename = "clientDataJSON")]
        pub client_data_json: Base64Url,
        pub attestation_object: Base64Url,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticator_data: Option<Base64Url>,
        /// Raw strings: unknown transports are dropped during verification, not rejected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transports: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub public_key_algorithm: Option<CoseAlgorithmIdentifier>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub public_key: Option<Base64Url>,
    }
}

map_only_struct! {
    /// `AuthenticatorAssertionResponseJSON`. Deserialises from a JSON object only; unknown
    /// fields are tolerated (forward compat).
    #[derive(Debug, Clone, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct AssertionResponseJson {
        #[serde(rename = "clientDataJSON")]
        pub client_data_json: Base64Url,
        pub authenticator_data: Base64Url,
        pub signature: Base64Url,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user_handle: Option<Base64Url>,
    }
}

map_only_struct! {
    /// `RegistrationResponseJSON`. Deserialises from a JSON object only (`response` and
    /// `clientExtensionResults` too); unknown fields are tolerated (forward compat).
    #[derive(Debug, Clone, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegistrationResponseJson {
        pub id: Base64Url,
        pub raw_id: Base64Url,
        #[serde(rename = "type")]
        pub kind: String,
        pub response: AttestationResponseJson,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticator_attachment: Option<String>,
        #[serde(default, deserialize_with = "extension_outputs")]
        pub client_extension_results: Value,
    }
}

map_only_struct! {
    /// `AuthenticationResponseJSON`. Deserialises from a JSON object only (`response` and
    /// `clientExtensionResults` too); unknown fields are tolerated (forward compat).
    #[derive(Debug, Clone, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct AuthenticationResponseJson {
        pub id: Base64Url,
        pub raw_id: Base64Url,
        #[serde(rename = "type")]
        pub kind: String,
        pub response: AssertionResponseJson,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticator_attachment: Option<String>,
        #[serde(default, deserialize_with = "extension_outputs")]
        pub client_extension_results: Value,
    }
}

/// Decoded `clientDataJSON` (WebAuthn §5.8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectedClientData {
    #[serde(rename = "type")]
    pub kind: String,
    pub challenge: Base64Url,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cross_origin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_origin: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn authenticator_selection_is_map_only_and_strict() {
        let ok: AuthenticatorSelectionCriteria =
            serde_json::from_value(json!({ "authenticatorAttachment": "platform" })).unwrap();
        assert_eq!(
            ok.authenticator_attachment,
            Some(AuthenticatorAttachment::Platform)
        );
        assert_eq!(
            serde_json::from_value::<AuthenticatorSelectionCriteria>(json!({})).unwrap(),
            AuthenticatorSelectionCriteria::default()
        );
        for bad in [
            json!([]),
            json!(["platform"]),
            json!(["platform", "required", true, "required"]),
            json!("platform"),
            json!({ "attachment": "platform" }),
        ] {
            assert!(
                serde_json::from_value::<AuthenticatorSelectionCriteria>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// Shape of `PublicKeyCredential.toJSON()` for `create()`, including fields this crate
    /// does not model (forward compat) and nulls browsers emit.
    fn registration_json() -> Value {
        json!({
            "id": "AQID",
            "rawId": "AQID",
            "type": "public-key",
            "response": {
                "clientDataJSON": "e30",
                "attestationObject": "oA",
                "authenticatorData": "AA",
                "transports": ["internal", "hybrid"],
                "publicKeyAlgorithm": -7,
                "publicKey": "AA",
                "futureField": { "x": 1 }
            },
            "authenticatorAttachment": "platform",
            "clientExtensionResults": { "credProps": { "rk": true } },
            "futureTopLevel": []
        })
    }

    /// Shape of `PublicKeyCredential.toJSON()` for `get()`.
    fn authentication_json() -> Value {
        json!({
            "id": "AQID",
            "rawId": "AQID",
            "type": "public-key",
            "response": {
                "clientDataJSON": "e30",
                "authenticatorData": "AA",
                "signature": "AA",
                "userHandle": null,
                "attestationObject": null
            },
            "authenticatorAttachment": null,
            "clientExtensionResults": {}
        })
    }

    #[test]
    fn browser_registration_json_parses() {
        let r: RegistrationResponseJson = serde_json::from_value(registration_json()).unwrap();
        assert_eq!(r.response.public_key_algorithm, Some(-7));
        assert_eq!(
            r.client_extension_results,
            json!({ "credProps": { "rk": true } })
        );
        let text = serde_json::to_string(&registration_json()).unwrap();
        let from_text: RegistrationResponseJson = serde_json::from_str(&text).unwrap();
        assert_eq!(from_text, r);
    }

    #[test]
    fn browser_authentication_json_parses() {
        let a: AuthenticationResponseJson = serde_json::from_value(authentication_json()).unwrap();
        assert_eq!(a.response.user_handle, None);
        assert_eq!(a.authenticator_attachment, None);
        assert_eq!(a.client_extension_results, json!({}));
    }

    #[test]
    fn responses_round_trip_through_serialize() {
        let r: RegistrationResponseJson = serde_json::from_value(registration_json()).unwrap();
        let again: RegistrationResponseJson =
            serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(again, r);
        let a: AuthenticationResponseJson = serde_json::from_value(authentication_json()).unwrap();
        let again: AuthenticationResponseJson =
            serde_json::from_value(serde_json::to_value(&a).unwrap()).unwrap();
        assert_eq!(again, a);
    }

    #[test]
    fn extension_results_absent_or_null_is_null() {
        for set in [None, Some(Value::Null)] {
            let mut value = authentication_json();
            let object = value.as_object_mut().unwrap();
            object.remove("clientExtensionResults");
            if let Some(v) = set {
                object.insert("clientExtensionResults".into(), v);
            }
            let a: AuthenticationResponseJson = serde_json::from_value(value).unwrap();
            assert_eq!(a.client_extension_results, Value::Null);
        }
    }

    fn positional(value: &Value) -> Value {
        json!([
            value["id"],
            value["rawId"],
            value["type"],
            value["response"]
        ])
    }

    #[test]
    fn registration_response_is_map_only() {
        let good = registration_json();
        let r = &good["response"];
        let mut bad = vec![positional(&good), json!([]), json!("x")];
        for nested in [
            json!([r["clientDataJSON"], r["attestationObject"]]),
            json!([]),
        ] {
            let mut v = good.clone();
            v["response"] = nested;
            bad.push(v);
        }
        for ext in [
            json!([]),
            json!([{ "credProps": { "rk": true } }]),
            json!("x"),
            json!(1),
        ] {
            let mut v = good.clone();
            v["clientExtensionResults"] = ext;
            bad.push(v);
        }
        for value in bad {
            assert!(
                serde_json::from_value::<RegistrationResponseJson>(value.clone()).is_err(),
                "{value}"
            );
            let text = value.to_string();
            assert!(
                serde_json::from_str::<RegistrationResponseJson>(&text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn authentication_response_is_map_only() {
        let good = authentication_json();
        let r = &good["response"];
        let mut bad = vec![positional(&good), json!([]), json!(null)];
        for nested in [
            json!([r["clientDataJSON"], r["authenticatorData"], r["signature"]]),
            json!([]),
        ] {
            let mut v = good.clone();
            v["response"] = nested;
            bad.push(v);
        }
        for ext in [json!([]), json!(true)] {
            let mut v = good.clone();
            v["clientExtensionResults"] = ext;
            bad.push(v);
        }
        for value in bad {
            assert!(
                serde_json::from_value::<AuthenticationResponseJson>(value.clone()).is_err(),
                "{value}"
            );
            let text = value.to_string();
            assert!(
                serde_json::from_str::<AuthenticationResponseJson>(&text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn nested_response_types_are_map_only() {
        assert!(serde_json::from_value::<AttestationResponseJson>(json!(["e30", "oA"])).is_err());
        assert!(
            serde_json::from_value::<AssertionResponseJson>(json!(["e30", "AA", "AA"])).is_err()
        );
    }

    #[test]
    fn authenticator_selection_serialises_unchanged() {
        let value = AuthenticatorSelectionCriteria {
            resident_key: Some(ResidentKeyRequirement::Required),
            require_resident_key: Some(true),
            ..AuthenticatorSelectionCriteria::default()
        };
        assert_eq!(
            serde_json::to_value(&value).unwrap(),
            json!({ "residentKey": "required", "requireResidentKey": true })
        );
    }
}
