use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::cbor::CborValue;
use super::map_only::map_only_struct;
use super::webauthn::{
    AttestationConveyancePreference, AuthenticatorAttachment, AuthenticatorSelectionCriteria,
    AuthenticatorTransport, Base64Url, CoseAlgorithmIdentifier, PublicKeyCredentialHint,
    UserVerificationRequirement,
};

// ---------------------------------------------------------------------------
// Parsed authenticator structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorFlags {
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub attested_credential_data: bool,
    pub extension_data: bool,
    pub raw: u8,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// Raw COSE_Key bytes exactly as sent by the authenticator.
    pub credential_public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedAuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: AuthenticatorFlags,
    pub sign_count: u32,
    pub attested_credential_data: Option<AttestedCredentialData>,
    pub extensions: Option<CborValue>,
}

// ---------------------------------------------------------------------------
// Attestation
// ---------------------------------------------------------------------------

/// WebAuthn §6.5.4 attestation types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationType {
    None,
    #[serde(rename = "self")]
    SelfAttestation,
    Basic,
    AttCa,
    AnonCa,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationResult {
    pub kind: AttestationType,
    /// DER certificates from attStmt.x5c (leaf first).
    pub trust_path: Vec<Vec<u8>>,
    /// `true` only when the chain verified up to a configured trust anchor.
    pub trusted: bool,
}

// ---------------------------------------------------------------------------
// Configuration (as written in the JSON config file / env)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CounterPolicy {
    #[default]
    Strict,
    Lenient,
}

/// What happens when a registration targets a user who already has stored credentials, or
/// whose credentials were all deleted (a tombstoned user). There is deliberately no mode
/// that lets anyone add a credential to such a user without proof of possession.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExistingUserEnrollment {
    /// Require a single-use enrollment grant, issued by a successful sign-in with one of the
    /// user's stored credentials (default).
    #[default]
    Grant,
    /// Never add a credential to an existing or tombstoned user.
    Deny,
}

/// User-facing configuration. Every field except `rpId`, `rpName` and `origins` has a secure default.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelyingPartyConfig {
    pub rp_id: Option<String>,
    pub rp_name: Option<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub user_verification: Option<UserVerificationRequirement>,
    pub require_user_verification: Option<bool>,
    pub attestation: Option<AttestationConveyancePreference>,
    pub supported_algorithms: Option<Vec<CoseAlgorithmIdentifier>>,
    pub authenticator_selection: Option<AuthenticatorSelectionCriteria>,
    #[serde(default)]
    pub hints: Vec<PublicKeyCredentialHint>,
    pub challenge_size: Option<usize>,
    pub allow_cross_origin: Option<bool>,
    #[serde(default)]
    pub allowed_top_origins: Vec<String>,
    pub counter_policy: Option<CounterPolicy>,
    /// Paths to PEM or DER root certificates.
    #[serde(default)]
    pub trust_anchors: Vec<String>,
    pub require_trusted_attestation: Option<bool>,
    /// Optional JSON file for persisting registered credentials (created with 0600).
    pub credentials_file: Option<String>,
    /// Upper bound on outstanding ceremonies. Default 10 000.
    pub max_pending_ceremonies: Option<usize>,
    /// Let `finish_authentication` verify against a caller-supplied credential whose ID is
    /// not in the credential store. Default `false`: only stored credentials authenticate.
    pub allow_caller_credentials: Option<bool>,
    /// Policy for adding a credential to a user who has (or had) stored credentials.
    /// Default [`ExistingUserEnrollment::Grant`].
    pub existing_user_enrollment: Option<ExistingUserEnrollment>,
    /// Let the stateful relying party finish a ceremony with a caller-held challenge
    /// (`ChallengeSource::Explicit`, the MCP `expectedChallenge`) instead of a single-use
    /// `ceremonyId`. Default `false`: an explicit challenge has no expiry or single-use
    /// guarantee, so an observed assertion could be replayed.
    pub allow_explicit_challenge: Option<bool>,
}

// ---------------------------------------------------------------------------
// Ceremony inputs / outputs
// ---------------------------------------------------------------------------

map_only_struct! {
    /// `user` of the registration options. Deserialises from a JSON object only (unknown keys
    /// rejected); see [`super::map_only`].
    #[derive(Debug, Clone)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UserInput {
        /// Opaque base64url user handle (1..=64 bytes). Omit to generate one. Never use PII.
        pub id: Option<Base64Url>,
        /// 1..=256 characters.
        pub name: String,
        /// At most 256 characters; defaults to `name`.
        pub display_name: Option<String>,
    }
}

map_only_struct! {
    /// An `excludeCredentials` / `allowCredentials` entry. Deserialises from a JSON object
    /// only (unknown keys rejected); see [`super::map_only`].
    #[derive(Debug, Clone, Serialize, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CredentialDescriptorInput {
        /// base64url credential ID (1..=1023 bytes).
        pub id: Base64Url,
        #[serde(default)]
        pub transports: Vec<String>,
    }
}

map_only_struct! {
    /// Registration options request. Deserialises from a JSON object only (unknown keys
    /// rejected); see [`super::map_only`]. `Debug` redacts `enrollment_grant`.
    #[derive(Clone)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct RegistrationOptionsInput {
        pub user: UserInput,
        #[serde(default)]
        pub exclude_credentials: Vec<CredentialDescriptorInput>,
        pub authenticator_selection: Option<AuthenticatorSelectionCriteria>,
        pub attestation: Option<AttestationConveyancePreference>,
        pub hints: Option<Vec<PublicKeyCredentialHint>>,
        pub timeout_ms: Option<u64>,
        pub extensions: Option<Value>,
        /// Single-use enrollment grant (base64url) from a successful sign-in of `user.id`
        /// (`FinishedAuthentication::enrollment_grant`). Required by the stateful relying
        /// party to add a credential to a user who has (or had) stored credentials; when
        /// present it is always checked and consumed. Ignored by the stateless
        /// `generate_registration_options`.
        #[serde(default)]
        pub enrollment_grant: Option<String>,
    }
}

/// Redacts `enrollment_grant` (a bearer secret).
impl std::fmt::Debug for RegistrationOptionsInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationOptionsInput")
            .field("user", &self.user)
            .field("exclude_credentials", &self.exclude_credentials)
            .field("authenticator_selection", &self.authenticator_selection)
            .field("attestation", &self.attestation)
            .field("hints", &self.hints)
            .field("timeout_ms", &self.timeout_ms)
            .field("extensions", &self.extensions)
            .field(
                "enrollment_grant",
                &self.enrollment_grant.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

map_only_struct! {
    /// Authentication options request. Deserialises from a JSON object only (unknown keys
    /// rejected); see [`super::map_only`].
    #[derive(Debug, Clone, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct AuthenticationOptionsInput {
        #[serde(default)]
        pub allow_credentials: Vec<CredentialDescriptorInput>,
        pub user_verification: Option<UserVerificationRequirement>,
        pub hints: Option<Vec<PublicKeyCredentialHint>>,
        pub timeout_ms: Option<u64>,
        pub extensions: Option<Value>,
    }
}

map_only_struct! {
    /// What you persist per credential after registration. Deserialises from a JSON object
    /// only; see [`super::map_only`].
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct StoredCredential {
        pub id: Base64Url,
        /// COSE_Key, base64url.
        pub public_key: Base64Url,
        pub counter: u32,
        #[serde(default)]
        pub transports: Vec<AuthenticatorTransport>,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CredentialDeviceType {
    SingleDevice,
    MultiDevice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredCredential {
    pub id: Base64Url,
    pub public_key: Base64Url,
    pub algorithm: CoseAlgorithmIdentifier,
    pub counter: u32,
    pub transports: Vec<AuthenticatorTransport>,
    pub aaguid: String,
    pub device_type: CredentialDeviceType,
    pub backup_eligible: bool,
    pub backed_up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discoverable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment: Option<AuthenticatorAttachment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationSummary {
    pub format: String,
    #[serde(rename = "type")]
    pub kind: AttestationType,
    pub trusted: bool,
    /// Number of certificates in x5c (the DER itself is not echoed back).
    pub trust_path_length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedRegistration {
    pub credential: RegisteredCredential,
    pub user_verified: bool,
    pub attestation: AttestationSummary,
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedAuthentication {
    pub credential_id: Base64Url,
    pub new_counter: u32,
    pub user_verified: bool,
    pub device_type: CredentialDeviceType,
    pub backup_eligible: bool,
    pub backed_up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<Base64Url>,
    pub origin: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub counter_warning: bool,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn registration(args: Value) -> Result<RegistrationOptionsInput, serde_json::Error> {
        serde_json::from_value(args)
    }

    #[test]
    fn struct_arguments_must_be_objects() {
        let positional = [
            json!({ "user": [null, "x", null] }),
            json!({ "user": [] }),
            json!({ "user": { "name": "x" }, "authenticatorSelection": [] }),
            json!({ "user": { "name": "x" }, "authenticatorSelection": ["platform"] }),
            json!({ "user": { "name": "x" }, "excludeCredentials": [["AQID"]] }),
            json!({ "user": { "name": "x" }, "excludeCredentials": [["AQID", ["usb"]]] }),
        ];
        for args in positional {
            let err = registration(args.clone()).unwrap_err().to_string();
            assert!(err.contains("expected a JSON object"), "{args}: {err}");
        }
    }

    #[test]
    fn objects_still_deserialise() {
        let input = registration(json!({
            "user": { "id": "AQID", "name": "alice", "displayName": "Alice" },
            "excludeCredentials": [{ "id": "AQID", "transports": ["usb"] }, { "id": "BAUG" }],
            "authenticatorSelection": { "residentKey": "required", "userVerification": "required" }
        }))
        .unwrap();
        assert_eq!(input.user.id.as_deref(), Some("AQID"));
        assert_eq!(input.user.display_name.as_deref(), Some("Alice"));
        assert_eq!(input.exclude_credentials.len(), 2);
        assert_eq!(input.exclude_credentials[0].transports, ["usb"]);
        assert_eq!(
            input.exclude_credentials[1].transports,
            Vec::<String>::new()
        );
        assert_eq!(
            input.authenticator_selection.unwrap().user_verification,
            Some(UserVerificationRequirement::Required)
        );
    }

    #[test]
    fn top_level_inputs_must_be_objects() {
        for bad in [json!([{ "name": "x" }]), json!([]), json!("x")] {
            let err = registration(bad.clone()).unwrap_err().to_string();
            assert!(err.contains("expected a JSON object"), "{bad}: {err}");
            let err = serde_json::from_value::<AuthenticationOptionsInput>(bad.clone())
                .unwrap_err()
                .to_string();
            assert!(err.contains("expected a JSON object"), "{bad}: {err}");
        }
        let positional = json!(["AQID", "AQID", 0, []]);
        let err = serde_json::from_value::<StoredCredential>(positional)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected a JSON object"), "{err}");
        let ok: StoredCredential =
            serde_json::from_value(json!({ "id": "AQID", "publicKey": "BAUG", "counter": 1 }))
                .unwrap();
        assert_eq!(ok.transports, Vec::new());
        assert_eq!(
            serde_json::to_value(&ok).unwrap(),
            json!({ "id": "AQID", "publicKey": "BAUG", "counter": 1, "transports": [] })
        );
    }

    #[test]
    fn registration_accepts_an_optional_enrollment_grant() {
        let input =
            registration(json!({ "user": { "name": "x" }, "enrollmentGrant": "AQID" })).unwrap();
        assert_eq!(input.enrollment_grant.as_deref(), Some("AQID"));
        let secret = "c2VjcmV0LWdyYW50LXZhbHVl";
        let input =
            registration(json!({ "user": { "name": "x" }, "enrollmentGrant": secret })).unwrap();
        let debug = format!("{input:?}");
        assert!(!debug.contains(secret), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let input = registration(json!({ "user": { "name": "x" } })).unwrap();
        assert_eq!(input.enrollment_grant, None);
    }

    #[test]
    fn existing_user_enrollment_values() {
        let deny: RelyingPartyConfig =
            serde_json::from_str(r#"{ "existingUserEnrollment": "deny" }"#).unwrap();
        assert_eq!(
            deny.existing_user_enrollment,
            Some(ExistingUserEnrollment::Deny)
        );
        assert_eq!(
            ExistingUserEnrollment::default(),
            ExistingUserEnrollment::Grant
        );
        for bad in [r#""none""#, r#""open""#, "true", r#""Grant ""#] {
            let text = format!(r#"{{ "existingUserEnrollment": {bad} }}"#);
            assert!(
                serde_json::from_str::<RelyingPartyConfig>(&text).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn credential_descriptors_reject_unknown_fields() {
        let args = json!({ "user": { "name": "x" }, "excludeCredentials": [{ "id": "AQID", "type": "public-key" }] });
        let err = registration(args).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "{err}");
        let args = json!({ "allowCredentials": [{ "id": "AQID", "extra": 1 }] });
        assert!(serde_json::from_value::<AuthenticationOptionsInput>(args).is_err());
    }

    #[test]
    fn user_rejects_unknown_fields() {
        let err = registration(json!({ "user": { "name": "x", "email": "a@b" } }))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field"), "{err}");
    }

    #[test]
    fn config_file_authenticator_selection_is_map_only() {
        let ok: RelyingPartyConfig =
            serde_json::from_str(r#"{ "authenticatorSelection": { "residentKey": "preferred" } }"#)
                .unwrap();
        assert_eq!(
            ok.authenticator_selection.unwrap().resident_key,
            Some(super::super::webauthn::ResidentKeyRequirement::Preferred)
        );
        let err = serde_json::from_str::<RelyingPartyConfig>(
            r#"{ "authenticatorSelection": ["platform"] }"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("expected a JSON object"), "{err}");
    }
}
