//! Unit-test support: a minimal Ed25519 software authenticator that produces real, verifiable
//! assertions, so identity rules can be tested against genuine signatures.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

use super::config::{ResolvedConfig, resolve};
use super::credential_store::CredentialRecord;
use crate::libs::cbor;
use crate::types::{
    AssertionResponseJson, AttestationResponseJson, AuthenticationResponseJson, CborValue,
    CredentialDeviceType, RegisteredCredential, RegistrationResponseJson, RelyingPartyConfig,
    StoredCredential,
};
use crate::utils::{base64url, sha256};

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";
/// UP | UV.
const FLAGS: u8 = 0x05;
/// UP only (no user verification).
const UP_ONLY_FLAGS: u8 = 0x01;
/// UP | UV | AT.
const REGISTRATION_FLAGS: u8 = 0x45;
/// UP | AT (no user verification).
const UP_ONLY_REGISTRATION_FLAGS: u8 = 0x41;

pub fn config() -> ResolvedConfig {
    resolve(RelyingPartyConfig {
        rp_id: Some(RP_ID.into()),
        rp_name: Some("Example".into()),
        origins: vec![ORIGIN.into()],
        ..RelyingPartyConfig::default()
    })
    .unwrap()
}

/// base64url user handle for a short label (e.g. `handle("alice")`).
pub fn handle(label: &str) -> String {
    base64url::encode(label.as_bytes())
}

#[derive(Debug)]
pub struct SoftKey {
    pair: Ed25519KeyPair,
    pub id: String,
    pub sign_count: u32,
}

impl SoftKey {
    pub fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let id = base64url::encode(&crate::utils::random_bytes(16).unwrap());
        Self {
            pair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            id,
            sign_count: 0,
        }
    }

    /// A key that claims `id` (e.g. an attacker reusing a victim's credential ID).
    pub fn with_id(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            ..Self::new()
        }
    }

    pub fn cose_public_key(&self) -> String {
        let int = |i: i128| CborValue::Integer(i);
        base64url::encode(&cbor::encode(&CborValue::Map(vec![
            (int(1), int(1)),  // kty: OKP
            (int(3), int(-8)), // alg: EdDSA
            (int(-1), int(6)), // crv: Ed25519
            (
                int(-2),
                CborValue::Bytes(self.pair.public_key().as_ref().to_vec()),
            ),
        ])))
    }

    pub fn stored(&self, counter: u32) -> StoredCredential {
        StoredCredential {
            id: self.id.clone(),
            public_key: self.cose_public_key(),
            counter,
            transports: vec![],
        }
    }

    pub fn record(&self, owner: &str, counter: u32) -> CredentialRecord {
        CredentialRecord {
            user_id: owner.to_owned(),
            user_name: format!("{owner}@example.com"),
            credential: RegisteredCredential {
                id: self.id.clone(),
                public_key: self.cose_public_key(),
                algorithm: -8,
                counter,
                transports: vec![],
                aaguid: "00000000-0000-0000-0000-000000000000".into(),
                device_type: CredentialDeviceType::SingleDevice,
                backup_eligible: false,
                backed_up: false,
                discoverable: None,
                attachment: None,
            },
            created_at_ms: 0,
            last_used_at_ms: None,
        }
    }

    /// A user-verified `webauthn.create` response with `"none"` attestation for this key over
    /// `challenge`.
    pub fn register(&self, challenge: &str) -> RegistrationResponseJson {
        self.register_with_flags(challenge, REGISTRATION_FLAGS)
    }

    /// Like [`Self::register`], with user presence only (UV flag clear).
    pub fn register_up_only(&self, challenge: &str) -> RegistrationResponseJson {
        self.register_with_flags(challenge, UP_ONLY_REGISTRATION_FLAGS)
    }

    fn register_with_flags(&self, challenge: &str, flags: u8) -> RegistrationResponseJson {
        let client_data =
            json!({ "type": "webauthn.create", "challenge": challenge, "origin": ORIGIN })
                .to_string()
                .into_bytes();
        let credential_id = base64url::decode(&self.id).unwrap();
        let mut auth_data = sha256(RP_ID.as_bytes()).to_vec();
        auth_data.push(flags);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&u16::try_from(credential_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&credential_id);
        auth_data.extend_from_slice(&base64url::decode(&self.cose_public_key()).unwrap());
        let text = |t: &str| CborValue::Text(t.to_owned());
        let attestation_object = cbor::encode(&CborValue::Map(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), CborValue::Map(vec![])),
            (text("authData"), CborValue::Bytes(auth_data)),
        ]));
        RegistrationResponseJson {
            id: self.id.clone(),
            raw_id: self.id.clone(),
            kind: "public-key".into(),
            response: AttestationResponseJson {
                client_data_json: base64url::encode(&client_data),
                attestation_object: base64url::encode(&attestation_object),
                authenticator_data: None,
                transports: None,
                public_key_algorithm: None,
                public_key: None,
            },
            authenticator_attachment: None,
            client_extension_results: json!({}),
        }
    }

    /// Sign a user-verified (UP | UV) `webauthn.get` assertion over `challenge`, claiming
    /// `user_handle`.
    pub fn assert(
        &mut self,
        challenge: &str,
        user_handle: Option<&str>,
    ) -> AuthenticationResponseJson {
        self.assert_with_flags(challenge, user_handle, FLAGS)
    }

    /// Like [`Self::assert`], with user presence only (UV flag clear).
    pub fn assert_up_only(
        &mut self,
        challenge: &str,
        user_handle: Option<&str>,
    ) -> AuthenticationResponseJson {
        self.assert_with_flags(challenge, user_handle, UP_ONLY_FLAGS)
    }

    fn assert_with_flags(
        &mut self,
        challenge: &str,
        user_handle: Option<&str>,
        flags: u8,
    ) -> AuthenticationResponseJson {
        self.sign_count += 1;
        let client_data =
            json!({ "type": "webauthn.get", "challenge": challenge, "origin": ORIGIN })
                .to_string()
                .into_bytes();
        let mut auth_data = sha256(RP_ID.as_bytes()).to_vec();
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
        AuthenticationResponseJson {
            id: self.id.clone(),
            raw_id: self.id.clone(),
            kind: "public-key".into(),
            response: AssertionResponseJson {
                client_data_json: base64url::encode(&client_data),
                authenticator_data: base64url::encode(&auth_data),
                signature: base64url::encode(self.pair.sign(&signed).as_ref()),
                user_handle: user_handle.map(str::to_owned),
            },
            authenticator_attachment: None,
            client_extension_results: json!({}),
        }
    }
}
