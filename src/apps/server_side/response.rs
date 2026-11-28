//! Structural validation of untrusted credential JSON.

use crate::libs::authenticator_data::MAX_CREDENTIAL_ID_LENGTH;
use crate::types::{
    AuthenticationResponseJson, AuthenticatorTransport, CredentialDescriptorInput,
    CredentialDescriptorJson, ErrorCode, RegistrationResponseJson,
};
use crate::utils::{
    Result, WebAuthnError, base64url, timing_safe_eq, validate_base64url_bytes,
    validate_user_handle,
};

/// Keep only known transports, deduplicated, order preserved.
pub fn sanitize_transports<S: AsRef<str>>(values: &[S]) -> Vec<AuthenticatorTransport> {
    let mut out = Vec::new();
    for t in values
        .iter()
        .filter_map(|v| AuthenticatorTransport::parse(v.as_ref()))
    {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn require_b64(value: &str, field: &str) -> Result<Vec<u8>> {
    if value.is_empty() {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("\"{field}\" must not be empty"),
        ));
    }
    base64url::decode(value).map_err(|_| {
        WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("\"{field}\" must be base64url"),
        )
    })
}

/// A credential ID: 1..=[`MAX_CREDENTIAL_ID_LENGTH`] bytes of strict base64url (§6.1).
fn credential_id(field: &str, value: &str) -> Result<Vec<u8>> {
    validate_base64url_bytes(field, value, MAX_CREDENTIAL_ID_LENGTH)
}

fn check_common(id: &str, raw_id: &str, kind: &str) -> Result<Vec<u8>> {
    let id_bytes = credential_id("id", id)?;
    let raw = credential_id("rawId", raw_id)?;
    if kind != "public-key" {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "\"type\" must be \"public-key\"",
        ));
    }
    if !timing_safe_eq(&id_bytes, &raw) {
        return Err(WebAuthnError::new(
            ErrorCode::CredentialIdMismatch,
            "\"id\" and \"rawId\" differ",
        ));
    }
    Ok(raw)
}

/// Returns the decoded rawId.
pub fn check_registration_response(r: &RegistrationResponseJson) -> Result<Vec<u8>> {
    let raw = check_common(&r.id, &r.raw_id, &r.kind)?;
    require_b64(&r.response.client_data_json, "response.clientDataJSON")?;
    require_b64(&r.response.attestation_object, "response.attestationObject")?;
    Ok(raw)
}

pub fn check_authentication_response(r: &AuthenticationResponseJson) -> Result<Vec<u8>> {
    let raw = check_common(&r.id, &r.raw_id, &r.kind)?;
    require_b64(&r.response.client_data_json, "response.clientDataJSON")?;
    require_b64(&r.response.authenticator_data, "response.authenticatorData")?;
    require_b64(&r.response.signature, "response.signature")?;
    // An empty userHandle means "absent"; a present one is a user handle (1..=64 bytes).
    if let Some(h) = &r.response.user_handle {
        if !h.is_empty() {
            validate_user_handle("response.userHandle", h)?;
        }
    }
    Ok(raw)
}

/// Upper bound on caller-supplied `excludeCredentials` / `allowCredentials` (tool schema
/// `maxItems`). Entries the relying party adds from its own store are not counted.
pub const MAX_DESCRIPTORS: usize = 256;

/// Reject a caller-supplied descriptor list longer than [`MAX_DESCRIPTORS`].
/// `field` names the argument in the error (the list itself is never echoed).
pub fn check_descriptor_count(list: &[CredentialDescriptorInput], field: &str) -> Result<()> {
    if list.len() > MAX_DESCRIPTORS {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("{field} must contain at most {MAX_DESCRIPTORS} entries"),
        ));
    }
    Ok(())
}

/// Convert descriptors to their JSON form. Does not apply [`MAX_DESCRIPTORS`]: callers check
/// untrusted input with [`check_descriptor_count`] before merging store-derived entries.
pub fn to_descriptors(list: &[CredentialDescriptorInput]) -> Result<Vec<CredentialDescriptorJson>> {
    list.iter()
        .map(|d| {
            credential_id("credential.id", &d.id)?;
            let transports = sanitize_transports(&d.transports);
            Ok(CredentialDescriptorJson {
                kind: "public-key".into(),
                id: d.id.clone(),
                transports: (!transports.is_empty()).then_some(transports),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptors(n: usize) -> Vec<CredentialDescriptorInput> {
        (0..n)
            .map(|_| CredentialDescriptorInput {
                id: "AQIDBA".into(),
                transports: vec![],
            })
            .collect()
    }

    #[test]
    fn credential_ids_are_bounded_without_echo() {
        let at_cap = base64url::encode(&[7u8; MAX_CREDENTIAL_ID_LENGTH]);
        let over = base64url::encode(&[7u8; MAX_CREDENTIAL_ID_LENGTH + 1]);
        let descriptor = |id: &str| CredentialDescriptorInput {
            id: id.to_owned(),
            transports: vec![],
        };
        assert_eq!(to_descriptors(&[descriptor(&at_cap)]).unwrap().len(), 1);
        for bad in [over.as_str(), "", "AQ=", "<b>"] {
            let err = to_descriptors(&[descriptor(bad)]).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert_eq!(
                err.message,
                "credential.id must be base64url encoding 1..=1023 bytes"
            );
            let err = check_common(bad, bad, "public-key").unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(err.message.starts_with("id must be"), "{}", err.message);
        }
        assert!(check_common(&at_cap, &at_cap, "public-key").is_ok());
    }

    #[test]
    fn descriptor_count_is_bounded() {
        assert!(check_descriptor_count(&descriptors(MAX_DESCRIPTORS), "allowCredentials").is_ok());
        let err = check_descriptor_count(&descriptors(MAX_DESCRIPTORS + 1), "allowCredentials")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(
            err.message,
            "allowCredentials must contain at most 256 entries"
        );
    }
}
