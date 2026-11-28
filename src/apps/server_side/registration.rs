//! Registration ceremony (WebAuthn §7.1).

use super::config::{ResolvedConfig, check_request_timeout, effective_uv_requirement};
use super::response::{
    check_descriptor_count, check_registration_response, sanitize_transports, to_descriptors,
};
use crate::libs::attestation::{
    AttestationContext, parse_attestation_object, verify_attestation_statement,
};
use crate::libs::authenticator_data::{
    parse_authenticator_data, verify_rp_id_hash, verify_user_flags,
};
use crate::libs::client_data::{
    ClientDataExpectations, parse_client_data_json, verify_client_data,
};
use crate::libs::cose::{CosePublicKey, parse_cose_key};
use crate::types::{
    AttestationSummary, AttestedCredentialData, AuthenticatorAttachment,
    AuthenticatorSelectionCriteria, CreationOptionsJson, CredentialDeviceType, ErrorCode,
    ParsedAuthenticatorData, PubKeyCredParam, RegisteredCredential, RegistrationOptionsInput,
    RegistrationResponseJson, ResidentKeyRequirement, RpEntity, UserEntityJson,
    UserVerificationRequirement, VerifiedRegistration,
};
use crate::utils::{
    Result, WebAuthnError, base64url, format_uuid, random_bytes, sha256, timing_safe_eq,
    validate_user_handle,
};

/// Most characters (Unicode scalar values) accepted in `user.name`.
pub const MAX_USER_NAME_CHARS: usize = 256;
/// Most characters (Unicode scalar values) accepted in `user.displayName`.
pub const MAX_DISPLAY_NAME_CHARS: usize = 256;

/// Build `PublicKeyCredentialCreationOptionsJSON` with a fresh CSPRNG challenge.
/// `excludeCredentials` is limited to [`super::response::MAX_DESCRIPTORS`] entries.
///
/// Stateless: no credential store is consulted, so the existing-user enrollment rules
/// (`existingUserEnrollment`, enrollment grants, tombstones) do not apply and
/// `input.enrollment_grant` is ignored. Use `RelyingParty::start_registration` for those.
pub fn generate_registration_options(
    config: &ResolvedConfig,
    input: &RegistrationOptionsInput,
) -> Result<CreationOptionsJson> {
    check_descriptor_count(&input.exclude_credentials, "excludeCredentials")?;
    build_registration_options(config, input)
}

/// [`generate_registration_options`] without the `excludeCredentials` size check, for the
/// relying party: it checks the caller's list first, then appends the user's stored
/// credentials (trusted, and never to be truncated away).
pub(super) fn build_registration_options(
    config: &ResolvedConfig,
    input: &RegistrationOptionsInput,
) -> Result<CreationOptionsJson> {
    let user = &input.user;
    if user.name.trim().is_empty() || user.name.chars().count() > MAX_USER_NAME_CHARS {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("user.name must be 1..={MAX_USER_NAME_CHARS} characters"),
        ));
    }
    if user
        .display_name
        .as_ref()
        .is_some_and(|d| d.chars().count() > MAX_DISPLAY_NAME_CHARS)
    {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("user.displayName must be at most {MAX_DISPLAY_NAME_CHARS} characters"),
        ));
    }
    let user_id = match &user.id {
        Some(id) => validate_user_handle("user.id", id)?,
        None => random_bytes(32)?,
    };
    check_request_timeout(input.timeout_ms)?;

    let mut selection = AuthenticatorSelectionCriteria {
        user_verification: Some(config.user_verification),
        ..AuthenticatorSelectionCriteria::default()
    }
    .merged(&config.authenticator_selection)
    .merged(&input.authenticator_selection.clone().unwrap_or_default());
    // Advertise the operator's UV floor whatever the request asked for (see
    // `advertised_user_verification`).
    if config.require_user_verification {
        selection.user_verification = Some(UserVerificationRequirement::Required);
    }
    selection.require_resident_key =
        Some(selection.resident_key == Some(ResidentKeyRequirement::Required));

    let mut extensions = serde_json::Map::new();
    extensions.insert("credProps".into(), serde_json::Value::Bool(true));
    if let Some(serde_json::Value::Object(extra)) = &input.extensions {
        extensions.extend(extra.clone());
    } else if input.extensions.is_some() {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "extensions must be an object",
        ));
    }

    Ok(CreationOptionsJson {
        rp: RpEntity {
            id: Some(config.rp_id.clone()),
            name: config.rp_name.clone(),
        },
        user: UserEntityJson {
            id: base64url::encode(&user_id),
            name: user.name.clone(),
            display_name: user
                .display_name
                .clone()
                .unwrap_or_else(|| user.name.clone()),
        },
        challenge: base64url::encode(&random_bytes(config.challenge_size)?),
        pub_key_cred_params: config
            .supported_algorithms
            .iter()
            .map(|a| PubKeyCredParam {
                kind: "public-key".into(),
                alg: a.id(),
            })
            .collect(),
        timeout: Some(input.timeout_ms.unwrap_or(config.timeout_ms)),
        exclude_credentials: to_descriptors(&input.exclude_credentials)?,
        authenticator_selection: Some(selection),
        hints: input.hints.clone().unwrap_or_else(|| config.hints.clone()),
        attestation: Some(input.attestation.unwrap_or(config.attestation)),
        extensions: Some(serde_json::Value::Object(extensions)),
    })
}

/// Verify a registration response. Errors are `WebAuthnError`s with stable codes.
///
/// Stateless: `expected_challenge` is whatever the caller passes (no single-use or expiry
/// tracking, `allowExplicitChallenge` does not apply) and nothing is stored, so the
/// existing-user enrollment rules do not apply either. `RelyingParty::finish_registration`
/// adds those.
///
/// `require_user_verification` can only tighten the config's `requireUserVerification`: with
/// the config set, the UV flag is required whatever the argument says.
pub fn verify_registration_response(
    config: &ResolvedConfig,
    response: &RegistrationResponseJson,
    expected_challenge: &str,
    require_user_verification: Option<bool>,
    now_ms: i64,
) -> Result<VerifiedRegistration> {
    let raw_id = check_registration_response(response)?;

    // §7.1 steps 5–11: client data
    let client_data = parse_client_data_json(&response.response.client_data_json)?;
    verify_client_data(
        &client_data.data,
        &ClientDataExpectations {
            kind: "webauthn.create",
            challenge: expected_challenge,
            origins: &config.origins,
            allow_cross_origin: config.allow_cross_origin,
            allowed_top_origins: &config.allowed_top_origins,
        },
    )?;
    let client_data_hash = sha256(&client_data.raw);

    // §7.1 steps 12–17: authenticator data
    let attestation_object =
        parse_attestation_object(&base64url::decode(&response.response.attestation_object)?)?;
    let auth_data = parse_authenticator_data(&attestation_object.auth_data)?;
    verify_rp_id_hash(&auth_data, &config.rp_id)?;
    verify_user_flags(
        &auth_data,
        effective_uv_requirement(config, require_user_verification),
    )?;

    let Some(attested) = &auth_data.attested_credential_data else {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidAuthenticatorData,
            "Attested credential data (AT) missing",
        ));
    };
    if !timing_safe_eq(&attested.credential_id, &raw_id) {
        return Err(WebAuthnError::new(
            ErrorCode::CredentialIdMismatch,
            "Credential ID in authenticator data differs from rawId",
        ));
    }

    // §7.1 step 18: algorithm allowlist
    let key = parse_cose_key(&attested.credential_public_key)?;
    if !config.supported_algorithms.contains(&key.alg()) {
        return Err(WebAuthnError::new(
            ErrorCode::UnsupportedAlgorithm,
            format!("Algorithm {} was not requested", key.alg().name()),
        ));
    }
    if response
        .response
        .public_key_algorithm
        .is_some_and(|a| a != key.alg().id())
    {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidPublicKey,
            "publicKeyAlgorithm does not match the credential key",
        ));
    }

    // §7.1 steps 19–22: attestation
    let attestation = verify_attestation_statement(
        &AttestationContext {
            format: &attestation_object.fmt,
            att_stmt: &attestation_object.att_stmt,
            auth_data: &attestation_object.auth_data,
            parsed_auth_data: &auth_data,
            client_data_hash: &client_data_hash,
            trust_anchors: &config.trust_anchors,
            now_ms,
        },
        &config.attestation_verifiers,
    )?;
    if config.require_trusted_attestation && !attestation.trusted {
        return Err(WebAuthnError::new(
            ErrorCode::AttestationUntrusted,
            "Attestation does not chain to a trusted root",
        ));
    }

    let credential = registered_credential(response, attested, &key, &auth_data);
    Ok(VerifiedRegistration {
        credential,
        user_verified: auth_data.flags.user_verified,
        attestation: AttestationSummary {
            format: attestation_object.fmt,
            kind: attestation.kind,
            trusted: attestation.trusted,
            trust_path_length: attestation.trust_path.len(),
        },
        origin: client_data.data.origin,
    })
}

/// Assemble the credential record to persist from verified data.
fn registered_credential(
    response: &RegistrationResponseJson,
    attested: &AttestedCredentialData,
    key: &CosePublicKey,
    auth_data: &ParsedAuthenticatorData,
) -> RegisteredCredential {
    let flags = auth_data.flags;
    RegisteredCredential {
        id: response.id.clone(),
        public_key: base64url::encode(&attested.credential_public_key),
        algorithm: key.alg().id(),
        counter: auth_data.sign_count,
        transports: sanitize_transports(
            response.response.transports.as_deref().unwrap_or_default(),
        ),
        aaguid: format_uuid(&attested.aaguid),
        device_type: if flags.backup_eligible {
            CredentialDeviceType::MultiDevice
        } else {
            CredentialDeviceType::SingleDevice
        },
        backup_eligible: flags.backup_eligible,
        backed_up: flags.backed_up,
        discoverable: response
            .client_extension_results
            .get("credProps")
            .and_then(|p| p.get("rk"))
            .and_then(serde_json::Value::as_bool),
        attachment: match response.authenticator_attachment.as_deref() {
            Some("platform") => Some(AuthenticatorAttachment::Platform),
            Some("cross-platform") => Some(AuthenticatorAttachment::CrossPlatform),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::config;
    use super::*;
    use crate::types::{CredentialDescriptorInput, UserInput};

    fn input(id: Option<String>, display_name: Option<String>) -> RegistrationOptionsInput {
        RegistrationOptionsInput {
            user: UserInput {
                id,
                name: "alice@example.com".into(),
                display_name,
            },
            exclude_credentials: vec![],
            authenticator_selection: None,
            attestation: None,
            hints: None,
            timeout_ms: None,
            extensions: None,
            enrollment_grant: None,
        }
    }

    #[test]
    fn options_advertise_required_uv_when_the_config_requires_it() {
        let strict = ResolvedConfig {
            require_user_verification: true,
            ..config()
        };
        for requested in [
            None,
            Some(UserVerificationRequirement::Discouraged),
            Some(UserVerificationRequirement::Preferred),
        ] {
            let mut request = input(None, None);
            request.authenticator_selection = Some(AuthenticatorSelectionCriteria {
                user_verification: requested,
                ..AuthenticatorSelectionCriteria::default()
            });
            let options = generate_registration_options(&strict, &request).unwrap();
            assert_eq!(
                options.authenticator_selection.unwrap().user_verification,
                Some(UserVerificationRequirement::Required),
                "{requested:?}"
            );
        }
        let mut relaxed_request = input(None, None);
        relaxed_request.authenticator_selection = Some(AuthenticatorSelectionCriteria {
            user_verification: Some(UserVerificationRequirement::Discouraged),
            ..AuthenticatorSelectionCriteria::default()
        });
        let relaxed = generate_registration_options(&config(), &relaxed_request).unwrap();
        assert_eq!(
            relaxed.authenticator_selection.unwrap().user_verification,
            Some(UserVerificationRequirement::Discouraged),
            "without the floor the request still decides"
        );
    }

    fn rejected(input: &RegistrationOptionsInput) -> WebAuthnError {
        generate_registration_options(&config(), input).unwrap_err()
    }

    #[test]
    fn display_name_is_limited_to_256_characters() {
        // Multi-byte characters: the limit counts characters, not bytes.
        let at_limit = "é".repeat(256);
        let ok = generate_registration_options(&config(), &input(None, Some(at_limit.clone())));
        assert_eq!(ok.unwrap().user.display_name, at_limit);

        let err = rejected(&input(None, Some("x".repeat(257))));
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(
            err.message,
            "user.displayName must be at most 256 characters"
        );
    }

    #[test]
    fn user_id_must_be_one_to_sixty_four_bytes() {
        let ok = base64url::encode(&[3u8; 64]);
        assert_eq!(
            generate_registration_options(&config(), &input(Some(ok.clone()), None))
                .unwrap()
                .user
                .id,
            ok
        );
        let big = "A".repeat(512 * 1024);
        for bad in [
            base64url::encode(&[3u8; 65]),
            big,
            String::new(),
            "+/==".into(),
        ] {
            let err = rejected(&input(Some(bad), None));
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(
                err.message.starts_with("user.id must be"),
                "{}",
                err.message
            );
        }
    }

    #[test]
    fn exclude_credentials_is_bounded() {
        let mut too_many = input(None, None);
        too_many.exclude_credentials = vec![
            CredentialDescriptorInput {
                id: "AQIDBA".into(),
                transports: vec![],
            };
            257
        ];
        let err = rejected(&too_many);
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(
            err.message,
            "excludeCredentials must contain at most 256 entries"
        );
    }
}
