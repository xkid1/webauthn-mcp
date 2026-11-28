//! Authentication ceremony (WebAuthn §7.2).

use super::config::{ResolvedConfig, check_request_timeout, effective_uv_requirement};
use super::response::{check_authentication_response, check_descriptor_count, to_descriptors};
use crate::libs::authenticator_data::{
    parse_authenticator_data, verify_rp_id_hash, verify_user_flags,
};
use crate::libs::client_data::{
    ClientDataExpectations, parse_client_data_json, verify_client_data,
};
use crate::libs::cose::parse_cose_key;
use crate::libs::crypto::verify_cose_signature;
use crate::types::{
    AuthenticationOptionsInput, AuthenticationResponseJson, CounterPolicy, CredentialDeviceType,
    ErrorCode, RequestOptionsJson, StoredCredential, UserVerificationRequirement,
    VerifiedAuthentication,
};
use crate::utils::{
    Result, WebAuthnError, base64url, random_bytes, sha256, timing_safe_eq, user_handles_equal,
};

/// Build `PublicKeyCredentialRequestOptionsJSON` with a fresh CSPRNG challenge.
/// `allowCredentials` is limited to [`super::response::MAX_DESCRIPTORS`] entries.
pub fn generate_authentication_options(
    config: &ResolvedConfig,
    input: &AuthenticationOptionsInput,
) -> Result<RequestOptionsJson> {
    check_descriptor_count(&input.allow_credentials, "allowCredentials")?;
    build_authentication_options(config, input)
}

/// [`generate_authentication_options`] without the `allowCredentials` size check, for the
/// relying party: it checks the caller's list first and may fill an empty list from its store.
pub(super) fn build_authentication_options(
    config: &ResolvedConfig,
    input: &AuthenticationOptionsInput,
) -> Result<RequestOptionsJson> {
    check_request_timeout(input.timeout_ms)?;
    if input.extensions.as_ref().is_some_and(|e| !e.is_object()) {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "extensions must be an object",
        ));
    }
    Ok(RequestOptionsJson {
        challenge: base64url::encode(&random_bytes(config.challenge_size)?),
        timeout: Some(input.timeout_ms.unwrap_or(config.timeout_ms)),
        rp_id: Some(config.rp_id.clone()),
        allow_credentials: to_descriptors(&input.allow_credentials)?,
        user_verification: Some(advertised_user_verification(
            config,
            input.user_verification,
        )),
        hints: input.hints.clone().unwrap_or_else(|| config.hints.clone()),
        extensions: input.extensions.clone(),
    })
}

/// The `userVerification` to advertise: `"required"` whenever the config's
/// `requireUserVerification` is on (verification enforces that floor anyway, so options that
/// said "preferred" would only make clients produce responses that are then refused);
/// otherwise the per-call value, else the config default.
pub(super) fn advertised_user_verification(
    config: &ResolvedConfig,
    requested: Option<UserVerificationRequirement>,
) -> UserVerificationRequirement {
    if config.require_user_verification {
        UserVerificationRequirement::Required
    } else {
        requested.unwrap_or(config.user_verification)
    }
}

/// Everything needed to verify one assertion.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticationCheck<'a> {
    pub response: &'a AuthenticationResponseJson,
    pub expected_challenge: &'a str,
    /// The stored credential looked up by `response.id` in the relying party's own records.
    /// Its key and counter are trusted as given.
    pub credential: &'a StoredCredential,
    /// The user handle (base64url) of the credential's OWNER, from the relying party's own
    /// records – never a value taken from the response. When given, a `response.userHandle`
    /// that is present must equal it (`USER_HANDLE_MISMATCH` otherwise); an absent
    /// `userHandle` is simply "no claim". `None` means the owner is unknown and the claim is
    /// not checked. Either way, identity is the caller's owner, not the claim.
    pub expected_user_handle: Option<&'a str>,
    /// Require the UV flag for this call. The config's `requireUserVerification` is a floor:
    /// `Some(true)` can only tighten it, and `Some(false)` / `None` cannot relax it.
    pub require_user_verification: Option<bool>,
}

/// Verify an assertion (WebAuthn §7.2). Errors are `WebAuthnError`s with stable codes.
///
/// This proves possession of `check.credential`'s private key. It does not establish *who*
/// the user is: that is the owner of `check.credential` in the caller's records. The returned
/// [`VerifiedAuthentication::user_handle`] is the response's `userHandle` – a client claim
/// that is NOT covered by the signature – and must never be used as the signed-in identity.
///
/// This stateless function is for callers that keep their own credential store: it is not
/// affected by `allowCallerCredentials`, `allowExplicitChallenge`, enrollment grants or the
/// [`super::RelyingParty`] revocation list; `expected_challenge` is not tracked for single use
/// or expiry.
/// Such callers look up `check.credential` in their own records and must refuse credentials
/// they have deleted themselves.
pub fn verify_authentication_response(
    config: &ResolvedConfig,
    check: &AuthenticationCheck<'_>,
) -> Result<VerifiedAuthentication> {
    let response = check.response;
    let raw_id = check_authentication_response(response)?;

    // §7.2 steps 5–6: the response must belong to the credential we looked up.
    if !timing_safe_eq(&raw_id, &base64url::decode(&check.credential.id)?) {
        return Err(WebAuthnError::new(
            ErrorCode::CredentialIdMismatch,
            "Response does not belong to the supplied credential",
        ));
    }

    // §7.2 steps 10–15: client data
    let client_data = parse_client_data_json(&response.response.client_data_json)?;
    verify_client_data(
        &client_data.data,
        &ClientDataExpectations {
            kind: "webauthn.get",
            challenge: check.expected_challenge,
            origins: &config.origins,
            allow_cross_origin: config.allow_cross_origin,
            allowed_top_origins: &config.allowed_top_origins,
        },
    )?;

    // §7.2 steps 15–18: authenticator data
    let raw_auth_data = base64url::decode(&response.response.authenticator_data)?;
    let auth_data = parse_authenticator_data(&raw_auth_data)?;
    verify_rp_id_hash(&auth_data, &config.rp_id)?;
    verify_user_flags(
        &auth_data,
        effective_uv_requirement(config, check.require_user_verification),
    )?;

    // §7.2 steps 19–20: signature over authData || SHA-256(clientDataJSON)
    let key = parse_cose_key(&base64url::decode(&check.credential.public_key)?)?;
    if !config.supported_algorithms.contains(&key.alg()) {
        return Err(WebAuthnError::new(
            ErrorCode::UnsupportedAlgorithm,
            format!("{} is no longer accepted", key.alg().name()),
        ));
    }
    let signed = [raw_auth_data.as_slice(), &sha256(&client_data.raw)].concat();
    verify_cose_signature(
        &key,
        &base64url::decode(&response.response.signature)?,
        &signed,
    )?;

    // §7.2 step 6 (user handle), applied once possession is proven: a forged assertion
    // must not reveal whether a claimed handle matches the credential owner.
    let user_handle = response
        .response
        .user_handle
        .clone()
        .filter(|h| !h.is_empty());
    check_user_handle_claim(check.expected_user_handle, user_handle.as_deref())?;

    // §7.2 step 21: signature counter (0/0 is normal for synced passkeys)
    let stored = check.credential.counter;
    let received = auth_data.sign_count;
    let regressed = (stored != 0 || received != 0) && received <= stored;
    if regressed && config.counter_policy == CounterPolicy::Strict {
        return Err(WebAuthnError::new(
            ErrorCode::CounterRegression,
            "Signature counter did not increase – the authenticator may be cloned",
        ));
    }
    let flags = auth_data.flags;
    Ok(VerifiedAuthentication {
        credential_id: response.id.clone(),
        new_counter: stored.max(received),
        user_verified: flags.user_verified,
        device_type: if flags.backup_eligible {
            CredentialDeviceType::MultiDevice
        } else {
            CredentialDeviceType::SingleDevice
        },
        backup_eligible: flags.backup_eligible,
        backed_up: flags.backed_up,
        user_handle,
        origin: client_data.data.origin,
        counter_warning: regressed,
    })
}

/// §7.2 step 6: a `userHandle` claim, when present, must name the credential owner.
/// A malformed owner handle fails closed even when there is no claim to compare.
fn check_user_handle_claim(owner: Option<&str>, claim: Option<&str>) -> Result<()> {
    let Some(owner) = owner else {
        return Ok(());
    };
    let Some(claim) = claim else {
        return base64url::decode(owner).map(|_| ());
    };
    if user_handles_equal(claim, owner)? {
        Ok(())
    } else {
        Err(WebAuthnError::new(
            ErrorCode::UserHandleMismatch,
            "userHandle does not match the credential owner",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{SoftKey, config, handle};
    use super::*;
    use crate::types::CredentialDescriptorInput;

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
            let request = AuthenticationOptionsInput {
                user_verification: requested,
                ..AuthenticationOptionsInput::default()
            };
            let options = generate_authentication_options(&strict, &request).unwrap();
            assert_eq!(
                options.user_verification,
                Some(UserVerificationRequirement::Required),
                "{requested:?}"
            );
        }
        let request = AuthenticationOptionsInput {
            user_verification: Some(UserVerificationRequirement::Discouraged),
            ..AuthenticationOptionsInput::default()
        };
        assert_eq!(
            generate_authentication_options(&config(), &request)
                .unwrap()
                .user_verification,
            Some(UserVerificationRequirement::Discouraged)
        );
    }

    fn verify(
        key: &mut SoftKey,
        claim: Option<&str>,
        owner: Option<&str>,
    ) -> Result<VerifiedAuthentication> {
        let cfg = config();
        let challenge = base64url::encode(&[9; 32]);
        let response = key.assert(&challenge, claim);
        verify_authentication_response(
            &cfg,
            &AuthenticationCheck {
                response: &response,
                expected_challenge: &challenge,
                credential: &key.stored(0),
                expected_user_handle: owner,
                require_user_verification: None,
            },
        )
    }

    #[test]
    fn a_present_claim_must_name_the_owner() {
        let mut key = SoftKey::new();
        let (alice, bob) = (handle("alice"), handle("bob"));
        assert!(verify(&mut key, Some(&alice), Some(&alice)).is_ok());
        assert_eq!(
            verify(&mut key, Some(&bob), Some(&alice)).unwrap_err().code,
            ErrorCode::UserHandleMismatch
        );
    }

    #[test]
    fn an_absent_claim_is_no_claim_and_is_not_reported() {
        let mut key = SoftKey::new();
        let alice = handle("alice");
        for claim in [None, Some("")] {
            let ok = verify(&mut key, claim, Some(&alice)).unwrap();
            assert_eq!(ok.user_handle, None, "{claim:?}");
        }
    }

    #[test]
    fn without_a_known_owner_the_claim_is_returned_unverified() {
        let mut key = SoftKey::new();
        let claim = handle("anyone");
        let ok = verify(&mut key, Some(&claim), None).unwrap();
        assert_eq!(ok.user_handle.as_deref(), Some(claim.as_str()));
    }

    #[test]
    fn the_claim_is_checked_only_after_the_signature() {
        let cfg = config();
        let challenge = base64url::encode(&[9; 32]);
        let mut key = SoftKey::new();
        let mut forged = key.assert(&challenge, Some(&handle("bob")));
        forged.response.signature = base64url::encode(&[0u8; 64]);
        let err = verify_authentication_response(
            &cfg,
            &AuthenticationCheck {
                response: &forged,
                expected_challenge: &challenge,
                credential: &key.stored(0),
                expected_user_handle: Some(&handle("alice")),
                require_user_verification: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureInvalid);
    }

    #[test]
    fn an_oversized_claim_is_invalid_input() {
        let mut key = SoftKey::new();
        let oversized = base64url::encode(&[1u8; 65]);
        let err = verify(&mut key, Some(&oversized), None).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.message.starts_with("response.userHandle must be"));
    }

    #[test]
    fn a_malformed_owner_fails_closed_even_without_a_claim() {
        let mut key = SoftKey::new();
        assert_eq!(
            verify(&mut key, None, Some("***")).unwrap_err().code,
            ErrorCode::EncodingError
        );
    }

    #[test]
    fn allow_credentials_is_bounded() {
        let cfg = config();
        let input = |n: usize| AuthenticationOptionsInput {
            allow_credentials: vec![
                CredentialDescriptorInput {
                    id: "AQIDBA".into(),
                    transports: vec![],
                };
                n
            ],
            ..AuthenticationOptionsInput::default()
        };
        assert!(generate_authentication_options(&cfg, &input(256)).is_ok());
        let err = generate_authentication_options(&cfg, &input(257)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(!err.message.contains("AQIDBA"));
    }
}
