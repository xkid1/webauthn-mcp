//! Focused registration-ceremony tests: one behaviour per test, each asserting the exact
//! `ErrorCode`. Driven through the stateful `RelyingParty` (start -> finish) so ceremony
//! handles, TTL and the credential store are exercised together.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use std::sync::atomic::Ordering;

use common::der::{ATTESTATION_SUBJECT, CertOptions, ROOT_SUBJECT, make_certificate};
use common::{Alg, Format, Overrides, SoftAuthenticator, config};
use webauthn_mcp::apps::server_side::{
    ChallengeSource, FinishedRegistration, RelyingParty, ResolvedConfig, StartedRegistration,
};
use webauthn_mcp::types::{AuthenticationOptionsInput, ErrorCode, RegistrationResponseJson};
use webauthn_mcp::utils::WebAuthnError;

const T0: i64 = 1_700_000_000_000;

fn new_rp() -> RelyingParty {
    RelyingParty::new(config()).unwrap()
}

/// A relying party that opted in to caller-held (explicit) challenges.
fn explicit_rp() -> RelyingParty {
    RelyingParty::new(ResolvedConfig {
        allow_explicit_challenge: true,
        ..config()
    })
    .unwrap()
}

fn finish(
    rp: &mut RelyingParty,
    started: &StartedRegistration,
    response: &RegistrationResponseJson,
) -> Result<FinishedRegistration, WebAuthnError> {
    rp.finish_registration(
        ChallengeSource::Ceremony(&started.ceremony_id),
        response,
        None,
        true,
    )
}

/// Start a ceremony, let a software authenticator answer with `overrides`, and finish it.
fn run_ceremony(
    rp: &mut RelyingParty,
    auth: &mut SoftAuthenticator,
    overrides: &Overrides,
) -> Result<FinishedRegistration, WebAuthnError> {
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, overrides);
    finish(rp, &started, &response)
}

fn assert_nothing_stored(rp: &RelyingParty) {
    assert!(
        rp.credentials().list(None).is_empty(),
        "a failed registration must not leave a credential in the store"
    );
}

fn signed_chain() -> common::der::TestCertificate {
    let root = make_certificate(&CertOptions {
        subject: ROOT_SUBJECT,
        ca: true,
        ..CertOptions::default()
    });
    make_certificate(&CertOptions {
        subject: ATTESTATION_SUBJECT,
        issuer: Some(&root),
        aaguid: Some([0; 16]),
        serial: 2,
        ..CertOptions::default()
    })
}

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

#[test]
fn happy_path_stores_credential_with_alg_counter_and_user_id() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let done = finish(&mut rp, &started, &response).unwrap();

    assert!(done.stored);
    assert_eq!(
        done.user_id.as_deref(),
        Some(started.options.user.id.as_str())
    );
    assert_eq!(done.verified.credential.id, auth.id());
    assert_eq!(done.verified.credential.algorithm, Alg::Es256.id());
    assert_eq!(done.verified.credential.counter, 0);
    assert!(done.verified.user_verified);
    assert_eq!(done.verified.attestation.format, "none");

    let record = rp.credentials().get(&auth.id()).expect("credential stored");
    assert_eq!(record.user_id, started.options.user.id);
    assert_eq!(record.user_name, "alice@example.com");
    assert_eq!(record.credential.algorithm, Alg::Es256.id());
    assert_eq!(record.credential.counter, 0);
    assert_eq!(rp.credentials().list(None).len(), 1);
}

#[test]
fn happy_path_reports_the_algorithm_of_each_supported_key_type() {
    for alg in [Alg::Es256, Alg::EdDsa, Alg::Rs256] {
        let mut rp = new_rp();
        let mut auth = SoftAuthenticator::new(alg);
        let done = run_ceremony(&mut rp, &mut auth, &Overrides::default())
            .unwrap_or_else(|e| panic!("{alg:?} registration failed: {e:?}"));
        assert_eq!(done.verified.credential.algorithm, alg.id(), "{alg:?}");
    }
}

#[test]
fn happy_path_carries_the_authenticator_sign_count_into_the_stored_credential() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        sign_count: Some(42),
        ..Overrides::default()
    };

    let done = run_ceremony(&mut rp, &mut auth, &overrides).unwrap();

    assert_eq!(done.verified.credential.counter, 42);
    assert_eq!(
        rp.credentials().get(&auth.id()).unwrap().credential.counter,
        42
    );
}

#[test]
fn caller_supplied_user_id_is_echoed_back_and_used_as_owner() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let mut input = common::user();
    input.user.id = Some("dXNlci0xMjM".into()); // base64url("user-123")
    let started = rp.start_registration(input).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let done = finish(&mut rp, &started, &response).unwrap();

    assert_eq!(done.user_id.as_deref(), Some("dXNlci0xMjM"));
    assert_eq!(rp.credentials().list(Some("dXNlci0xMjM")).len(), 1);
}

#[test]
fn persist_false_verifies_but_does_not_store() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let done = rp
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            false,
        )
        .unwrap();

    assert!(!done.stored);
    assert_nothing_stored(&rp);
}

// ---------------------------------------------------------------------------
// Expiry (injected clock)
// ---------------------------------------------------------------------------

#[test]
fn ceremony_expiry_is_start_time_plus_the_requested_timeout() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let mut input = common::user();
    input.timeout_ms = Some(30_000);

    let started = rp.start_registration(input).unwrap();

    assert_eq!(started.expires_at_ms, T0 + 30_000);
    assert_eq!(started.options.timeout, Some(30_000));
}

#[test]
fn finish_one_millisecond_before_expiry_is_accepted() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    TIME.store(started.expires_at_ms - 1, Ordering::SeqCst);

    assert!(finish(&mut rp, &started, &response).unwrap().stored);
}

#[test]
fn finish_exactly_at_expiry_is_rejected_with_challenge_not_found() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    TIME.store(started.expires_at_ms, Ordering::SeqCst);

    let err = finish(&mut rp, &started, &response).unwrap_err();
    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
    assert_nothing_stored(&rp);
}

#[test]
fn finish_long_after_expiry_is_rejected_with_challenge_not_found() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    TIME.store(started.expires_at_ms + 3_600_000, Ordering::SeqCst);

    let err = finish(&mut rp, &started, &response).unwrap_err();
    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
    assert_nothing_stored(&rp);
}

#[test]
fn expired_ceremony_is_consumed_so_rewinding_the_clock_does_not_revive_it() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    TIME.store(started.expires_at_ms + 1, Ordering::SeqCst);
    assert_eq!(
        finish(&mut rp, &started, &response).unwrap_err().code,
        ErrorCode::ChallengeNotFound
    );
    TIME.store(T0, Ordering::SeqCst);

    let err = finish(&mut rp, &started, &response).unwrap_err();
    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
}

// ---------------------------------------------------------------------------
// Ceremony handle misuse
// ---------------------------------------------------------------------------

#[test]
fn reusing_a_ceremony_id_fails_with_challenge_not_found() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    finish(&mut rp, &started, &response).unwrap();

    let err = finish(&mut rp, &started, &response).unwrap_err();

    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
    assert_eq!(
        rp.credentials().list(None).len(),
        1,
        "the replay must not add a second record"
    );
}

#[test]
fn unknown_ceremony_id_fails_with_challenge_not_found() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony("AAAAAAAAAAAAAAAAAAAAAA"),
            &response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
    assert_nothing_stored(&rp);
}

#[test]
fn authentication_ceremony_id_cannot_finish_a_registration() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    let sign_in = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&sign_in.ceremony_id),
            &response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::ChallengeNotFound);
    assert_nothing_stored(&rp);
}

#[test]
fn failed_finish_consumes_the_ceremony_so_a_valid_retry_is_rejected() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let bad = auth.register(
        &started.options,
        &Overrides {
            origin: Some("https://evil.example".into()),
            ..Overrides::default()
        },
    );
    let good = auth.register(&started.options, &Overrides::default());

    assert_eq!(
        finish(&mut rp, &started, &bad).unwrap_err().code,
        ErrorCode::OriginMismatch
    );
    let retry = finish(&mut rp, &started, &good).unwrap_err();

    assert_eq!(retry.code, ErrorCode::ChallengeNotFound);
    assert_nothing_stored(&rp);
}

#[test]
fn response_bound_to_a_different_challenge_is_rejected_with_challenge_mismatch() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        challenge: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::ChallengeMismatch);
    assert_nothing_stored(&rp);
}

// ---------------------------------------------------------------------------
// Origin / RP ID
// ---------------------------------------------------------------------------

#[test]
fn wrong_origin_is_rejected_with_origin_mismatch() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        origin: Some("https://evil.example".into()),
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::OriginMismatch);
    assert_nothing_stored(&rp);
}

#[test]
fn origin_that_only_shares_a_prefix_with_the_allowed_origin_is_rejected() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        origin: Some("https://example.com.evil.example".into()),
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::OriginMismatch);
    assert_nothing_stored(&rp);
}

#[test]
fn wrong_rp_id_hash_is_rejected_with_rp_id_mismatch() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        rp_id: Some("evil.example".into()),
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::RpIdMismatch);
    assert_nothing_stored(&rp);
}

#[test]
fn parent_domain_rp_id_hash_is_rejected_with_rp_id_mismatch() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        rp_id: Some("com".into()),
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::RpIdMismatch);
    assert_nothing_stored(&rp);
}

// ---------------------------------------------------------------------------
// Attestation signature failures
//
// `none` attestation carries no signature, so a signed format is needed. A bad signature
// inside an attestation *statement* is reported as ATTESTATION_INVALID by the attestation
// layer (it wraps the low-level crypto failure); SIGNATURE_INVALID is what the assertion
// (sign-in) ceremony returns. These tests pin that contract.
// ---------------------------------------------------------------------------

#[test]
fn corrupt_packed_self_attestation_signature_is_rejected_with_attestation_invalid() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::PackedSelf,
        corrupt_signature: true,
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::AttestationInvalid);
    assert_nothing_stored(&rp);
}

#[test]
fn intact_packed_self_attestation_is_accepted_as_self_type() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::PackedSelf,
        ..Overrides::default()
    };

    let done = run_ceremony(&mut rp, &mut auth, &overrides).unwrap();

    assert_eq!(done.verified.attestation.format, "packed");
    assert!(!done.verified.attestation.trusted);
    assert!(done.stored);
}

#[test]
fn corrupt_packed_x5c_attestation_signature_is_rejected_with_attestation_invalid() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::PackedX5c,
        chain: vec![signed_chain()],
        corrupt_signature: true,
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::AttestationInvalid);
    assert_nothing_stored(&rp);
}

#[test]
fn corrupt_fido_u2f_attestation_signature_is_rejected_with_attestation_invalid() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::FidoU2f,
        chain: vec![signed_chain()],
        corrupt_signature: true,
        ..Overrides::default()
    };

    let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

    assert_eq!(err.code, ErrorCode::AttestationInvalid);
    assert_nothing_stored(&rp);
}

#[test]
fn corrupt_signature_is_rejected_for_every_key_type_in_packed_self_attestation() {
    for alg in [Alg::Es256, Alg::EdDsa, Alg::Rs256] {
        let mut rp = new_rp();
        let mut auth = SoftAuthenticator::new(alg);
        let overrides = Overrides {
            format: Format::PackedSelf,
            corrupt_signature: true,
            ..Overrides::default()
        };

        let err = run_ceremony(&mut rp, &mut auth, &overrides).unwrap_err();

        assert_eq!(err.code, ErrorCode::AttestationInvalid, "{alg:?}");
        assert_nothing_stored(&rp);
    }
}

// ---------------------------------------------------------------------------
// Positive controls: the same attestation, intact, must be accepted. Together with the
// corrupt-signature tests above this proves each rejection is caused by the signature alone.
// ---------------------------------------------------------------------------

#[test]
fn intact_packed_x5c_attestation_is_accepted_and_stored() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::PackedX5c,
        chain: vec![signed_chain()],
        corrupt_signature: false,
        ..Overrides::default()
    };

    let done = run_ceremony(&mut rp, &mut auth, &overrides).unwrap();

    assert_eq!(done.verified.attestation.format, "packed");
    assert_eq!(done.verified.attestation.trust_path_length, 1);
    assert!(done.stored);
}

#[test]
fn intact_fido_u2f_attestation_is_accepted_and_stored() {
    let mut rp = new_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let overrides = Overrides {
        format: Format::FidoU2f,
        chain: vec![signed_chain()],
        corrupt_signature: false,
        ..Overrides::default()
    };

    let done = run_ceremony(&mut rp, &mut auth, &overrides).unwrap();

    assert_eq!(done.verified.attestation.format, "fido-u2f");
    assert!(done.stored);
}

// ---------------------------------------------------------------------------
// Explicit (caller-held) challenge
// ---------------------------------------------------------------------------

#[test]
fn explicit_challenge_verifies_but_is_never_stored() {
    let mut rp = explicit_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let done = rp
        .finish_registration(
            ChallengeSource::Explicit(&started.options.challenge),
            &response,
            None,
            true,
        )
        .unwrap();

    assert!(
        !done.stored,
        "no ceremony means no known user to store the credential for"
    );
    assert_eq!(done.user_id, None);
    assert_eq!(done.verified.credential.id, auth.id());
    assert_nothing_stored(&rp);
}

#[test]
fn explicit_challenge_that_does_not_match_the_response_is_rejected() {
    let mut rp = explicit_rp();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(common::user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());

    let err = rp
        .finish_registration(
            ChallengeSource::Explicit("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            &response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::ChallengeMismatch);
    assert_nothing_stored(&rp);
}
