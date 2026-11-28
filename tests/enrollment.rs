//! Enrollment rules of the stateful `RelyingParty`: single-use grants from a sign-in, expiry,
//! the registration race, the `deny` policy, tombstoned users and explicit challenges.
//! Every refusal is asserted by its stable `ErrorCode`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use std::sync::atomic::Ordering;

use common::{Alg, Overrides, SoftAuthenticator, config, user_with};
use serde_json::json;
use webauthn_mcp::apps::server_side::{
    ChallengeSource, ENROLLMENT_GRANT_BYTES, ENROLLMENT_GRANT_TTL_MS, FinishedAuthentication,
    FinishedRegistration, MAX_EXPLICIT_CHALLENGE_BYTES, MIN_EXPLICIT_CHALLENGE_BYTES, RelyingParty,
    ResolvedConfig,
};
use webauthn_mcp::libs::cose::MAX_COSE_KEY_BYTES;
use webauthn_mcp::types::{
    AuthenticationOptionsInput, ErrorCode, ExistingUserEnrollment, StoredCredential,
};
use webauthn_mcp::utils::{WebAuthnError, base64url, random_bytes};

const T0: i64 = 1_700_000_000_000;

fn handle(byte: u8) -> String {
    base64url::encode(&[byte; 16])
}

fn rp_with(adjust: impl FnOnce(&mut ResolvedConfig)) -> RelyingParty {
    let mut cfg = config();
    adjust(&mut cfg);
    RelyingParty::new(cfg).unwrap()
}

fn new_rp() -> RelyingParty {
    rp_with(|_| {})
}

fn try_register(
    rp: &mut RelyingParty,
    auth: &mut SoftAuthenticator,
    user_id: &str,
    grant: Option<&str>,
) -> Result<FinishedRegistration, WebAuthnError> {
    let started = rp.start_registration(user_with(user_id, grant))?;
    let response = auth.register(&started.options, &Overrides::default());
    rp.finish_registration(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        true,
    )
}

/// A new authenticator registered as the first credential of `user_id`.
fn first_credential(rp: &mut RelyingParty, user_id: &str) -> SoftAuthenticator {
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    try_register(rp, &mut auth, user_id, None).unwrap();
    auth
}

fn sign_in(rp: &mut RelyingParty, auth: &mut SoftAuthenticator) -> FinishedAuthentication {
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, &Overrides::default());
    rp.finish_authentication(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        None,
        None,
    )
    .unwrap()
}

/// Sign in and return the issued grant.
fn grant_for(rp: &mut RelyingParty, auth: &mut SoftAuthenticator) -> String {
    sign_in(rp, auth)
        .enrollment_grant
        .expect("a stored-credential sign-in issues a grant")
}

fn stored_count(rp: &RelyingParty, user_id: &str) -> usize {
    rp.credentials().list(Some(user_id)).len()
}

// ---------------------------------------------------------------------------
// Grant issue and redemption
// ---------------------------------------------------------------------------

#[test]
fn sign_in_issues_a_128_bit_grant_that_expires_after_the_ttl() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let owner = handle(1);
    let mut auth = first_credential(&mut rp, &owner);

    let signed_in = sign_in(&mut rp, &mut auth);

    let grant = signed_in.enrollment_grant.unwrap();
    assert_eq!(
        base64url::decode(&grant).unwrap().len(),
        ENROLLMENT_GRANT_BYTES
    );
    assert_eq!(
        signed_in.enrollment_grant_expires_at_ms,
        Some(T0 + ENROLLMENT_GRANT_TTL_MS)
    );
}

#[test]
fn two_sign_ins_issue_different_grants() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let first = grant_for(&mut rp, &mut auth);
    let second = grant_for(&mut rp, &mut auth);

    assert_ne!(first, second);
}

#[test]
fn existing_user_can_add_a_passkey_with_a_grant() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let grant = grant_for(&mut rp, &mut first);
    let mut second = SoftAuthenticator::new(Alg::Es256);

    let done = try_register(&mut rp, &mut second, &owner, Some(&grant)).unwrap();

    assert!(done.stored);
    assert_eq!(done.user_id.as_deref(), Some(owner.as_str()));
    assert_eq!(stored_count(&rp, &owner), 2);
}

#[test]
fn existing_user_without_a_grant_is_refused() {
    let mut rp = new_rp();
    let owner = handle(1);
    first_credential(&mut rp, &owner);
    let mut attacker = SoftAuthenticator::new(Alg::Es256);

    let err = try_register(&mut rp, &mut attacker, &owner, None).unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &owner), 1);
}

#[test]
fn a_refused_start_registers_no_ceremony() {
    let mut rp = new_rp();
    let owner = handle(1);
    first_credential(&mut rp, &owner);

    let err = rp
        .start_registration(user_with(&owner, None))
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn a_grant_works_once() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let grant = grant_for(&mut rp, &mut first);
    try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap();

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &owner), 2);
}

#[test]
fn a_grant_for_another_user_is_refused_and_consumed() {
    let mut rp = new_rp();
    let (alice, bob) = (handle(1), handle(2));
    let mut alice_auth = first_credential(&mut rp, &alice);
    first_credential(&mut rp, &bob);
    let grant = grant_for(&mut rp, &mut alice_auth);

    let wrong = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &bob,
        Some(&grant),
    )
    .unwrap_err();
    let retry_for_owner = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &alice,
        Some(&grant),
    )
    .unwrap_err();

    assert_eq!(wrong.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(
        retry_for_owner.code,
        ErrorCode::EnrollmentNotAuthorized,
        "presenting a grant for the wrong user burns it"
    );
    assert_eq!(stored_count(&rp, &bob), 1);
    assert_eq!(stored_count(&rp, &alice), 1);
}

#[test]
fn a_new_user_needs_no_grant() {
    let mut rp = new_rp();

    let done = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &handle(9),
        None,
    )
    .unwrap();

    assert!(done.stored);
}

#[test]
fn a_grant_presented_for_a_new_user_is_refused() {
    let mut rp = new_rp();
    let mut owner_auth = first_credential(&mut rp, &handle(1));
    let grant = grant_for(&mut rp, &mut owner_auth);

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &handle(9),
        Some(&grant),
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn malformed_and_unknown_grants_are_refused_without_echoing_them() {
    let mut rp = new_rp();
    let owner = handle(1);
    first_credential(&mut rp, &owner);
    let unknown = base64url::encode(&random_bytes(ENROLLMENT_GRANT_BYTES).unwrap());
    let too_long = "A".repeat(4096);

    for bad in [unknown.as_str(), "", "***", "AAAA", too_long.as_str()] {
        let err = try_register(
            &mut rp,
            &mut SoftAuthenticator::new(Alg::Es256),
            &owner,
            Some(bad),
        )
        .unwrap_err();

        assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized, "{bad:.8}");
        assert!(
            bad.is_empty() || !err.message.contains(bad),
            "the grant is echoed in: {}",
            err.message
        );
    }
}

#[test]
fn grant_error_message_never_contains_the_real_grant() {
    let mut rp = new_rp();
    let (alice, bob) = (handle(1), handle(2));
    let mut alice_auth = first_credential(&mut rp, &alice);
    first_credential(&mut rp, &bob);
    let grant = grant_for(&mut rp, &mut alice_auth);

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &bob,
        Some(&grant),
    )
    .unwrap_err();

    assert!(!err.message.contains(&grant), "{}", err.message);
}

#[test]
fn debug_output_of_a_finished_sign_in_redacts_the_grant() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in(&mut rp, &mut auth);

    let grant = signed_in.enrollment_grant.clone().unwrap();
    assert!(!format!("{signed_in:?}").contains(&grant));
    assert!(!format!("{rp:?}").contains(&grant));
}

// ---------------------------------------------------------------------------
// Expiry (fake clock)
// ---------------------------------------------------------------------------

#[test]
fn grant_is_valid_one_millisecond_before_its_expiry() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let grant = grant_for(&mut rp, &mut first);

    TIME.store(T0 + ENROLLMENT_GRANT_TTL_MS - 1, Ordering::SeqCst);

    let done = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap();
    assert!(done.stored);
}

#[test]
fn grant_is_refused_exactly_at_its_expiry() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let grant = grant_for(&mut rp, &mut first);

    TIME.store(T0 + ENROLLMENT_GRANT_TTL_MS, Ordering::SeqCst);

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &owner), 1);
}

#[test]
fn expired_grant_stays_refused_when_the_clock_is_rewound() {
    common::fake_clock!(TIME, clock, T0);
    let mut rp = new_rp().with_clock(clock);
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let grant = grant_for(&mut rp, &mut first);
    TIME.store(T0 + ENROLLMENT_GRANT_TTL_MS + 1, Ordering::SeqCst);
    assert!(
        try_register(
            &mut rp,
            &mut SoftAuthenticator::new(Alg::Es256),
            &owner,
            Some(&grant)
        )
        .is_err()
    );

    TIME.store(T0, Ordering::SeqCst);
    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

// ---------------------------------------------------------------------------
// Grant is only as good as its issuing credential
// ---------------------------------------------------------------------------

#[test]
fn grant_is_void_once_the_credential_that_issued_it_is_deleted() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut compromised = first_credential(&mut rp, &owner);
    let mut other = SoftAuthenticator::new(Alg::Es256);
    let grant = grant_for(&mut rp, &mut compromised);
    // The owner adds a second passkey legitimately (second grant), then revokes the first.
    let second_grant = grant_for(&mut rp, &mut compromised);
    try_register(&mut rp, &mut other, &owner, Some(&second_grant)).unwrap();
    assert!(rp.credentials_mut().delete(&compromised.id()).unwrap());

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        Some(&grant),
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &owner), 1);
}

#[test]
fn deleting_the_issuing_credential_between_start_and_finish_refuses_the_registration() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut first = first_credential(&mut rp, &owner);
    let mut keeper = SoftAuthenticator::new(Alg::Es256);
    let keeper_grant = grant_for(&mut rp, &mut first);
    try_register(&mut rp, &mut keeper, &owner, Some(&keeper_grant)).unwrap();
    let grant = grant_for(&mut rp, &mut first);
    let mut newcomer = SoftAuthenticator::new(Alg::Es256);
    let started = rp
        .start_registration(user_with(&owner, Some(&grant)))
        .unwrap();
    let response = newcomer.register(&started.options, &Overrides::default());

    rp.credentials_mut().delete(&first.id()).unwrap();
    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &owner), 1);
}

// ---------------------------------------------------------------------------
// Race between a grant-less start and a competing registration
// ---------------------------------------------------------------------------

#[test]
fn user_who_gained_a_credential_since_a_grantless_start_is_refused_at_finish() {
    let mut rp = new_rp();
    let victim = handle(1);
    let mut late = SoftAuthenticator::new(Alg::Es256);
    let late_start = rp.start_registration(user_with(&victim, None)).unwrap();
    let late_response = late.register(&late_start.options, &Overrides::default());
    let first = first_credential(&mut rp, &victim);

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&late_start.ceremony_id),
            &late_response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &victim), 1);
    assert!(rp.credentials().get(&first.id()).is_some());
    assert!(rp.credentials().get(&late.id()).is_none());
}

#[test]
fn race_is_refused_even_when_the_response_is_not_persisted() {
    let mut rp = new_rp();
    let victim = handle(1);
    let mut late = SoftAuthenticator::new(Alg::Es256);
    let late_start = rp.start_registration(user_with(&victim, None)).unwrap();
    let late_response = late.register(&late_start.options, &Overrides::default());
    first_credential(&mut rp, &victim);

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&late_start.ceremony_id),
            &late_response,
            None,
            false,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn user_tombstoned_since_a_grantless_start_is_refused_at_finish() {
    let mut rp = new_rp();
    let victim = handle(1);
    let mut late = SoftAuthenticator::new(Alg::Es256);
    let late_start = rp.start_registration(user_with(&victim, None)).unwrap();
    let late_response = late.register(&late_start.options, &Overrides::default());
    let first = first_credential(&mut rp, &victim);
    rp.credentials_mut().delete(&first.id()).unwrap();
    assert!(rp.credentials().is_tombstoned(&victim));

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&late_start.ceremony_id),
            &late_response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    assert_eq!(stored_count(&rp, &victim), 0);
}

// ---------------------------------------------------------------------------
// Tombstoned users
// ---------------------------------------------------------------------------

#[test]
fn tombstoned_user_cannot_enroll_until_the_operator_clears_the_tombstone() {
    let mut rp = new_rp();
    let owner = handle(1);
    let first = first_credential(&mut rp, &owner);
    rp.credentials_mut().delete(&first.id()).unwrap();

    let refused = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap_err();
    assert!(rp.credentials_mut().clear_tombstone(&owner).unwrap());
    let allowed = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap();

    assert_eq!(refused.code, ErrorCode::EnrollmentNotAuthorized);
    assert!(allowed.stored);
}

// ---------------------------------------------------------------------------
// Policy: deny
// ---------------------------------------------------------------------------

fn deny_rp() -> RelyingParty {
    rp_with(|cfg| cfg.existing_user_enrollment = ExistingUserEnrollment::Deny)
}

#[test]
fn deny_policy_issues_no_grant() {
    let mut rp = deny_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in(&mut rp, &mut auth);

    assert!(signed_in.enrollment_grant.is_none());
    assert!(signed_in.enrollment_grant_expires_at_ms.is_none());
}

#[test]
fn deny_policy_refuses_an_existing_user_with_or_without_a_grant_token() {
    let mut rp = deny_rp();
    let owner = handle(1);
    first_credential(&mut rp, &owner);
    let token = base64url::encode(&random_bytes(ENROLLMENT_GRANT_BYTES).unwrap());

    for grant in [None, Some(token.as_str())] {
        let err = try_register(
            &mut rp,
            &mut SoftAuthenticator::new(Alg::Es256),
            &owner,
            grant,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
    }
    assert_eq!(stored_count(&rp, &owner), 1);
}

#[test]
fn deny_policy_still_lets_a_new_user_register() {
    let mut rp = deny_rp();

    let done = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &handle(1),
        None,
    )
    .unwrap();

    assert!(done.stored);
}

#[test]
fn deny_policy_refuses_a_tombstoned_user() {
    let mut rp = deny_rp();
    let owner = handle(1);
    let first = first_credential(&mut rp, &owner);
    rp.credentials_mut().delete(&first.id()).unwrap();

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn deny_policy_refuses_a_race_winner_at_finish() {
    let mut rp = deny_rp();
    let victim = handle(1);
    let mut late = SoftAuthenticator::new(Alg::Es256);
    let late_start = rp.start_registration(user_with(&victim, None)).unwrap();
    let late_response = late.register(&late_start.options, &Overrides::default());
    first_credential(&mut rp, &victim);

    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&late_start.ceremony_id),
            &late_response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

// ---------------------------------------------------------------------------
// Sign-ins that never earn a grant
// ---------------------------------------------------------------------------

#[test]
fn explicit_challenge_sign_in_issues_no_grant() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let mut auth = first_credential(&mut rp, &handle(1));
    let mut started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    started.options.challenge = base64url::encode(&random_bytes(32).unwrap());
    let response = auth.authenticate(&started.options, &Overrides::default());

    let signed_in = rp
        .finish_authentication(
            ChallengeSource::Explicit(&started.options.challenge),
            &response,
            None,
            None,
            None,
        )
        .unwrap();

    assert!(signed_in.enrollment_grant.is_none());
    assert!(signed_in.enrollment_grant_expires_at_ms.is_none());
}

#[test]
fn caller_credential_sign_in_issues_no_grant() {
    let mut rp = rp_with(|cfg| cfg.allow_caller_credentials = true);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, &Overrides::default());
    let credential = StoredCredential {
        id: auth.id(),
        public_key: base64url::encode(&auth.cose_public_key),
        counter: 0,
        transports: vec![],
    };

    let signed_in = rp
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            Some(credential),
            Some(handle(5)),
            None,
        )
        .unwrap();

    assert!(!signed_in.store_updated);
    assert!(signed_in.enrollment_grant.is_none());
}

#[test]
fn a_failed_sign_in_issues_no_grant_and_a_forged_one_cannot_enroll() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut auth = first_credential(&mut rp, &owner);
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let forged = auth.authenticate(
        &started.options,
        &Overrides {
            corrupt_signature: true,
            ..Overrides::default()
        },
    );

    let err = rp
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &forged,
            None,
            None,
            None,
        )
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::SignatureInvalid);
    let denied = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap_err();
    assert_eq!(denied.code, ErrorCode::EnrollmentNotAuthorized);
}

// ---------------------------------------------------------------------------
// Caller credentials: size limit
// ---------------------------------------------------------------------------

#[test]
fn caller_credential_public_key_over_the_cose_limit_is_invalid_input() {
    let mut rp = rp_with(|cfg| cfg.allow_caller_credentials = true);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, &Overrides::default());
    let credential = StoredCredential {
        id: auth.id(),
        public_key: base64url::encode(&vec![0xA5; MAX_COSE_KEY_BYTES + 1]),
        counter: 0,
        transports: vec![],
    };

    let err = rp
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            Some(credential),
            None,
            None,
        )
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
}

// ---------------------------------------------------------------------------
// Explicit challenge: off by default, bounded when on
// ---------------------------------------------------------------------------

/// A started registration whose challenge is replaced by `len` random bytes, with the
/// authenticator's response for it.
fn registration_with_challenge_of(
    rp: &mut RelyingParty,
    len: usize,
) -> (String, webauthn_mcp::types::RegistrationResponseJson) {
    let mut started = rp.start_registration(common::user()).unwrap();
    started.options.challenge = base64url::encode(&random_bytes(len).unwrap());
    let response =
        SoftAuthenticator::new(Alg::Es256).register(&started.options, &Overrides::default());
    (started.options.challenge, response)
}

#[test]
fn explicit_challenge_is_refused_by_default_and_the_message_names_the_setting() {
    let mut rp = new_rp();
    let (challenge, response) = registration_with_challenge_of(&mut rp, 32);

    let err = rp
        .finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true)
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(
        err.message.contains("allowExplicitChallenge"),
        "{}",
        err.message
    );
}

#[test]
fn explicit_challenge_is_refused_for_authentication_by_default() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));
    let mut started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    started.options.challenge = base64url::encode(&random_bytes(32).unwrap());
    let response = auth.authenticate(&started.options, &Overrides::default());

    let err = rp
        .finish_authentication(
            ChallengeSource::Explicit(&started.options.challenge),
            &response,
            None,
            None,
            None,
        )
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(
        err.message.contains("allowExplicitChallenge"),
        "{}",
        err.message
    );
}

#[test]
fn enabled_explicit_challenge_below_the_minimum_is_refused() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let (challenge, response) =
        registration_with_challenge_of(&mut rp, MIN_EXPLICIT_CHALLENGE_BYTES - 1);

    let err = rp
        .finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true)
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[test]
fn enabled_explicit_challenge_at_the_minimum_is_accepted_and_never_stored() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let (challenge, response) =
        registration_with_challenge_of(&mut rp, MIN_EXPLICIT_CHALLENGE_BYTES);

    let done = rp
        .finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true)
        .unwrap();

    assert!(!done.stored);
    assert!(
        rp.credentials().list(None).is_empty(),
        "an explicit challenge never stores"
    );
}

#[test]
fn enabled_explicit_challenge_at_the_maximum_is_accepted() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let (challenge, response) =
        registration_with_challenge_of(&mut rp, MAX_EXPLICIT_CHALLENGE_BYTES);

    let done = rp.finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true);

    assert!(done.is_ok(), "{done:?}");
}

#[test]
fn enabled_explicit_challenge_above_the_maximum_is_refused() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let (challenge, response) =
        registration_with_challenge_of(&mut rp, MAX_EXPLICIT_CHALLENGE_BYTES + 1);

    let err = rp
        .finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true)
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[test]
fn enabled_explicit_challenge_that_is_not_base64url_is_refused() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let (_, response) = registration_with_challenge_of(&mut rp, 32);

    let err = rp
        .finish_registration(ChallengeSource::Explicit("***"), &response, None, true)
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[test]
fn enabled_explicit_authentication_challenge_signs_in_by_the_store() {
    let mut rp = rp_with(|cfg| cfg.allow_explicit_challenge = true);
    let owner = handle(1);
    let mut auth = first_credential(&mut rp, &owner);
    let mut started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    started.options.challenge =
        base64url::encode(&random_bytes(MIN_EXPLICIT_CHALLENGE_BYTES).unwrap());
    let response = auth.authenticate(&started.options, &Overrides::default());

    let signed_in = rp
        .finish_authentication(
            ChallengeSource::Explicit(&started.options.challenge),
            &response,
            None,
            None,
            None,
        )
        .unwrap();

    assert_eq!(signed_in.user_id.as_deref(), Some(owner.as_str()));
    assert!(signed_in.store_updated);
}

#[test]
fn serialized_sign_in_result_omits_grant_fields_when_none_was_issued() {
    let mut rp = deny_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in(&mut rp, &mut auth);

    let value = serde_json::to_value(&signed_in).unwrap();
    assert!(value.get("enrollmentGrant").is_none(), "{value}");
    assert!(value.get("enrollmentGrantExpiresAtMs").is_none(), "{value}");
    assert_eq!(value["storeUpdated"], json!(true));
}

// ---------------------------------------------------------------------------
// Grants need user verification and a clean counter
// ---------------------------------------------------------------------------

fn up_only() -> Overrides {
    Overrides {
        flags: Some(common::flags::UP),
        ..Overrides::default()
    }
}

fn sign_in_with(
    rp: &mut RelyingParty,
    auth: &mut SoftAuthenticator,
    overrides: &Overrides,
    require_user_verification: Option<bool>,
) -> Result<FinishedAuthentication, WebAuthnError> {
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, overrides);
    rp.finish_authentication(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        None,
        require_user_verification,
    )
}

#[test]
fn user_present_only_sign_in_succeeds_but_earns_no_grant() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in_with(&mut rp, &mut auth, &up_only(), None).unwrap();

    assert!(!signed_in.verified.user_verified);
    assert!(signed_in.store_updated);
    assert!(signed_in.enrollment_grant.is_none());
    assert!(signed_in.enrollment_grant_expires_at_ms.is_none());
}

#[test]
fn user_verified_sign_in_earns_a_grant() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in_with(&mut rp, &mut auth, &Overrides::default(), None).unwrap();

    assert!(signed_in.verified.user_verified);
    assert!(signed_in.enrollment_grant.is_some());
}

#[test]
fn a_grant_from_a_user_present_only_sign_in_cannot_exist_so_enrollment_stays_refused() {
    let mut rp = new_rp();
    let owner = handle(1);
    let mut auth = first_credential(&mut rp, &owner);
    sign_in_with(&mut rp, &mut auth, &up_only(), None).unwrap();

    let err = try_register(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn lenient_counter_regression_signs_in_with_a_warning_and_no_grant() {
    let mut rp = rp_with(|cfg| cfg.counter_policy = webauthn_mcp::types::CounterPolicy::Lenient);
    let mut auth = first_credential(&mut rp, &handle(1));
    let clean = sign_in_with(&mut rp, &mut auth, &Overrides::default(), None).unwrap();
    assert!(!clean.verified.counter_warning);
    assert!(
        clean.enrollment_grant.is_some(),
        "control: a clean sign-in earns a grant"
    );

    // Same counter as the stored one: a regression.
    let regressed = Overrides {
        sign_count: Some(auth.sign_count),
        ..Overrides::default()
    };
    let signed_in = sign_in_with(&mut rp, &mut auth, &regressed, None).unwrap();

    assert!(signed_in.verified.counter_warning);
    assert!(signed_in.verified.user_verified);
    assert!(signed_in.enrollment_grant.is_none());
}

#[test]
fn strict_counter_regression_is_refused_outright() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));
    sign_in_with(&mut rp, &mut auth, &Overrides::default(), None).unwrap();
    let regressed = Overrides {
        sign_count: Some(auth.sign_count),
        ..Overrides::default()
    };

    let err = sign_in_with(&mut rp, &mut auth, &regressed, None)
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::CounterRegression);
}

// ---------------------------------------------------------------------------
// requireUserVerification is a floor: config || call
// ---------------------------------------------------------------------------

fn uv_config_rp() -> RelyingParty {
    rp_with(|cfg| cfg.require_user_verification = true)
}

#[test]
fn config_uv_floor_cannot_be_lowered_by_the_call_for_authentication() {
    let mut rp = uv_config_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    for call in [None, Some(false)] {
        let err = sign_in_with(&mut rp, &mut auth, &up_only(), call)
            .map(|_| ())
            .unwrap_err();

        assert_eq!(err.code, ErrorCode::UserVerificationRequired, "{call:?}");
    }
}

#[test]
fn config_uv_floor_still_accepts_a_user_verified_sign_in_with_call_false() {
    let mut rp = uv_config_rp();
    let mut auth = first_credential(&mut rp, &handle(1));

    let signed_in = sign_in_with(&mut rp, &mut auth, &Overrides::default(), Some(false));

    assert!(signed_in.is_ok(), "{signed_in:?}");
}

#[test]
fn config_uv_floor_cannot_be_lowered_by_the_call_for_registration() {
    let mut rp = uv_config_rp();

    for call in [None, Some(false)] {
        let started = rp.start_registration(common::user()).unwrap();
        let response = SoftAuthenticator::new(Alg::Es256).register(
            &started.options,
            &Overrides {
                flags: Some(common::flags::UP | common::flags::AT),
                ..Overrides::default()
            },
        );

        let err = rp
            .finish_registration(
                ChallengeSource::Ceremony(&started.ceremony_id),
                &response,
                call,
                true,
            )
            .unwrap_err();

        assert_eq!(err.code, ErrorCode::UserVerificationRequired, "{call:?}");
    }
    assert!(rp.credentials().list(None).is_empty(), "nothing was stored");
}

#[test]
fn call_can_tighten_a_lenient_config_for_authentication_and_registration() {
    let mut rp = new_rp();
    let mut auth = first_credential(&mut rp, &handle(1));
    // Control: without the call flag a user-present-only assertion is accepted.
    assert!(sign_in_with(&mut rp, &mut auth, &up_only(), None).is_ok());

    let err = sign_in_with(&mut rp, &mut auth, &up_only(), Some(true))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UserVerificationRequired);

    let started = rp.start_registration(common::user()).unwrap();
    let response = SoftAuthenticator::new(Alg::Es256).register(
        &started.options,
        &Overrides {
            flags: Some(common::flags::UP | common::flags::AT),
            ..Overrides::default()
        },
    );
    let err = rp
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            Some(true),
            true,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UserVerificationRequired);
}
