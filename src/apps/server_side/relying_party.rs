//! Stateful relying party: config + pending ceremonies + enrollment grants + credential store.
//! This is what the MCP tools drive; it is equally usable as a Rust library.
//!
//! # Adding a credential to an existing user
//!
//! A "none"-attestation registration response needs no real authenticator, so without a
//! check anyone could attach their own key to an existing account and then sign in as that
//! user. [`RelyingParty::start_registration`] therefore classifies the target `user.id`:
//!
//! | `user.id` | `existingUserEnrollment: "grant"` (default) | `"deny"` |
//! | --- | --- | --- |
//! | new (no stored credentials, not tombstoned) | allowed, no grant needed | allowed |
//! | has stored credentials | requires a valid enrollment grant for that user | refused |
//! | tombstoned (all credentials deleted) | refused: an operator must clear the tombstone | refused |
//!
//! Refusals are `ENROLLMENT_NOT_AUTHORIZED`. A grant is issued by
//! [`RelyingParty::finish_authentication`] after a successful, user-verified (UV flag set)
//! sign-in with a stored credential on a `ceremonyId`; it is single use, expires after
//! [`super::enrollment_grant::ENROLLMENT_GRANT_TTL_MS`], and is only valid while the credential
//! that signed in is still stored. [`RelyingParty::finish_registration`] checks again (see its
//! docs), so a ceremony started while the user was new cannot be used to add a credential
//! after the user gained one.
//!
//! [`CredentialStore::insert`] (via [`RelyingParty::credentials_mut`]) is the raw store
//! operation and does not apply these rules.

use std::fmt;

use serde::Serialize;

use super::authentication::{
    AuthenticationCheck, build_authentication_options, verify_authentication_response,
};
use super::ceremony_store::{CeremonyKind, CeremonyStore, PendingCeremony};
use super::config::ResolvedConfig;
use super::credential_store::{CredentialRecord, CredentialStore, revoked_registration};
use super::enrollment_grant::{EnrollmentGrantStore, grant_rejected};
use super::registration::{build_registration_options, verify_registration_response};
use super::response::check_descriptor_count;
use super::security_log::{SecurityEvent, log_event};
use crate::libs::cose::MAX_COSE_KEY_BYTES;
use crate::types::{
    AuthenticationOptionsInput, AuthenticationResponseJson, Base64Url, CreationOptionsJson,
    CredentialDescriptorInput, ErrorCode, ExistingUserEnrollment, RegistrationOptionsInput,
    RegistrationResponseJson, RequestOptionsJson, StoredCredential, VerifiedAuthentication,
    VerifiedRegistration,
};
use crate::utils::{
    Result, WebAuthnError, now_ms, timing_safe_eq, user_handles_equal, validate_base64url_bytes,
    validate_user_handle,
};

/// Smallest decoded explicit challenge accepted by [`RelyingParty`] (WebAuthn §13.4.3
/// recommends at least 16 random bytes).
pub const MIN_EXPLICIT_CHALLENGE_BYTES: usize = 16;
/// Largest decoded explicit challenge accepted by [`RelyingParty`].
pub const MAX_EXPLICIT_CHALLENGE_BYTES: usize = 1024;

/// Where the expected challenge comes from.
#[derive(Debug, Clone, Copy)]
pub enum ChallengeSource<'a> {
    /// A `ceremonyId` returned by `start_*` (single use, TTL = timeout).
    Ceremony(&'a str),
    /// A challenge the caller stored itself (base64url,
    /// [`MIN_EXPLICIT_CHALLENGE_BYTES`]`..=`[`MAX_EXPLICIT_CHALLENGE_BYTES`] bytes). The
    /// relying party cannot enforce single use or expiry for it, so it is refused unless the
    /// config sets `allowExplicitChallenge`, and it never yields an enrollment grant.
    Explicit(&'a str),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartedRegistration {
    pub ceremony_id: String,
    pub expires_at_ms: i64,
    pub options: CreationOptionsJson,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartedAuthentication {
    pub ceremony_id: String,
    pub expires_at_ms: i64,
    pub options: RequestOptionsJson,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishedRegistration {
    #[serde(flatten)]
    pub verified: VerifiedRegistration,
    /// The user handle the credential belongs to (when known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    pub stored: bool,
}

/// `Debug` redacts `enrollment_grant` (a bearer secret).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishedAuthentication {
    #[serde(flatten)]
    pub verified: VerifiedAuthentication,
    /// The account that signed in: the credential owner (the store record's user, or the
    /// caller-declared `expectedUserHandle` for a caller-supplied credential, which requires
    /// `allowCallerCredentials`). `None` when the owner is unknown. Never taken from
    /// `response.userHandle`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    pub store_updated: bool,
    /// Single-use enrollment grant (base64url, 128 bits) for `user_id`: pass it as
    /// `RegistrationOptionsInput::enrollment_grant` to add another credential to this user.
    /// Issued only for a stored credential verified on a `ceremonyId` whose assertion has the
    /// UV (user verified) flag set and no counter warning, while `existingUserEnrollment` is
    /// `grant`. `None` otherwise (sign-in without UV, counter warning, caller-supplied
    /// credential, explicit challenge, `deny` policy):
    /// adding a sign-in method is a step-up action, so user presence alone does not earn it.
    /// Treat it like a session secret: never log it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_grant: Option<String>,
    /// When `enrollment_grant` expires (Unix ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_grant_expires_at_ms: Option<i64>,
}

impl fmt::Debug for FinishedAuthentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FinishedAuthentication")
            .field("verified", &self.verified)
            .field("user_id", &self.user_id)
            .field("user_name", &self.user_name)
            .field("store_updated", &self.store_updated)
            .field(
                "enrollment_grant",
                &self.enrollment_grant.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "enrollment_grant_expires_at_ms",
                &self.enrollment_grant_expires_at_ms,
            )
            .finish()
    }
}

/// Where a registration's target user stands (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrollmentState {
    /// No stored credentials and not tombstoned.
    New,
    HasCredentials,
    Tombstoned,
}

/// The credential an assertion is verified against, and who owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedCredential {
    credential: StoredCredential,
    /// The known owner: the store record's user, or the caller-declared owner.
    owner: Option<String>,
    /// Store path: `expectedUserHandle`, which must confirm the record's owner. Caller path:
    /// `None` (there `expectedUserHandle` is the owner itself).
    expected_on_store: Option<String>,
    /// The store record (store path only).
    record: Option<CredentialRecord>,
}

#[derive(Debug)]
pub struct RelyingParty {
    config: ResolvedConfig,
    ceremonies: CeremonyStore,
    grants: EnrollmentGrantStore,
    credentials: CredentialStore,
    clock: fn() -> i64,
}

impl RelyingParty {
    pub fn new(config: ResolvedConfig) -> Result<Self> {
        let credentials = match &config.credentials_file {
            Some(path) => CredentialStore::open(path)?,
            None => CredentialStore::in_memory(),
        };
        let ceremonies = CeremonyStore::new(config.max_pending_ceremonies);
        Ok(Self {
            config,
            ceremonies,
            grants: EnrollmentGrantStore::default(),
            credentials,
            clock: now_ms,
        })
    }

    /// Override the clock (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> i64) -> Self {
        self.clock = clock;
        self
    }

    pub fn config(&self) -> &ResolvedConfig {
        &self.config
    }

    pub fn credentials(&self) -> &CredentialStore {
        &self.credentials
    }

    /// Operator-facing warnings about the active configuration, for the binary (or any
    /// embedding application) to print once at startup, e.g. to stderr. Each entry is a
    /// single, secret-free sentence; the wording is not part of the API contract.
    ///
    /// Currently warns when credentials are kept in memory only (no `credentialsFile`), and
    /// when the weaker opt-in modes `allowCallerCredentials` / `allowExplicitChallenge` are on.
    pub fn startup_warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if !self.credentials.is_persistent() {
            warnings.push(
                "credentials are in memory only; they are lost on restart \
                 (set credentialsFile / WEBAUTHN_CREDENTIALS_FILE to persist them)",
            );
        }
        if self.config.allow_caller_credentials {
            warnings.push(
                "allowCallerCredentials is on: callers may vouch for credentials that are \
                 not in the server store",
            );
        }
        if self.config.allow_explicit_challenge {
            warnings.push(
                "allowExplicitChallenge is on: caller-held challenges have no single-use or \
                 expiry guarantee",
            );
        }
        warnings
    }

    /// Direct store access (listing, deleting, operator actions such as
    /// [`CredentialStore::clear_tombstone`]). Inserting through it bypasses the enrollment
    /// rules in the module docs.
    pub fn credentials_mut(&mut self) -> &mut CredentialStore {
        &mut self.credentials
    }

    fn expires_at(&self, now: i64, timeout_ms: Option<u64>) -> i64 {
        let timeout =
            i64::try_from(timeout_ms.unwrap_or(self.config.timeout_ms)).unwrap_or(i64::MAX);
        now.saturating_add(timeout)
    }

    /// Start a registration ceremony.
    ///
    /// When `user.id` names a user who has stored credentials or is tombstoned, the
    /// enrollment rules in the module docs apply: with the default `grant` policy,
    /// `input.enrollment_grant` must be a valid, unexpired, unused grant issued for that user
    /// by a sign-in whose credential is still stored. A supplied grant is always checked and
    /// consumed, also for a new user (it must then be bound to that user, which a new user's
    /// grant cannot be). Every refusal is `ENROLLMENT_NOT_AUTHORIZED` and stores no ceremony.
    pub fn start_registration(
        &mut self,
        mut input: RegistrationOptionsInput,
    ) -> Result<StartedRegistration> {
        let now = (self.clock)();
        // Bound the caller's list before the user's stored credentials are appended to it.
        check_descriptor_count(&input.exclude_credentials, "excludeCredentials")?;
        // Prevent re-registering an authenticator the user already has.
        if let Some(user_id) = &input.user.id {
            // Validated here before it is used as a store lookup key (bounded work, no
            // ceremony stored on bad input); `build_registration_options` validates it again
            // because it is also the stateless `generate_registration_options` path.
            validate_user_handle("user.id", user_id)?;
            for record in self.credentials.list(Some(user_id)) {
                if !input
                    .exclude_credentials
                    .iter()
                    .any(|c| c.id == record.credential.id)
                {
                    input.exclude_credentials.push(descriptor(record));
                }
            }
        }
        let grant = input.enrollment_grant.take();
        let options = build_registration_options(&self.config, &input)?;
        let enrollment_authorized_by =
            self.authorize_enrollment(&options.user.id, grant.as_deref(), now)?;
        let expires_at_ms = self.expires_at(now, options.timeout);
        let ceremony_id = self.ceremonies.insert(
            PendingCeremony {
                kind: CeremonyKind::Registration,
                challenge: options.challenge.clone(),
                expires_at_ms,
                user_id: Some(options.user.id.clone()),
                user_name: Some(options.user.name.clone()),
                enrollment_authorized_by,
            },
            now,
        )?;
        Ok(StartedRegistration {
            ceremony_id,
            expires_at_ms,
            options,
        })
    }

    /// Verify a registration response.
    ///
    /// - A credential ID that was deleted from the store (and is still on its revocation
    ///   list) is refused with `INVALID_INPUT` after verification, whether or not `persist`
    ///   is set.
    /// - `ChallengeSource::Explicit` requires `allowExplicitChallenge` (else `INVALID_INPUT`);
    ///   nothing is stored and no `user_id` is returned on that path.
    /// - On a `ceremonyId`, the enrollment rules are checked again against the store as it is
    ///   now (`ENROLLMENT_NOT_AUTHORIZED`, whether or not `persist` is set): a user who is
    ///   tombstoned now, or who gained credentials since a grant-less start, is refused; for
    ///   a grant-authorised ceremony the credential that issued the grant must still be
    ///   stored; under the `deny` policy any user with credentials is refused.
    pub fn finish_registration(
        &mut self,
        source: ChallengeSource<'_>,
        response: &RegistrationResponseJson,
        require_user_verification: Option<bool>,
        persist: bool,
    ) -> Result<FinishedRegistration> {
        let now = (self.clock)();
        let (challenge, pending) = match source {
            ChallengeSource::Ceremony(id) => {
                let c = self.ceremonies.take(id, CeremonyKind::Registration, now)?;
                (c.challenge.clone(), Some(c))
            }
            ChallengeSource::Explicit(ch) => (self.explicit_challenge(ch)?, None),
        };
        let verified = verify_registration_response(
            &self.config,
            response,
            &challenge,
            require_user_verification,
            now,
        )?;
        if self.credentials.is_revoked(&verified.credential.id) {
            return Err(revoked_registration());
        }
        let Some(PendingCeremony {
            user_id,
            user_name,
            enrollment_authorized_by,
            ..
        }) = pending
        else {
            return Ok(FinishedRegistration {
                verified,
                user_id: None,
                stored: false,
            });
        };
        if let Some(uid) = &user_id {
            self.recheck_enrollment(uid, enrollment_authorized_by.as_deref())?;
        }
        let stored = match (persist, &user_id, user_name) {
            (true, Some(uid), Some(name)) => {
                self.credentials.insert(CredentialRecord {
                    user_id: uid.clone(),
                    user_name: name,
                    credential: verified.credential.clone(),
                    created_at_ms: now,
                    last_used_at_ms: None,
                })?;
                log_event(SecurityEvent::CredentialRegistered {
                    credential_id: &verified.credential.id,
                    user_id: uid,
                    with_grant: enrollment_authorized_by.is_some(),
                });
                true
            }
            _ => false,
        };
        Ok(FinishedRegistration {
            verified,
            user_id,
            stored,
        })
    }

    fn enrollment_state(&self, user_id: &str) -> EnrollmentState {
        if self.credentials.has_credentials_for(user_id) {
            EnrollmentState::HasCredentials
        } else if self.credentials.is_tombstoned(user_id) {
            EnrollmentState::Tombstoned
        } else {
            EnrollmentState::New
        }
    }

    /// `start_registration`'s enrollment check. Returns the credential that issued the
    /// redeemed grant, if one was supplied.
    fn authorize_enrollment(
        &mut self,
        user_id: &str,
        grant: Option<&str>,
        now: i64,
    ) -> Result<Option<Base64Url>> {
        let state = self.enrollment_state(user_id);
        if state != EnrollmentState::New
            && self.config.existing_user_enrollment == ExistingUserEnrollment::Deny
        {
            return Err(refuse("policy_deny", enrollment_denied_by_policy()));
        }
        if state == EnrollmentState::Tombstoned {
            return Err(refuse("tombstoned", enrollment_tombstoned()));
        }
        match grant {
            None if state == EnrollmentState::HasCredentials => {
                Err(refuse("grant_required", enrollment_grant_required()))
            }
            None => Ok(None),
            Some(token) => {
                let redeemed = self
                    .grants
                    .redeem(token, user_id, now)
                    .map_err(|e| refuse("grant_invalid", e))?;
                self.require_grant_issuer(&redeemed.credential_id, user_id)?;
                log_event(SecurityEvent::GrantRedeemed { user_id });
                Ok(Some(redeemed.credential_id))
            }
        }
    }

    /// `finish_registration`'s enrollment check, against the store as it is now.
    fn recheck_enrollment(&self, user_id: &str, authorized_by: Option<&str>) -> Result<()> {
        match self.enrollment_state(user_id) {
            EnrollmentState::New => Ok(()),
            _ if self.config.existing_user_enrollment == ExistingUserEnrollment::Deny => {
                Err(refuse("policy_deny", enrollment_denied_by_policy()))
            }
            EnrollmentState::Tombstoned => Err(refuse("tombstoned", enrollment_tombstoned())),
            EnrollmentState::HasCredentials => match authorized_by {
                Some(credential_id) => self.require_grant_issuer(credential_id, user_id),
                None => Err(refuse("raced", enrollment_raced())),
            },
        }
    }

    /// A grant is only as good as the credential that earned it: once that credential is
    /// deleted (revoked, perhaps because it was compromised) its grants are void.
    fn require_grant_issuer(&self, credential_id: &str, user_id: &str) -> Result<()> {
        match self.credentials.get(credential_id) {
            Some(r) if timing_safe_eq(r.user_id.as_bytes(), user_id.as_bytes()) => Ok(()),
            _ => Err(refuse("grant_issuer_deleted", grant_issuer_deleted())),
        }
    }

    /// `user_id` (a 1..=64-byte base64url user handle) restricts the ceremony to that user:
    /// [`Self::finish_authentication`] then only accepts a credential whose owner is known
    /// and equal to it. An empty `allowCredentials` is filled from that user's stored
    /// credentials.
    pub fn start_authentication(
        &mut self,
        mut input: AuthenticationOptionsInput,
        user_id: Option<String>,
    ) -> Result<StartedAuthentication> {
        let now = (self.clock)();
        // Validate caller input before anything is derived from the store or kept pending.
        check_descriptor_count(&input.allow_credentials, "allowCredentials")?;
        if let Some(uid) = &user_id {
            validate_user_handle("userId", uid)?;
            if input.allow_credentials.is_empty() {
                input.allow_credentials = self
                    .credentials
                    .list(Some(uid))
                    .into_iter()
                    .map(descriptor)
                    .collect();
            }
        }
        let options = build_authentication_options(&self.config, &input)?;
        let expires_at_ms = self.expires_at(now, options.timeout);
        let ceremony_id = self.ceremonies.insert(
            PendingCeremony {
                kind: CeremonyKind::Authentication,
                challenge: options.challenge.clone(),
                expires_at_ms,
                user_id,
                user_name: None,
                enrollment_authorized_by: None,
            },
            now,
        )?;
        Ok(StartedAuthentication {
            ceremony_id,
            expires_at_ms,
            options,
        })
    }

    /// Verify an assertion and report which account signed in.
    ///
    /// Identity always comes from the credential's OWNER, never from `response.userHandle`
    /// (a client claim the signature does not cover):
    ///
    /// - **Revoked `response.id`** (deleted from the store, still on its revocation list) –
    ///   `CREDENTIAL_NOT_FOUND` on every path, including a caller-supplied `credential`.
    /// - **Store record for `response.id`** – authoritative. `credential` is ignored (a
    ///   caller-supplied key or counter must not override the store, or clone detection
    ///   would be defeated); the owner is the record's `user_id`; the record's counter and
    ///   backup state are updated on success.
    /// - **No store record, `allowCallerCredentials` off (default)** – `CREDENTIAL_NOT_FOUND`,
    ///   with or without `credential`.
    /// - **No store record, `allowCallerCredentials` on** – `credential` is required (else
    ///   `CREDENTIAL_NOT_FOUND`) and its `publicKey` must be base64url of
    ///   1..=[`MAX_COSE_KEY_BYTES`] bytes (else `INVALID_INPUT`). The caller vouches for it,
    ///   and `expected_user_handle` is the caller-declared owner; without it the owner is
    ///   unknown. The declared owner must not own any stored credential nor be tombstoned
    ///   (`USER_HANDLE_MISMATCH`): a user with stored or deleted credentials signs in only
    ///   with stored ones.
    ///
    /// Then, all compared as decoded bytes in constant time and failing closed with
    /// `USER_HANDLE_MISMATCH`:
    /// - a ceremony restricted to a user (see [`Self::start_authentication`]) requires a
    ///   known owner equal to that user;
    /// - `expected_user_handle` must equal the owner (on the store path it confirms the
    ///   record's owner and cannot be used to bypass the owner check);
    /// - a present `response.userHandle` must equal the known owner. An absent one is
    ///   "no claim": it is not compared, and it cannot be used to bypass the owner check.
    ///
    /// `ChallengeSource::Explicit` requires `allowExplicitChallenge` (else `INVALID_INPUT`).
    /// The ceremony is consumed before anything is checked, and the owner rules are applied
    /// only after the signature verified (no ownership oracle for forged assertions). The
    /// store counter is updated only when every check passed. The returned `user_id` is the
    /// owner, or `None` when unknown; `verified.user_handle` is the unverified claim.
    ///
    /// On the store path with a `ceremonyId`, success also issues an enrollment grant for
    /// the owner when the verified assertion has the UV flag set (unless
    /// `existingUserEnrollment` is `deny`). A sign-in without UV still succeeds, without a
    /// grant. The flag comes from the signed authenticator data (`verified.user_verified`),
    /// never from `require_user_verification` or any other caller value. No grant is issued
    /// when the assertion carries a counter warning (`counterPolicy: "lenient"`).
    ///
    /// `require_user_verification` can only tighten the config's `requireUserVerification`
    /// (the config value is a floor); the same holds for [`Self::finish_registration`].
    pub fn finish_authentication(
        &mut self,
        source: ChallengeSource<'_>,
        response: &AuthenticationResponseJson,
        credential: Option<StoredCredential>,
        expected_user_handle: Option<String>,
        require_user_verification: Option<bool>,
    ) -> Result<FinishedAuthentication> {
        let result = self.authenticate(
            source,
            response,
            credential,
            expected_user_handle,
            require_user_verification,
        );
        match &result {
            Ok(done) => log_event(SecurityEvent::AuthenticationSucceeded {
                credential_id: &done.verified.credential_id,
                user_id: done.user_id.as_deref(),
                user_verified: done.verified.user_verified,
            }),
            Err(e) => log_event(SecurityEvent::AuthenticationFailed { code: e.code }),
        }
        result
    }

    /// [`Self::finish_authentication`] without the outcome event.
    fn authenticate(
        &mut self,
        source: ChallengeSource<'_>,
        response: &AuthenticationResponseJson,
        credential: Option<StoredCredential>,
        expected_user_handle: Option<String>,
        require_user_verification: Option<bool>,
    ) -> Result<FinishedAuthentication> {
        let now = (self.clock)();
        // Consume the ceremony first: a failed attempt must not leave the challenge usable.
        let (challenge, restricted_user) = self.take_authentication_challenge(source, now)?;
        if let Some(expected) = &expected_user_handle {
            validate_user_handle("expectedUserHandle", expected)?;
        }
        let selected = self.select_credential(&response.id, credential, expected_user_handle)?;

        let verified = verify_authentication_response(
            &self.config,
            &AuthenticationCheck {
                response,
                expected_challenge: &challenge,
                credential: &selected.credential,
                expected_user_handle: selected.owner.as_deref(),
                require_user_verification,
            },
        )?;
        // Ownership is checked only after the signature proved possession, so a forged
        // assertion cannot be used to probe which user a credential belongs to.
        let owner = selected.owner.as_deref();
        require_owner(
            owner,
            selected.expected_on_store.as_deref(),
            "Credential does not belong to expectedUserHandle",
        )?;
        require_owner(
            owner,
            restricted_user.as_deref(),
            "Credential does not belong to the user this ceremony is restricted to",
        )?;
        let (mut enrollment_grant, mut enrollment_grant_expires_at_ms) = (None, None);
        if let Some(record) = &selected.record {
            self.credentials.record_use(
                &verified.credential_id,
                verified.new_counter,
                verified.backed_up,
                now,
            )?;
            if self.issues_grants(source, &verified) {
                let (grant, expires) =
                    self.grants
                        .issue(&record.user_id, &record.credential.id, now)?;
                log_event(SecurityEvent::GrantIssued {
                    user_id: &record.user_id,
                });
                enrollment_grant = Some(grant);
                enrollment_grant_expires_at_ms = Some(expires);
            }
        } else {
            // The ceremony's restricted user needs no separate check: `require_owner` above
            // already made it equal to the owner.
            self.require_no_credential_history(owner)?;
        }
        Ok(FinishedAuthentication {
            user_id: selected.owner,
            store_updated: selected.record.is_some(),
            user_name: selected.record.map(|r| r.user_name),
            enrollment_grant,
            enrollment_grant_expires_at_ms,
            verified,
        })
    }

    /// Whether a successful store-path sign-in earns an enrollment grant:
    /// - only a single-use `ceremonyId` challenge proves the sign-in is fresh;
    /// - adding a sign-in method is a step-up action, so the assertion must carry the UV flag
    ///   (PIN / biometric), read from the signed authenticator data in `verified`; user
    ///   presence alone (someone touching an unattended security key) is not enough;
    /// - no counter warning: under `counterPolicy: "lenient"` a regressed signature counter
    ///   is accepted for sign-in, but it may indicate a cloned authenticator, so it does not
    ///   earn the right to enroll more credentials;
    /// - the policy must let grants be used at all.
    fn issues_grants(
        &self,
        source: ChallengeSource<'_>,
        verified: &VerifiedAuthentication,
    ) -> bool {
        matches!(source, ChallengeSource::Ceremony(_))
            && verified.user_verified
            && !verified.counter_warning
            && self.config.existing_user_enrollment == ExistingUserEnrollment::Grant
    }

    /// Pick the credential an assertion for `response_id` is verified against (store vs
    /// caller, owner, `allowCallerCredentials`). See [`Self::finish_authentication`].
    fn select_credential(
        &self,
        response_id: &str,
        credential: Option<StoredCredential>,
        expected_user_handle: Option<String>,
    ) -> Result<SelectedCredential> {
        // Revocation applies to every path. IDs are canonical base64url, so this string
        // match also covers the caller path (its `credential.id` must equal the rawId bytes).
        if self.credentials.is_revoked(response_id) {
            log_event(SecurityEvent::RevokedCredentialUsed {
                credential_id: response_id,
            });
            return Err(credential_deleted());
        }
        match (self.credentials.get(response_id), credential) {
            // The store is authoritative; a caller value can only confirm its owner.
            (Some(r), _) => Ok(SelectedCredential {
                credential: r.as_stored(),
                owner: Some(r.user_id.clone()),
                expected_on_store: expected_user_handle,
                record: Some(r.clone()),
            }),
            (None, Some(_)) if !self.config.allow_caller_credentials => {
                Err(caller_credentials_disabled())
            }
            // The caller vouches for the credential and declares its owner (if any).
            (None, Some(c)) => {
                validate_base64url_bytes(
                    "credential.publicKey",
                    &c.public_key,
                    MAX_COSE_KEY_BYTES,
                )?;
                Ok(SelectedCredential {
                    credential: c,
                    owner: expected_user_handle,
                    expected_on_store: None,
                    record: None,
                })
            }
            (None, None) => Err(unknown_credential(self.config.allow_caller_credentials)),
        }
    }

    /// Caller-supplied credential policy: a user who owns stored credentials, or whose
    /// credentials were all deleted (tombstoned), cannot be claimed through a caller-supplied
    /// key, so a caller cannot sign in as (or satisfy a ceremony restricted to) such a user.
    ///
    /// `USER_HANDLE_MISMATCH`, like every other conflict between a declared owner and the
    /// server's ownership records (`CREDENTIAL_NOT_FOUND` would wrongly suggest registering).
    fn require_no_credential_history(&self, user: Option<&str>) -> Result<()> {
        match user {
            Some(user) if self.credentials.has_credential_history(user) => {
                Err(caller_credential_conflict())
            }
            _ => Ok(()),
        }
    }

    /// Consume an authentication ceremony (or take an explicit challenge). Returns the
    /// challenge and the user the ceremony is restricted to, if any.
    fn take_authentication_challenge(
        &mut self,
        source: ChallengeSource<'_>,
        now: i64,
    ) -> Result<(String, Option<String>)> {
        match source {
            ChallengeSource::Ceremony(id) => {
                let c = self
                    .ceremonies
                    .take(id, CeremonyKind::Authentication, now)?;
                Ok((c.challenge, c.user_id))
            }
            ChallengeSource::Explicit(ch) => Ok((self.explicit_challenge(ch)?, None)),
        }
    }

    /// Accept a caller-held challenge only when the config allows it, and only when it is
    /// long enough to be a real random challenge.
    fn explicit_challenge(&self, challenge: &str) -> Result<String> {
        if !self.config.allow_explicit_challenge {
            return Err(explicit_challenge_disabled());
        }
        let long_enough =
            validate_base64url_bytes("expectedChallenge", challenge, MAX_EXPLICIT_CHALLENGE_BYTES)
                .is_ok_and(|bytes| bytes.len() >= MIN_EXPLICIT_CHALLENGE_BYTES);
        if !long_enough {
            return Err(explicit_challenge_invalid());
        }
        Ok(challenge.to_owned())
    }
}

/// When `required` is set, the credential owner must be known and equal to it.
fn require_owner(owner: Option<&str>, required: Option<&str>, message: &str) -> Result<()> {
    let Some(required) = required else {
        return Ok(());
    };
    match owner {
        Some(owner) if user_handles_equal(owner, required)? => Ok(()),
        _ => Err(WebAuthnError::new(ErrorCode::UserHandleMismatch, message)),
    }
}

fn descriptor(record: &CredentialRecord) -> CredentialDescriptorInput {
    CredentialDescriptorInput {
        id: record.credential.id.clone(),
        transports: record
            .credential
            .transports
            .iter()
            .map(|t| transport_name(*t).to_owned())
            .collect(),
    }
}

fn transport_name(t: crate::types::AuthenticatorTransport) -> &'static str {
    use crate::types::AuthenticatorTransport as T;
    match t {
        T::Ble => "ble",
        T::Cable => "cable",
        T::Hybrid => "hybrid",
        T::Internal => "internal",
        T::Nfc => "nfc",
        T::SmartCard => "smart-card",
        T::Usb => "usb",
    }
}

// --- Errors (constructed in one place, so tests compare against them) ---------------------

fn credential_deleted() -> WebAuthnError {
    WebAuthnError::new(ErrorCode::CredentialNotFound, "Credential has been deleted")
}

fn caller_credentials_disabled() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::CredentialNotFound,
        "Unknown credential; caller-supplied `credential` is disabled \
         (allowCallerCredentials is false), register it first",
    )
}

fn unknown_credential(allow_caller_credentials: bool) -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::CredentialNotFound,
        if allow_caller_credentials {
            "Unknown credential; pass `credential` or register it first"
        } else {
            "Unknown credential; register it first"
        },
    )
}

fn caller_credential_conflict() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::UserHandleMismatch,
        "A caller-supplied credential cannot be used for a user with stored or deleted credentials",
    )
}

fn explicit_challenge_disabled() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::InvalidInput,
        "An explicit expectedChallenge is disabled (allowExplicitChallenge is false); \
         use the ceremonyId from the matching start call",
    )
}

fn explicit_challenge_invalid() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::InvalidInput,
        format!(
            "expectedChallenge must be base64url encoding \
             {MIN_EXPLICIT_CHALLENGE_BYTES}..={MAX_EXPLICIT_CHALLENGE_BYTES} bytes"
        ),
    )
}

fn enrollment_denied_by_policy() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::EnrollmentNotAuthorized,
        "user.id already has (or had) passkeys and adding one is disabled \
         (existingUserEnrollment is \"deny\")",
    )
}

fn enrollment_grant_required() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::EnrollmentNotAuthorized,
        "user.id already has passkeys: adding one requires the enrollmentGrant returned by a \
         successful sign-in with one of them",
    )
}

fn enrollment_tombstoned() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::EnrollmentNotAuthorized,
        "All passkeys of user.id were deleted: an operator must clear its tombstone before a \
         new passkey can be registered",
    )
}

fn enrollment_raced() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::EnrollmentNotAuthorized,
        "user.id gained a passkey after this ceremony started; start a new registration with \
         an enrollmentGrant",
    )
}

/// Log an enrollment refusal (by static reason category only) and return `error`.
fn refuse(reason: &'static str, error: WebAuthnError) -> WebAuthnError {
    log_event(SecurityEvent::EnrollmentRefused { reason });
    error
}

fn grant_issuer_deleted() -> WebAuthnError {
    grant_rejected("enrollmentGrant was issued by a passkey that has since been deleted")
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::super::enrollment_grant::{
        ENROLLMENT_GRANT_BYTES, ENROLLMENT_GRANT_TTL_MS, GRANT_INVALID, GRANT_WRONG_USER,
    };
    use super::super::response::MAX_DESCRIPTORS as MAX;
    use super::super::test_support::{SoftKey, config, handle};
    use super::*;
    use crate::types::UserInput;
    use crate::utils::{base64url, random_bytes};

    thread_local! {
        /// Per-test (per-thread) fake time for [`RelyingParty::with_clock`].
        static NOW: Cell<i64> = const { Cell::new(1_000_000) };
    }

    fn fake_now() -> i64 {
        NOW.with(Cell::get)
    }

    fn set_now(ms: i64) {
        NOW.with(|n| n.set(ms));
    }

    /// An RP whose store holds `key`, owned by `owner`, with stored counter `counter`.
    fn rp_with(owner: &str, key: &SoftKey, counter: u32) -> RelyingParty {
        let mut rp = RelyingParty::new(config()).unwrap();
        rp.credentials_mut()
            .insert(key.record(owner, counter))
            .unwrap();
        rp
    }

    /// An RP with caller-supplied credentials enabled.
    fn caller_rp() -> RelyingParty {
        RelyingParty::new(ResolvedConfig {
            allow_caller_credentials: true,
            ..config()
        })
        .unwrap()
    }

    /// Like [`rp_with`], with caller-supplied credentials enabled.
    fn caller_rp_with(owner: &str, key: &SoftKey) -> RelyingParty {
        let mut rp = caller_rp();
        rp.credentials_mut().insert(key.record(owner, 0)).unwrap();
        rp
    }

    fn empty_rp() -> RelyingParty {
        RelyingParty::new(config()).unwrap()
    }

    /// An RP with explicit challenges enabled.
    fn explicit_rp() -> RelyingParty {
        RelyingParty::new(ResolvedConfig {
            allow_explicit_challenge: true,
            ..config()
        })
        .unwrap()
    }

    /// Start a ceremony (optionally restricted to `user`); returns (ceremonyId, challenge).
    fn start(rp: &mut RelyingParty, user: Option<&str>) -> (String, String) {
        let s = rp
            .start_authentication(
                AuthenticationOptionsInput::default(),
                user.map(str::to_owned),
            )
            .unwrap();
        (s.ceremony_id, s.options.challenge)
    }

    fn finish(
        rp: &mut RelyingParty,
        ceremony: &str,
        response: &AuthenticationResponseJson,
        credential: Option<StoredCredential>,
        expected: Option<&str>,
    ) -> Result<FinishedAuthentication> {
        rp.finish_authentication(
            ChallengeSource::Ceremony(ceremony),
            response,
            credential,
            expected.map(str::to_owned),
            None,
        )
    }

    fn code(result: Result<FinishedAuthentication>) -> ErrorCode {
        result.map(|_| ()).unwrap_err().code
    }

    fn err<T: fmt::Debug>(result: Result<T>) -> WebAuthnError {
        result.unwrap_err()
    }

    fn registration_input(user_id: Option<&str>) -> RegistrationOptionsInput {
        RegistrationOptionsInput {
            user: UserInput {
                id: user_id.map(str::to_owned),
                name: "alice@example.com".into(),
                display_name: None,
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

    fn start_registration(
        rp: &mut RelyingParty,
        user: &str,
        grant: Option<&str>,
    ) -> Result<StartedRegistration> {
        let mut input = registration_input(Some(user));
        input.enrollment_grant = grant.map(str::to_owned);
        rp.start_registration(input)
    }

    /// Register a fresh key for `user` through a ceremony (with `grant`) and store it.
    fn register(
        rp: &mut RelyingParty,
        user: &str,
        grant: Option<&str>,
    ) -> Result<(SoftKey, FinishedRegistration)> {
        let started = start_registration(rp, user, grant)?;
        let key = SoftKey::new();
        let response = key.register(&started.options.challenge);
        let finished = rp.finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        )?;
        Ok((key, finished))
    }

    /// Sign in with a stored `key` on a ceremony restricted to `user`.
    fn sign_in(rp: &mut RelyingParty, key: &mut SoftKey, user: &str) -> FinishedAuthentication {
        let (ceremony, challenge) = start(rp, Some(user));
        let assertion = key.assert(&challenge, None);
        finish(rp, &ceremony, &assertion, None, None).unwrap()
    }

    fn grant_of(signed_in: &FinishedAuthentication) -> String {
        assert!(
            signed_in.verified.user_verified,
            "grant tests sign in with UV"
        );
        signed_in.enrollment_grant.clone().expect("grant issued")
    }

    fn random_challenge(bytes: usize) -> String {
        base64url::encode(&random_bytes(bytes).unwrap())
    }

    // --- Caller-supplied credential policy (allowCallerCredentials) -----------------------

    #[test]
    fn caller_credential_is_rejected_by_default() {
        let mut rp = RelyingParty::new(config()).unwrap();
        assert!(!rp.config().allow_caller_credentials);
        let (ceremony, challenge) = start(&mut rp, None);
        let mut key = SoftKey::new();
        let assertion = key.assert(&challenge, None);

        let error = err(finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(key.stored(0)),
            None,
        ));

        assert_eq!(error, caller_credentials_disabled());
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = key.assert(&challenge, None);
        let error = err(finish(&mut rp, &ceremony, &assertion, None, None));
        assert_eq!(error, unknown_credential(false));
    }

    #[test]
    fn default_off_does_not_affect_the_store_path() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let assertion = key.assert(&challenge, None);

        let ok = finish(&mut rp, &ceremony, &assertion, Some(key.stored(0)), None).unwrap();

        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert!(ok.store_updated);
    }

    #[test]
    fn caller_credential_cannot_claim_an_owner_with_stored_credentials() {
        let victim = handle("victim");
        let mut rp = caller_rp_with(&victim, &SoftKey::new());
        let (ceremony, challenge) = start(&mut rp, None);
        let mut attacker = SoftKey::new();
        let assertion = attacker.assert(&challenge, None);

        let result = finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(attacker.stored(0)),
            Some(&victim),
        );

        assert_eq!(err(result), caller_credential_conflict());
    }

    #[test]
    fn caller_credential_cannot_satisfy_a_ceremony_for_a_user_with_stored_credentials() {
        let (victim, other) = (handle("victim"), handle("attacker"));
        let mut rp = caller_rp_with(&victim, &SoftKey::new());
        let mut attacker = SoftKey::new();
        for declared in [Some(victim.as_str()), Some(other.as_str()), None] {
            let (ceremony, challenge) = start(&mut rp, Some(&victim));
            let assertion = attacker.assert(&challenge, None);

            let result = finish(
                &mut rp,
                &ceremony,
                &assertion,
                Some(attacker.stored(0)),
                declared,
            );

            assert_eq!(code(result), ErrorCode::UserHandleMismatch, "{declared:?}");
        }
    }

    #[test]
    fn caller_credential_for_a_fresh_owner_is_accepted_when_enabled_without_a_grant() {
        let fresh = handle("fresh");
        let mut rp = caller_rp_with(&handle("someone-else"), &SoftKey::new());
        let (ceremony, challenge) = start(&mut rp, Some(&fresh));
        let mut key = SoftKey::new();
        let assertion = key.assert(&challenge, Some(&fresh));

        let ok = finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(key.stored(0)),
            Some(&fresh),
        )
        .unwrap();

        assert_eq!(ok.user_id.as_deref(), Some(fresh.as_str()));
        assert!(!ok.store_updated);
        assert_eq!(
            ok.enrollment_grant, None,
            "ownership was not verified by the server"
        );
        assert!(rp.grants.is_empty());
    }

    #[test]
    fn caller_credential_public_key_is_capped() {
        let mut rp = caller_rp();
        let mut key = SoftKey::new();
        let mut oversized = key.stored(0);
        oversized.public_key = base64url::encode(&[1u8; MAX_COSE_KEY_BYTES + 1]);
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = key.assert(&challenge, None);

        let error = err(finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(oversized),
            None,
        ));

        assert_eq!(
            error,
            validate_base64url_bytes("credential.publicKey", "", MAX_COSE_KEY_BYTES).unwrap_err()
        );
    }

    // --- Credential selection helper ----------------------------------------------------

    #[test]
    fn select_credential_prefers_the_store_and_applies_the_policy() {
        let alice = handle("alice");
        let stored_key = SoftKey::new();
        let caller_key = SoftKey::new();
        let rp = caller_rp_with(&alice, &stored_key);

        let from_store = rp
            .select_credential(
                &stored_key.id,
                Some(caller_key.stored(9)),
                Some(alice.clone()),
            )
            .unwrap();
        assert_eq!(from_store.credential, stored_key.stored(0));
        assert_eq!(from_store.owner.as_deref(), Some(alice.as_str()));
        assert_eq!(
            from_store.expected_on_store.as_deref(),
            Some(alice.as_str())
        );
        assert!(from_store.record.is_some());

        let bob = handle("bob");
        let from_caller = rp
            .select_credential(
                &caller_key.id,
                Some(caller_key.stored(9)),
                Some(bob.clone()),
            )
            .unwrap();
        assert_eq!(from_caller.credential, caller_key.stored(9));
        assert_eq!(from_caller.owner, Some(bob));
        assert_eq!(from_caller.expected_on_store, None);
        assert_eq!(from_caller.record, None);

        assert_eq!(
            rp.select_credential(&caller_key.id, None, None)
                .unwrap_err(),
            unknown_credential(true)
        );
        let strict = rp_with(&alice, &stored_key, 0);
        assert_eq!(
            strict
                .select_credential(&caller_key.id, Some(caller_key.stored(0)), None)
                .unwrap_err(),
            caller_credentials_disabled()
        );
    }

    // --- Revocation ----------------------------------------------------------------------

    #[test]
    fn deleted_credential_is_rejected_on_the_store_and_caller_paths() {
        let (alice, fresh) = (handle("alice"), handle("fresh"));
        let mut key = SoftKey::new();
        let mut rp = caller_rp_with(&alice, &key);
        assert!(rp.credentials_mut().delete(&key.id).unwrap());

        for credential in [None, Some(key.stored(0))] {
            for expected in [None, Some(alice.as_str()), Some(fresh.as_str())] {
                let (ceremony, challenge) = start(&mut rp, None);
                let assertion = key.assert(&challenge, None);

                let error = err(finish(
                    &mut rp,
                    &ceremony,
                    &assertion,
                    credential.clone(),
                    expected,
                ));

                assert_eq!(error, credential_deleted(), "{expected:?}");
            }
        }
    }

    #[test]
    fn deleted_credential_id_cannot_be_registered_again() {
        let (alice, bob) = (handle("alice"), handle("bob"));
        let key = SoftKey::new();
        let mut rp = empty_rp();
        let started = start_registration(&mut rp, &alice, None).unwrap();
        let response = key.register(&started.options.challenge);
        let source = ChallengeSource::Ceremony(&started.ceremony_id);
        assert!(
            rp.finish_registration(source, &response, None, true)
                .unwrap()
                .stored
        );
        assert!(rp.credentials_mut().delete(&key.id).unwrap());

        // Bob is a new user, so his ceremony starts; the revoked ID is still refused.
        for persist in [true, false] {
            let started = start_registration(&mut rp, &bob, None).unwrap();
            let response = key.register(&started.options.challenge);
            let source = ChallengeSource::Ceremony(&started.ceremony_id);

            let error = err(rp.finish_registration(source, &response, None, persist));

            assert_eq!(error, revoked_registration(), "persist={persist}");
        }
        assert!(rp.credentials().get(&key.id).is_none());
        assert_eq!(
            rp.credentials_mut()
                .insert(key.record(&alice, 0))
                .unwrap_err(),
            revoked_registration(),
            "the store refuses it directly too"
        );
    }

    // --- H-1: caller-supplied credential (allowCallerCredentials on) ---------------------

    #[test]
    fn forged_user_handle_with_caller_credential_on_restricted_ceremony_is_rejected() {
        let victim = handle("victim");
        let mut rp = caller_rp();
        let (ceremony, challenge) = start(&mut rp, Some(&victim));
        let mut attacker = SoftKey::new();
        let forged = attacker.assert(&challenge, Some(&victim));

        let result = finish(&mut rp, &ceremony, &forged, Some(attacker.stored(0)), None);

        assert_eq!(code(result), ErrorCode::UserHandleMismatch);
        assert_eq!(
            code(finish(
                &mut rp,
                &ceremony,
                &forged,
                Some(attacker.stored(0)),
                None
            )),
            ErrorCode::ChallengeNotFound,
            "the failed attempt consumed the ceremony"
        );
    }

    #[test]
    fn caller_credential_declared_for_another_user_cannot_satisfy_a_restricted_ceremony() {
        let victim = handle("victim");
        let mut rp = caller_rp();
        let (ceremony, challenge) = start(&mut rp, Some(&victim));
        let mut attacker = SoftKey::new();
        let forged = attacker.assert(&challenge, Some(&victim));

        let result = finish(
            &mut rp,
            &ceremony,
            &forged,
            Some(attacker.stored(0)),
            Some(&handle("attacker")),
        );

        assert_eq!(code(result), ErrorCode::UserHandleMismatch);
    }

    #[test]
    fn caller_credential_with_declared_owner_satisfies_a_restricted_ceremony() {
        let alice = handle("alice");
        let mut rp = caller_rp();
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let mut key = SoftKey::new();
        let assertion = key.assert(&challenge, None);

        let ok = finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(key.stored(0)),
            Some(&alice),
        )
        .unwrap();

        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert!(!ok.store_updated);
        assert_eq!(ok.user_name, None);
    }

    #[test]
    fn user_id_never_equals_a_forged_user_handle() {
        let victim = handle("victim");
        let mut rp = caller_rp();
        let (ceremony, challenge) = start(&mut rp, None);
        let mut attacker = SoftKey::new();
        let forged = attacker.assert(&challenge, Some(&victim));

        let ok = finish(&mut rp, &ceremony, &forged, Some(attacker.stored(0)), None).unwrap();

        assert_eq!(ok.user_id, None, "owner unknown: no identity is reported");
        assert_eq!(
            ok.verified.user_handle.as_deref(),
            Some(victim.as_str()),
            "the claim is passed through, unverified"
        );
    }

    #[test]
    fn forged_user_handle_against_a_declared_owner_is_rejected() {
        let mut rp = caller_rp();
        let (ceremony, challenge) = start(&mut rp, None);
        let mut key = SoftKey::new();
        let forged = key.assert(&challenge, Some(&handle("victim")));

        let result = finish(
            &mut rp,
            &ceremony,
            &forged,
            Some(key.stored(0)),
            Some(&handle("alice")),
        );

        assert_eq!(code(result), ErrorCode::UserHandleMismatch);
    }

    // --- Store path ----------------------------------------------------------------------

    #[test]
    fn store_record_overrides_a_caller_supplied_credential() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = key.assert(&challenge, None);
        // Same credential ID, but another key and a different owner claim via the caller.
        let impostor = SoftKey::with_id(&key.id).stored(0);

        let ok = finish(&mut rp, &ceremony, &assertion, Some(impostor), None).unwrap();

        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert!(ok.store_updated);
        assert_eq!(rp.credentials().get(&key.id).unwrap().credential.counter, 1);
    }

    #[test]
    fn caller_supplied_counter_cannot_defeat_clone_detection() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 10);
        let (ceremony, challenge) = start(&mut rp, None);
        let replayed = key.assert(&challenge, None); // sign count 1 <= stored 10

        let result = finish(&mut rp, &ceremony, &replayed, Some(key.stored(0)), None);

        assert_eq!(code(result), ErrorCode::CounterRegression);
        assert!(rp.grants.is_empty(), "no grant for a failed sign-in");
    }

    #[test]
    fn caller_key_for_a_stored_credential_id_is_not_trusted() {
        let victim_key = SoftKey::new();
        let mut rp = rp_with(&handle("victim"), &victim_key, 0);
        let (ceremony, challenge) = start(&mut rp, None);
        let mut attacker = SoftKey::with_id(&victim_key.id);
        let forged = attacker.assert(&challenge, None);

        let result = finish(&mut rp, &ceremony, &forged, Some(attacker.stored(0)), None);

        assert_eq!(code(result), ErrorCode::SignatureInvalid);
        assert!(rp.grants.is_empty());
    }

    #[test]
    fn store_owner_must_equal_the_restricted_user() {
        let mut key = SoftKey::new();
        let mut rp = rp_with(&handle("attacker"), &key, 0);
        let victim = handle("victim");
        for claim in [None, Some(victim.as_str())] {
            let (ceremony, challenge) = start(&mut rp, Some(&victim));
            let assertion = key.assert(&challenge, claim);

            let result = finish(&mut rp, &ceremony, &assertion, None, None);

            assert_eq!(code(result), ErrorCode::UserHandleMismatch, "{claim:?}");
        }
        assert!(rp.grants.is_empty());
    }

    #[test]
    fn store_owner_must_equal_expected_user_handle() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        // An honest claim of the real owner does not let expectedUserHandle name someone else.
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = key.assert(&challenge, Some(&alice));

        let result = finish(&mut rp, &ceremony, &assertion, None, Some(&handle("bob")));

        assert_eq!(code(result), ErrorCode::UserHandleMismatch);
    }

    #[test]
    fn omitted_user_handle_takes_identity_from_the_owner_without_bypassing_expectations() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);

        let (ceremony, challenge) = start(&mut rp, None);
        let no_claim = key.assert(&challenge, None);
        let mismatched = finish(&mut rp, &ceremony, &no_claim, None, Some(&handle("bob")));
        assert_eq!(code(mismatched), ErrorCode::UserHandleMismatch);

        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let no_claim = key.assert(&challenge, Some(""));
        let ok = finish(&mut rp, &ceremony, &no_claim, None, Some(&alice)).unwrap();
        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert_eq!(ok.verified.user_handle, None);
    }

    #[test]
    fn forged_user_handle_on_the_store_path_is_rejected() {
        let mut key = SoftKey::new();
        let mut rp = rp_with(&handle("alice"), &key, 0);
        let (ceremony, challenge) = start(&mut rp, None);
        let forged = key.assert(&challenge, Some(&handle("victim")));

        assert_eq!(
            code(finish(&mut rp, &ceremony, &forged, None, None)),
            ErrorCode::UserHandleMismatch
        );
        assert_eq!(rp.credentials().get(&key.id).unwrap().credential.counter, 0);
    }

    #[test]
    fn honest_store_sign_in_reports_the_owner() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let assertion = key.assert(&challenge, Some(&alice));

        let ok = finish(&mut rp, &ceremony, &assertion, None, Some(&alice)).unwrap();

        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert_eq!(ok.user_name.as_deref(), Some("YWxpY2U@example.com"));
        assert!(ok.store_updated);
    }

    #[test]
    fn forged_signatures_do_not_reveal_credential_ownership() {
        let key = SoftKey::new();
        let mut rp = rp_with(&handle("alice"), &key, 0);
        let bob = handle("bob");
        let (ceremony, challenge) = start(&mut rp, Some(&bob));
        let mut forged = SoftKey::with_id(&key.id).assert(&challenge, Some(&bob));
        forged.response.signature = base64url::encode(&[0u8; 64]);

        let result = finish(&mut rp, &ceremony, &forged, None, Some(&bob));

        assert_eq!(code(result), ErrorCode::SignatureInvalid);
    }

    // --- Enrollment grants ---------------------------------------------------------------

    #[test]
    fn store_sign_in_issues_a_single_use_grant() {
        set_now(5_000_000);
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0).with_clock(fake_now);

        let signed_in = sign_in(&mut rp, &mut key, &alice);

        let grant = grant_of(&signed_in);
        assert_eq!(
            base64url::decode(&grant).unwrap().len(),
            ENROLLMENT_GRANT_BYTES
        );
        assert_eq!(
            signed_in.enrollment_grant_expires_at_ms,
            Some(5_000_000 + ENROLLMENT_GRANT_TTL_MS)
        );
        let json = serde_json::to_value(&signed_in).unwrap();
        assert_eq!(json["enrollmentGrant"], grant.as_str());
        assert!(
            !format!("{signed_in:?}").contains(&grant),
            "Debug redacts the grant"
        );
        let without = sign_in(&mut rp, &mut key, &alice);
        assert_ne!(
            grant_of(&without),
            grant,
            "every sign-in mints a fresh grant"
        );
    }

    #[test]
    fn grant_requires_the_uv_flag_but_sign_in_without_uv_still_succeeds() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);

        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let up_only = key.assert_up_only(&challenge, None);
        let ok = finish(&mut rp, &ceremony, &up_only, None, None).unwrap();

        assert!(!ok.verified.user_verified);
        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert!(ok.store_updated);
        assert_eq!(ok.enrollment_grant, None);
        assert_eq!(ok.enrollment_grant_expires_at_ms, None);
        let json = serde_json::to_value(&ok).unwrap();
        assert!(json.get("enrollmentGrant").is_none(), "{json}");
        assert!(json.get("enrollmentGrantExpiresAtMs").is_none(), "{json}");
        assert!(rp.grants.is_empty());

        let with_uv = sign_in(&mut rp, &mut key, &alice);
        assert!(with_uv.verified.user_verified);
        assert!(with_uv.enrollment_grant.is_some());
    }

    #[test]
    fn existing_user_needs_a_grant_and_it_works_once() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);

        assert_eq!(
            err(register(&mut rp, &alice, None)),
            enrollment_grant_required()
        );
        assert!(
            rp.ceremonies.is_empty(),
            "a refused start stores no ceremony"
        );

        let grant = grant_of(&sign_in(&mut rp, &mut key, &alice));
        let (second, finished) = register(&mut rp, &alice, Some(&grant)).unwrap();
        assert!(finished.stored);
        assert_eq!(finished.user_id.as_deref(), Some(alice.as_str()));
        assert_eq!(rp.credentials().list(Some(&alice)).len(), 2);
        assert!(rp.credentials().get(&second.id).is_some());

        assert_eq!(
            err(register(&mut rp, &alice, Some(&grant))),
            grant_rejected(GRANT_INVALID),
            "single use"
        );
    }

    #[test]
    fn grant_expires() {
        set_now(1_000_000);
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0).with_clock(fake_now);
        let grant = grant_of(&sign_in(&mut rp, &mut key, &alice));

        set_now(1_000_000 + ENROLLMENT_GRANT_TTL_MS);

        assert_eq!(
            err(start_registration(&mut rp, &alice, Some(&grant))),
            grant_rejected(GRANT_INVALID)
        );
    }

    #[test]
    fn grant_for_another_user_is_rejected_and_consumed() {
        let (alice, bob) = (handle("alice"), handle("bob"));
        let (mut alice_key, bob_key) = (SoftKey::new(), SoftKey::new());
        let mut rp = rp_with(&alice, &alice_key, 0);
        rp.credentials_mut()
            .insert(bob_key.record(&bob, 0))
            .unwrap();
        let grant = grant_of(&sign_in(&mut rp, &mut alice_key, &alice));

        assert_eq!(
            err(start_registration(&mut rp, &bob, Some(&grant))),
            grant_rejected(GRANT_WRONG_USER)
        );
        assert_eq!(
            err(start_registration(&mut rp, &alice, Some(&grant))),
            grant_rejected(GRANT_INVALID),
            "the wrong-user attempt consumed it"
        );

        let grant = grant_of(&sign_in(&mut rp, &mut alice_key, &alice));
        assert_eq!(
            err(start_registration(&mut rp, &handle("carol"), Some(&grant))),
            grant_rejected(GRANT_WRONG_USER),
            "a supplied grant is checked for a new user too"
        );
    }

    #[test]
    fn malformed_grants_are_rejected_without_echo() {
        let alice = handle("alice");
        let mut rp = rp_with(&alice, &SoftKey::new(), 0);
        let big = "A".repeat(512 * 1024);
        for bad in ["", "AQID", big.as_str(), "!!!!!!!!!!!!!!!!!!!!!!"] {
            let error = err(start_registration(&mut rp, &alice, Some(bad)));
            assert_eq!(error, grant_rejected(GRANT_INVALID));
        }
    }

    #[test]
    fn deny_policy_refuses_existing_users_even_with_a_grant() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let grant = grant_of(&sign_in(&mut rp, &mut key, &alice));
        let other_grant = grant_of(&sign_in(&mut rp, &mut key, &alice));
        let started = start_registration(&mut rp, &alice, Some(&other_grant)).unwrap();
        rp.config.existing_user_enrollment = ExistingUserEnrollment::Deny;

        assert_eq!(
            err(start_registration(&mut rp, &alice, Some(&grant))),
            enrollment_denied_by_policy()
        );
        assert_eq!(
            err(start_registration(&mut rp, &alice, None)),
            enrollment_denied_by_policy()
        );
        let response = SoftKey::new().register(&started.options.challenge);
        assert_eq!(
            err(rp.finish_registration(
                ChallengeSource::Ceremony(&started.ceremony_id),
                &response,
                None,
                true
            )),
            enrollment_denied_by_policy(),
            "finish re-checks the policy"
        );
        assert_eq!(
            sign_in(&mut rp, &mut key, &alice).enrollment_grant,
            None,
            "no grants are issued under deny"
        );
        assert!(
            register(&mut rp, &handle("new"), None).is_ok(),
            "new users still register"
        );
    }

    #[test]
    fn new_users_need_no_grant() {
        let mut rp = empty_rp();
        let (_, finished) = register(&mut rp, &handle("alice"), None).unwrap();
        assert!(finished.stored);
        let started = rp.start_registration(registration_input(None)).unwrap();
        assert_eq!(
            started.options.user.id.len(),
            43,
            "generated 32-byte handle"
        );
    }

    #[test]
    fn grant_less_ceremony_cannot_race_in_after_the_user_gained_a_credential() {
        let alice = handle("alice");
        let mut rp = empty_rp();
        let late = [
            start_registration(&mut rp, &alice, None).unwrap(),
            start_registration(&mut rp, &alice, None).unwrap(),
        ];
        register(&mut rp, &alice, None).unwrap();

        for (started, persist) in late.iter().zip([true, false]) {
            let response = SoftKey::new().register(&started.options.challenge);
            let result = rp.finish_registration(
                ChallengeSource::Ceremony(&started.ceremony_id),
                &response,
                None,
                persist,
            );

            assert_eq!(err(result), enrollment_raced(), "persist={persist}");
        }
        assert_eq!(rp.credentials().list(Some(&alice)).len(), 1);
    }

    #[test]
    fn grant_dies_with_the_credential_that_issued_it() {
        let alice = handle("alice");
        let (mut used, other) = (SoftKey::new(), SoftKey::new());
        let mut rp = rp_with(&alice, &used, 0);
        rp.credentials_mut()
            .insert(other.record(&alice, 0))
            .unwrap();

        let grant = grant_of(&sign_in(&mut rp, &mut used, &alice));
        let started_ok = start_registration(&mut rp, &alice, Some(&grant)).unwrap();
        // The issuing credential is deleted between start and finish; alice keeps `other`.
        assert!(rp.credentials_mut().delete(&used.id).unwrap());
        let response = SoftKey::new().register(&started_ok.options.challenge);
        let result = rp.finish_registration(
            ChallengeSource::Ceremony(&started_ok.ceremony_id),
            &response,
            None,
            true,
        );

        assert_eq!(err(result), grant_issuer_deleted());
        assert_eq!(rp.credentials().list(Some(&alice)).len(), 1);
    }

    #[test]
    fn grant_from_a_deleted_credential_cannot_start_a_registration() {
        let alice = handle("alice");
        let (mut used, other) = (SoftKey::new(), SoftKey::new());
        let mut rp = rp_with(&alice, &used, 0);
        rp.credentials_mut()
            .insert(other.record(&alice, 0))
            .unwrap();
        let grant = grant_of(&sign_in(&mut rp, &mut used, &alice));
        assert!(rp.credentials_mut().delete(&used.id).unwrap());

        assert_eq!(
            err(start_registration(&mut rp, &alice, Some(&grant))),
            grant_issuer_deleted()
        );
    }

    #[test]
    fn counter_warning_sign_in_earns_no_grant() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = RelyingParty::new(ResolvedConfig {
            counter_policy: crate::types::CounterPolicy::Lenient,
            ..config()
        })
        .unwrap();
        rp.credentials_mut().insert(key.record(&alice, 10)).unwrap();
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let regressed = key.assert(&challenge, None); // sign count 1 <= stored 10

        let ok = finish(&mut rp, &ceremony, &regressed, None, None).unwrap();

        assert!(ok.verified.counter_warning);
        assert!(ok.verified.user_verified);
        assert_eq!(ok.enrollment_grant, None);
        assert!(rp.grants.is_empty());
    }

    // --- requireUserVerification is a floor ----------------------------------------------

    fn uv_required_rp(owner: &str, key: &SoftKey) -> RelyingParty {
        let mut rp = RelyingParty::new(ResolvedConfig {
            require_user_verification: true,
            ..config()
        })
        .unwrap();
        rp.credentials_mut().insert(key.record(owner, 0)).unwrap();
        rp
    }

    #[test]
    fn caller_cannot_relax_the_configured_uv_requirement_for_sign_in() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = uv_required_rp(&alice, &key);
        for relax in [Some(false), None] {
            let (ceremony, challenge) = start(&mut rp, Some(&alice));
            let up_only = key.assert_up_only(&challenge, None);

            let result = rp.finish_authentication(
                ChallengeSource::Ceremony(&ceremony),
                &up_only,
                None,
                None,
                relax,
            );

            assert_eq!(
                code(result),
                ErrorCode::UserVerificationRequired,
                "{relax:?}"
            );
        }
        assert!(rp.grants.is_empty());
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let with_uv = key.assert(&challenge, None);
        let ok = rp
            .finish_authentication(
                ChallengeSource::Ceremony(&ceremony),
                &with_uv,
                None,
                None,
                Some(false),
            )
            .unwrap();
        assert!(ok.enrollment_grant.is_some());
    }

    #[test]
    fn caller_cannot_relax_the_configured_uv_requirement_for_registration() {
        let mut rp = RelyingParty::new(ResolvedConfig {
            require_user_verification: true,
            ..config()
        })
        .unwrap();
        for relax in [Some(false), None] {
            let started = start_registration(&mut rp, &handle("new"), None).unwrap();
            let up_only = SoftKey::new().register_up_only(&started.options.challenge);

            let result = rp.finish_registration(
                ChallengeSource::Ceremony(&started.ceremony_id),
                &up_only,
                relax,
                true,
            );

            assert_eq!(
                result.map(|_| ()).unwrap_err().code,
                ErrorCode::UserVerificationRequired,
                "{relax:?}"
            );
        }
        assert_eq!(rp.credentials().list(None).len(), 0);
    }

    #[test]
    fn caller_can_still_tighten_uv_when_the_config_does_not_require_it() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let (ceremony, challenge) = start(&mut rp, Some(&alice));
        let up_only = key.assert_up_only(&challenge, None);

        let result = rp.finish_authentication(
            ChallengeSource::Ceremony(&ceremony),
            &up_only,
            None,
            None,
            Some(true),
        );

        assert_eq!(code(result), ErrorCode::UserVerificationRequired);
    }

    #[test]
    fn startup_warnings_flag_memory_only_storage_and_weaker_modes() {
        let quiet_dir = std::env::temp_dir().join(format!(
            "webauthn-mcp-warn-{}",
            crate::utils::to_hex(&random_bytes(8).unwrap())
        ));
        std::fs::create_dir(&quiet_dir).unwrap();
        let persistent = RelyingParty::new(ResolvedConfig {
            credentials_file: Some(quiet_dir.join("credentials.json")),
            ..config()
        });
        let _ = std::fs::remove_dir_all(&quiet_dir);
        assert_eq!(persistent.unwrap().startup_warnings(), Vec::<&str>::new());

        let memory = empty_rp().startup_warnings();
        assert_eq!(memory.len(), 1);
        assert!(memory[0].contains("in memory only"), "{memory:?}");

        let loose = RelyingParty::new(ResolvedConfig {
            allow_caller_credentials: true,
            allow_explicit_challenge: true,
            ..config()
        })
        .unwrap()
        .startup_warnings();
        assert_eq!(loose.len(), 3);
        assert!(loose.iter().all(|w| !w.contains('\n')));
    }

    // --- Tombstones ----------------------------------------------------------------------

    #[test]
    fn tombstoned_user_cannot_enroll_until_an_operator_clears_it() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let grant = grant_of(&sign_in(&mut rp, &mut key, &alice));
        assert!(rp.credentials_mut().delete(&key.id).unwrap());

        assert_eq!(
            err(register(&mut rp, &alice, None)),
            enrollment_tombstoned()
        );
        assert_eq!(
            err(register(&mut rp, &alice, Some(&grant))),
            enrollment_tombstoned(),
            "a grant from before the deletion does not help"
        );

        assert!(rp.credentials_mut().clear_tombstone(&alice).unwrap());
        let (_, finished) = register(&mut rp, &alice, None).unwrap();
        assert!(
            finished.stored,
            "after the operator action alice is a new user again"
        );
    }

    #[test]
    fn tombstone_flooding_cannot_evict_a_victim() {
        let victim = handle("victim");
        let mut rp = caller_rp();
        let (victim_key, _) = register(&mut rp, &victim, None).unwrap();
        assert!(rp.credentials_mut().delete(&victim_key.id).unwrap());
        rp.credentials_mut().saturate_tombstones_for_tests();

        // The attacker's next throwaway user cannot be deleted: nothing is evicted.
        let throwaway = handle("throwaway");
        let (throwaway_key, _) = register(&mut rp, &throwaway, None).unwrap();
        assert_eq!(
            rp.credentials_mut().delete(&throwaway_key.id).unwrap_err(),
            super::super::credential_store::tombstone_list_full()
        );
        assert!(rp.credentials().get(&throwaway_key.id).is_some());

        assert!(rp.credentials().is_tombstoned(&victim));
        assert_eq!(
            err(register(&mut rp, &victim, None)),
            enrollment_tombstoned()
        );
        let mut attacker = SoftKey::new();
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = attacker.assert(&challenge, None);
        let claim = finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(attacker.stored(0)),
            Some(&victim),
        );
        assert_eq!(err(claim), caller_credential_conflict());
    }

    #[test]
    fn registration_raced_by_a_deletion_is_refused() {
        let alice = handle("alice");
        let mut rp = empty_rp();
        let started = start_registration(&mut rp, &alice, None).unwrap();
        let (key, _) = register(&mut rp, &alice, None).unwrap();
        assert!(rp.credentials_mut().delete(&key.id).unwrap());

        let response = SoftKey::new().register(&started.options.challenge);
        let result = rp.finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        );

        assert_eq!(err(result), enrollment_tombstoned());
    }

    #[test]
    fn caller_credential_is_refused_for_a_tombstoned_user() {
        let alice = handle("alice");
        let key = SoftKey::new();
        let mut rp = caller_rp_with(&alice, &key);
        assert!(rp.credentials_mut().delete(&key.id).unwrap());
        let mut attacker = SoftKey::new();

        for restricted in [None, Some(alice.as_str())] {
            let (ceremony, challenge) = start(&mut rp, restricted);
            let assertion = attacker.assert(&challenge, None);
            let result = finish(
                &mut rp,
                &ceremony,
                &assertion,
                Some(attacker.stored(0)),
                Some(&alice),
            );
            assert_eq!(err(result), caller_credential_conflict(), "{restricted:?}");
        }

        assert!(rp.credentials_mut().clear_tombstone(&alice).unwrap());
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = attacker.assert(&challenge, None);
        let ok = finish(
            &mut rp,
            &ceremony,
            &assertion,
            Some(attacker.stored(0)),
            Some(&alice),
        );
        assert!(
            ok.is_ok(),
            "an operator-cleared user is treated as never seen"
        );
    }

    #[test]
    fn tombstone_persists_across_reopening() {
        let dir = std::env::temp_dir().join(format!(
            "webauthn-mcp-rp-{}",
            crate::utils::to_hex(&random_bytes(8).unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("credentials.json");
        let alice = handle("alice");
        let persistent = || ResolvedConfig {
            credentials_file: Some(file.clone()),
            allow_caller_credentials: true,
            ..config()
        };
        let mut rp = RelyingParty::new(persistent()).unwrap();
        let (key, _) = register(&mut rp, &alice, None).unwrap();
        assert!(rp.credentials_mut().delete(&key.id).unwrap());

        let mut reopened = RelyingParty::new(persistent()).unwrap();
        let tombstoned = register(&mut reopened, &alice, None).map(|_| ());
        let mut attacker = SoftKey::new();
        let (ceremony, challenge) = start(&mut reopened, None);
        let assertion = attacker.assert(&challenge, None);
        let claimed = finish(
            &mut reopened,
            &ceremony,
            &assertion,
            Some(attacker.stored(0)),
            Some(&alice),
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(tombstoned.unwrap_err(), enrollment_tombstoned());
        assert_eq!(err(claimed), caller_credential_conflict());
    }

    // --- Explicit challenges (allowExplicitChallenge) ------------------------------------

    #[test]
    fn explicit_challenges_are_refused_by_default_on_both_finish_paths() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        assert!(!rp.config().allow_explicit_challenge);
        let challenge = random_challenge(32);

        let assertion = key.assert(&challenge, None);
        let auth = rp.finish_authentication(
            ChallengeSource::Explicit(&challenge),
            &assertion,
            None,
            None,
            None,
        );
        let response = SoftKey::new().register(&challenge);
        let reg =
            rp.finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true);

        assert_eq!(err(auth), explicit_challenge_disabled());
        assert_eq!(err(reg), explicit_challenge_disabled());
        assert_eq!(rp.credentials().get(&key.id).unwrap().credential.counter, 0);
    }

    #[test]
    fn explicit_challenges_work_when_enabled_but_earn_no_grant() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = explicit_rp();
        rp.credentials_mut().insert(key.record(&alice, 0)).unwrap();
        let challenge = random_challenge(MIN_EXPLICIT_CHALLENGE_BYTES);

        let assertion = key.assert(&challenge, None);
        let ok = rp
            .finish_authentication(
                ChallengeSource::Explicit(&challenge),
                &assertion,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(ok.user_id.as_deref(), Some(alice.as_str()));
        assert!(ok.store_updated);
        assert_eq!(ok.enrollment_grant, None, "no proof of a fresh sign-in");

        let response = SoftKey::new().register(&challenge);
        let reg = rp
            .finish_registration(ChallengeSource::Explicit(&challenge), &response, None, true)
            .unwrap();
        assert!(!reg.stored);
        assert_eq!(reg.user_id, None);
    }

    #[test]
    fn short_or_malformed_explicit_challenges_are_refused() {
        let mut key = SoftKey::new();
        let mut rp = explicit_rp();
        rp.credentials_mut()
            .insert(key.record(&handle("alice"), 0))
            .unwrap();
        let too_long = random_challenge(MAX_EXPLICIT_CHALLENGE_BYTES + 1);
        let short = random_challenge(MIN_EXPLICIT_CHALLENGE_BYTES - 1);
        for bad in [short.as_str(), "AQID", "", "not base64!", too_long.as_str()] {
            let assertion = key.assert(bad, None);
            let auth = rp.finish_authentication(
                ChallengeSource::Explicit(bad),
                &assertion,
                None,
                None,
                None,
            );
            let response = SoftKey::new().register(bad);
            let reg =
                rp.finish_registration(ChallengeSource::Explicit(bad), &response, None, false);

            assert_eq!(err(auth), explicit_challenge_invalid(), "{bad:.16}");
            assert_eq!(err(reg), explicit_challenge_invalid(), "{bad:.16}");
        }
    }

    // --- Input validation ----------------------------------------------------------------

    #[test]
    fn malformed_expected_user_handle_is_invalid_input_and_consumes_the_ceremony() {
        let mut key = SoftKey::new();
        let mut rp = rp_with(&handle("alice"), &key, 0);
        let (ceremony, challenge) = start(&mut rp, None);
        let assertion = key.assert(&challenge, None);
        let oversized = "A".repeat(4096);

        let result = finish(&mut rp, &ceremony, &assertion, None, Some(&oversized));

        assert_eq!(code(result), ErrorCode::InvalidInput);
        assert_eq!(
            code(finish(&mut rp, &ceremony, &assertion, None, None)),
            ErrorCode::ChallengeNotFound
        );
    }

    #[test]
    fn start_authentication_rejects_invalid_user_ids_without_storing_a_ceremony() {
        let mut rp = empty_rp();
        let big = "A".repeat(512 * 1024);
        let sixty_five = base64url::encode(&[1u8; 65]);
        for bad in [big.as_str(), sixty_five.as_str(), "", "not base64!"] {
            let error = rp
                .start_authentication(AuthenticationOptionsInput::default(), Some(bad.to_owned()))
                .unwrap_err();
            assert_eq!(error, validate_user_handle("userId", bad).unwrap_err());
        }
        assert!(rp.ceremonies.is_empty());
    }

    fn descriptors(n: usize) -> Vec<CredentialDescriptorInput> {
        (0..n)
            .map(|i| CredentialDescriptorInput {
                id: base64url::encode(&u32::try_from(i).unwrap().to_be_bytes()),
                transports: vec![],
            })
            .collect()
    }

    #[test]
    fn caller_descriptor_lists_are_bounded() {
        let mut rp = empty_rp();
        let auth = AuthenticationOptionsInput {
            allow_credentials: descriptors(257),
            ..AuthenticationOptionsInput::default()
        };
        assert_eq!(
            rp.start_authentication(auth, None).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let mut reg = registration_input(None);
        reg.exclude_credentials = descriptors(257);
        assert_eq!(
            rp.start_registration(reg).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert!(rp.ceremonies.is_empty());
    }

    #[test]
    fn store_derived_exclusions_do_not_count_against_the_caller_limit() {
        let alice = handle("alice");
        let mut key = SoftKey::new();
        let mut rp = rp_with(&alice, &key, 0);
        let mut reg = registration_input(Some(&alice));
        reg.exclude_credentials = descriptors(MAX);
        reg.enrollment_grant = Some(grant_of(&sign_in(&mut rp, &mut key, &alice)));

        let started = rp.start_registration(reg).unwrap();

        assert_eq!(started.options.exclude_credentials.len(), MAX + 1);
    }

    #[test]
    fn start_registration_rejects_an_oversized_user_id() {
        let mut rp = empty_rp();
        let big = "A".repeat(512 * 1024);
        let error = rp
            .start_registration(registration_input(Some(&big)))
            .unwrap_err();
        assert_eq!(error, validate_user_handle("user.id", &big).unwrap_err());
    }
}
