//! Single-use, short-lived enrollment grants.
//!
//! A grant is issued by `RelyingParty::finish_authentication` after a successful sign-in with
//! a credential from the server store whose assertion has the UV (user verified) flag set, and
//! lets `RelyingParty::start_registration` add another
//! credential to that same user. It proves that whoever registers the new credential has just
//! used one of the user's existing credentials, so a "none"-attestation response alone can no
//! longer attach an attacker's key to an existing account. UV is required because adding a
//! sign-in method is a step-up action: user presence alone (a touch on an unattended security
//! key) must not be enough to enroll a new credential.
//!
//! A grant is a 128-bit CSPRNG token, bound to the owner's user handle and to the credential
//! that signed in. Grants live in memory only (a restart invalidates them), are compared in
//! constant time and are consumed by their first use, valid or not.

use std::collections::VecDeque;
use std::fmt;

use super::security_log::{SecurityEvent, log_event};
use crate::types::{Base64Url, ErrorCode};
use crate::utils::{Result, WebAuthnError, base64url, random_bytes, timing_safe_eq};

/// Lifetime of an enrollment grant.
pub const ENROLLMENT_GRANT_TTL_MS: i64 = 300_000;

/// Decoded size of an enrollment grant (128 bits).
pub const ENROLLMENT_GRANT_BYTES: usize = 16;

/// Most outstanding grants. When full, expired grants are dropped first, then the oldest.
/// Grants are only minted by successful sign-ins, so the bound limits memory and the
/// (linear, constant-time-per-entry) lookup rather than an attacker-driven resource.
pub const MAX_PENDING_ENROLLMENT_GRANTS: usize = 10_000;

/// What a redeemed grant was issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedGrant {
    /// The user handle the grant is bound to (already checked against the requested user).
    pub user_id: Base64Url,
    /// The stored credential whose sign-in issued the grant.
    pub credential_id: Base64Url,
}

#[derive(Clone)]
struct Grant {
    token: String,
    user_id: Base64Url,
    credential_id: Base64Url,
    expires_at_ms: i64,
}

/// Redacts the token and the user handle: `RelyingParty` is `Debug`, and neither may be logged.
impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("token", &"<redacted>")
            .field("user_id", &"<redacted>")
            .field("credential_id", &self.credential_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Bounded in-memory store of outstanding enrollment grants (oldest first).
#[derive(Debug)]
pub struct EnrollmentGrantStore {
    entries: VecDeque<Grant>,
    max_entries: usize,
}

impl Default for EnrollmentGrantStore {
    fn default() -> Self {
        Self::new(MAX_PENDING_ENROLLMENT_GRANTS)
    }
}

/// Every grant failure: one code, a message that never echoes the grant.
pub(super) fn grant_rejected(reason: &str) -> WebAuthnError {
    WebAuthnError::new(ErrorCode::EnrollmentNotAuthorized, reason)
}

/// Message for a grant that is unknown, expired, already used or malformed.
pub(super) const GRANT_INVALID: &str =
    "enrollmentGrant is invalid, expired or already used; sign in again to get a new one";
/// Message for a grant issued for another user.
pub(super) const GRANT_WRONG_USER: &str = "enrollmentGrant was issued for another user";

impl EnrollmentGrantStore {
    /// A store holding at most `max_entries` grants (at least 1).
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Mint a grant for `user_id`, issued by a sign-in with `credential_id`. Returns the
    /// base64url token and its expiry.
    ///
    /// A user has at most one outstanding grant: issuing a new one revokes the user's previous
    /// grant, so repeated sign-ins cannot stockpile grants or crowd other users out. When the
    /// store is full anyway, the oldest grant is evicted and `grant_store_full` is logged.
    pub fn issue(
        &mut self,
        user_id: &str,
        credential_id: &str,
        now_ms: i64,
    ) -> Result<(String, i64)> {
        let token = base64url::encode(&random_bytes(ENROLLMENT_GRANT_BYTES)?);
        // User handles are canonical base64url, so comparing the encodings compares handles.
        self.entries.retain(|g| {
            g.expires_at_ms > now_ms && !timing_safe_eq(g.user_id.as_bytes(), user_id.as_bytes())
        });
        while self.entries.len() >= self.max_entries {
            self.entries.pop_front();
            log_event(SecurityEvent::GrantStoreFull);
        }
        let expires_at_ms = now_ms.saturating_add(ENROLLMENT_GRANT_TTL_MS);
        self.entries.push_back(Grant {
            token: token.clone(),
            user_id: user_id.to_owned(),
            credential_id: credential_id.to_owned(),
            expires_at_ms,
        });
        Ok((token, expires_at_ms))
    }

    /// Consume `token` and check it is bound to `user_id`.
    ///
    /// The grant is removed on any match, even when it is bound to another user, so a grant
    /// can be presented once only. Unknown, expired, malformed and wrong-user grants are all
    /// `ENROLLMENT_NOT_AUTHORIZED`. Tokens and user handles are compared in constant time.
    pub fn redeem(&mut self, token: &str, user_id: &str, now_ms: i64) -> Result<RedeemedGrant> {
        self.entries.retain(|g| g.expires_at_ms > now_ms);
        // Bound the work on untrusted input before comparing: a grant is exactly 16 bytes.
        if token.len() != base64url::max_encoded_len(ENROLLMENT_GRANT_BYTES) {
            return Err(grant_rejected(GRANT_INVALID));
        }
        let position = self
            .entries
            .iter()
            .position(|g| timing_safe_eq(g.token.as_bytes(), token.as_bytes()));
        let grant = position
            .and_then(|i| self.entries.remove(i))
            .ok_or_else(|| grant_rejected(GRANT_INVALID))?;
        // User handles are canonical base64url, so comparing the encodings compares handles.
        if !timing_safe_eq(grant.user_id.as_bytes(), user_id.as_bytes()) {
            return Err(grant_rejected(GRANT_WRONG_USER));
        }
        Ok(RedeemedGrant {
            user_id: grant.user_id,
            credential_id: grant.credential_id,
        })
    }

    /// Number of outstanding (possibly expired, not yet swept) grants.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "YWxpY2U";
    const BOB: &str = "Ym9i";

    #[test]
    fn grants_are_random_single_use_and_user_bound() {
        let mut store = EnrollmentGrantStore::default();
        let (a, expires) = store.issue(ALICE, "AQID", 1_000).unwrap();
        let (b, _) = store.issue(BOB, "AQID", 1_000).unwrap();
        assert_ne!(a, b);
        assert_eq!(base64url::decode(&a).unwrap().len(), ENROLLMENT_GRANT_BYTES);
        assert_eq!(expires, 1_000 + ENROLLMENT_GRANT_TTL_MS);

        let redeemed = store.redeem(&a, ALICE, 1_001).unwrap();
        assert_eq!(redeemed.credential_id, "AQID");
        assert_eq!(redeemed.user_id, ALICE);
        assert_eq!(
            store.redeem(&a, ALICE, 1_002).unwrap_err(),
            grant_rejected(GRANT_INVALID),
            "single use"
        );
        assert_eq!(
            store.redeem(&b, ALICE, 1_002).unwrap_err(),
            grant_rejected(GRANT_WRONG_USER)
        );
        assert_eq!(
            store.redeem(&b, BOB, 1_002).unwrap_err(),
            grant_rejected(GRANT_INVALID),
            "a wrong-user attempt consumes the grant"
        );
        assert!(store.is_empty());
    }

    #[test]
    fn debug_output_redacts_tokens() {
        let mut store = EnrollmentGrantStore::default();
        let (token, _) = store.issue(ALICE, "AQID", 0).unwrap();
        let debug = format!("{store:?}");
        assert!(!debug.contains(&token), "{debug}");
        assert!(!debug.contains(ALICE), "{debug}");
    }

    #[test]
    fn grants_expire() {
        let mut store = EnrollmentGrantStore::default();
        let (a, expires) = store.issue(ALICE, "AQID", 0).unwrap();
        assert_eq!(
            store.redeem(&a, ALICE, expires).unwrap_err(),
            grant_rejected(GRANT_INVALID)
        );
    }

    #[test]
    fn malformed_and_oversized_tokens_are_rejected_without_echo() {
        let mut store = EnrollmentGrantStore::default();
        let big = "A".repeat(1 << 20);
        for bad in ["", "AQID", "not base64 at all!!!!!", big.as_str()] {
            let err = store.redeem(bad, ALICE, 0).unwrap_err();
            assert_eq!(err.code, ErrorCode::EnrollmentNotAuthorized);
            assert!(err.message.len() < 120);
        }
    }

    #[test]
    fn store_is_bounded_and_evicts_expired_then_oldest() {
        const CAROL: &str = "Y2Fyb2w";
        let mut store = EnrollmentGrantStore::new(2);
        let (expired, _) = store.issue(ALICE, "AQID", 0).unwrap();
        let (old, _) = store.issue(BOB, "AQID", ENROLLMENT_GRANT_TTL_MS).unwrap();
        let (newer, _) = store.issue(CAROL, "AQID", ENROLLMENT_GRANT_TTL_MS).unwrap();
        assert_eq!(store.len(), 2);
        let now = ENROLLMENT_GRANT_TTL_MS + 1;
        assert!(store.redeem(&expired, ALICE, now).is_err());
        assert!(
            store.redeem(&old, BOB, now).is_ok(),
            "only the expired one was evicted"
        );
        store.issue(ALICE, "AQID", now).unwrap();
        store.issue(BOB, "AQID", now).unwrap();
        assert_eq!(store.len(), 2, "full: the oldest (carol's) was evicted");
        assert!(store.redeem(&newer, CAROL, now).is_err());
    }

    #[test]
    fn a_user_keeps_only_the_newest_grant() {
        let mut store = EnrollmentGrantStore::default();
        let (first, _) = store.issue(ALICE, "AQID", 0).unwrap();
        let (bobs, _) = store.issue(BOB, "AQID", 0).unwrap();
        let (second, _) = store.issue(ALICE, "BAUG", 1).unwrap();

        assert_eq!(store.len(), 2);
        assert_eq!(
            store.redeem(&first, ALICE, 2).unwrap_err(),
            grant_rejected(GRANT_INVALID),
            "superseded by the newer grant"
        );
        assert_eq!(
            store.redeem(&second, ALICE, 2).unwrap().credential_id,
            "BAUG"
        );
        assert!(
            store.redeem(&bobs, BOB, 2).is_ok(),
            "other users are unaffected"
        );
    }
}
