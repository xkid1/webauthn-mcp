//! Single-use, TTL-bound pending ceremonies keyed by a server-minted handle.
//!
//! MCP 2026-07-28 is stateless at the protocol layer; cross-call state is carried
//! by explicit handles passed as tool arguments. `ceremonyId` is that handle.

use std::collections::HashMap;

use crate::types::{Base64Url, ErrorCode};
use crate::utils::{Result, WebAuthnError, base64url, random_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    Registration,
    Authentication,
}

#[derive(Debug, Clone)]
pub struct PendingCeremony {
    pub kind: CeremonyKind,
    pub challenge: Base64Url,
    pub expires_at_ms: i64,
    /// Registration: the user being enrolled. Authentication: the user the ceremony is restricted to.
    pub user_id: Option<Base64Url>,
    pub user_name: Option<String>,
    /// Registration only: the stored credential whose sign-in issued the enrollment grant
    /// that `start_registration` redeemed for `user_id`. `None` when no grant was used (a
    /// first credential); `finish_registration` then refuses to store for a user who gained
    /// credentials in the meantime. Always `None` for authentication.
    pub enrollment_authorized_by: Option<Base64Url>,
}

#[derive(Debug)]
pub struct CeremonyStore {
    entries: HashMap<String, (u64, PendingCeremony)>,
    max_entries: usize,
    sequence: u64,
}

impl CeremonyStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            sequence: 0,
        }
    }

    /// Store a ceremony and return its 128-bit random handle.
    pub fn insert(&mut self, ceremony: PendingCeremony, now_ms: i64) -> Result<String> {
        self.entries.retain(|_, (_, c)| c.expires_at_ms > now_ms);
        while self.entries.len() >= self.max_entries {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(key) => self.entries.remove(&key),
                None => break,
            };
        }
        let id = base64url::encode(&random_bytes(16)?);
        self.sequence = self.sequence.wrapping_add(1);
        self.entries.insert(id.clone(), (self.sequence, ceremony));
        Ok(id)
    }

    /// Remove and return the ceremony. Expired, unknown and wrong-kind handles all fail –
    /// and the entry is consumed either way, so a challenge can never be retried.
    pub fn take(&mut self, id: &str, kind: CeremonyKind, now_ms: i64) -> Result<PendingCeremony> {
        let not_found = || {
            WebAuthnError::new(
                ErrorCode::ChallengeNotFound,
                "No pending ceremony for this ceremonyId (expired, already used, or wrong ceremony type)",
            )
        };
        let (_, ceremony) = self.entries.remove(id).ok_or_else(not_found)?;
        if ceremony.kind != kind || ceremony.expires_at_ms <= now_ms {
            return Err(not_found());
        }
        Ok(ceremony)
    }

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

    fn pending(kind: CeremonyKind, expires: i64) -> PendingCeremony {
        PendingCeremony {
            kind,
            challenge: "AAAA".into(),
            expires_at_ms: expires,
            user_id: None,
            user_name: None,
            enrollment_authorized_by: None,
        }
    }

    #[test]
    fn single_use_ttl_kind_and_eviction() {
        let mut s = CeremonyStore::new(2);
        let a = s
            .insert(pending(CeremonyKind::Registration, 100), 0)
            .unwrap();
        assert!(s.take(&a, CeremonyKind::Registration, 50).is_ok());
        assert!(s.take(&a, CeremonyKind::Registration, 50).is_err()); // replay

        let b = s
            .insert(pending(CeremonyKind::Registration, 100), 0)
            .unwrap();
        assert!(s.take(&b, CeremonyKind::Authentication, 50).is_err()); // wrong kind consumes it
        assert!(s.take(&b, CeremonyKind::Registration, 50).is_err());

        let c = s
            .insert(pending(CeremonyKind::Authentication, 100), 0)
            .unwrap();
        assert_eq!(
            s.take(&c, CeremonyKind::Authentication, 100)
                .unwrap_err()
                .code,
            ErrorCode::ChallengeNotFound
        ); // expired

        let first = s
            .insert(pending(CeremonyKind::Authentication, 100), 0)
            .unwrap();
        s.insert(pending(CeremonyKind::Authentication, 100), 0)
            .unwrap();
        s.insert(pending(CeremonyKind::Authentication, 100), 0)
            .unwrap();
        assert_eq!(s.len(), 2);
        assert!(s.take(&first, CeremonyKind::Authentication, 1).is_err()); // evicted
    }
}
