//! Security event log: one sanitized `key=value` line per event, on stderr (stdout carries the
//! MCP JSON-RPC stream).
//!
//! Lines never contain challenges, keys, signatures, enrollment grants, user names, raw user
//! handles or raw credential IDs. Users and credentials appear only as a short fingerprint:
//! the first 4 bytes (8 hex digits) of SHA-256 over a per-process random salt and the value.
//! That is enough to correlate events within one process run, and cannot be reversed or
//! matched against another run's logs. Every other value is a static string from this crate.

use std::sync::OnceLock;

use crate::types::ErrorCode;
use crate::utils::{random_bytes, sha256, to_hex};

/// Size of the per-process fingerprint salt.
const SALT_BYTES: usize = 16;
/// Fingerprint length in bytes (printed as twice as many hex digits).
const FINGERPRINT_BYTES: usize = 4;
/// Printed instead of a fingerprint when the salt could not be generated.
const NO_FINGERPRINT: &str = "-";
/// Printed for a user that is not known (e.g. a caller-supplied credential without a
/// declared owner).
const UNKNOWN_USER: &str = "unknown";

/// A security-relevant event. Fields carry identifiers only so they can be fingerprinted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecurityEvent<'a> {
    CredentialRegistered {
        credential_id: &'a str,
        user_id: &'a str,
        with_grant: bool,
    },
    CredentialDeleted {
        credential_id: &'a str,
    },
    UserTombstoned {
        user_id: &'a str,
    },
    TombstoneCleared {
        user_id: &'a str,
    },
    RevocationCleared {
        credential_id: &'a str,
    },
    /// `reason` is a static category such as `"grant_required"`.
    EnrollmentRefused {
        reason: &'static str,
    },
    /// `list` is `"revoked"` or `"tombstoned"`.
    StoreLimitReached {
        list: &'static str,
    },
    GrantIssued {
        user_id: &'a str,
    },
    GrantRedeemed {
        user_id: &'a str,
    },
    /// A full grant store evicted its oldest outstanding grant to make room.
    GrantStoreFull,
    AuthenticationSucceeded {
        credential_id: &'a str,
        /// The credential owner, when known (never `response.userHandle`).
        user_id: Option<&'a str>,
        user_verified: bool,
    },
    /// Only the stable error code is logged (a fixed set of values), never a message.
    AuthenticationFailed {
        code: ErrorCode,
    },
    /// A deleted (revoked) credential was presented: the strongest compromise signal.
    RevokedCredentialUsed {
        credential_id: &'a str,
    },
    /// A bounded store list (`"revoked"` / `"tombstoned"`) is at or above 90% of its cap.
    StoreNearLimit {
        list: &'static str,
    },
}

/// Write `event` to stderr as one line.
pub(super) fn log_event(event: SecurityEvent<'_>) {
    eprintln!("{}", format_event(event));
}

/// The log line for `event` (no trailing newline).
pub(super) fn format_event(event: SecurityEvent<'_>) -> String {
    use SecurityEvent as E;
    let body = match event {
        E::CredentialRegistered {
            credential_id,
            user_id,
            with_grant,
        } => format!(
            "event=credential_registered credential={} user={} grant={}",
            fingerprint(credential_id),
            fingerprint(user_id),
            if with_grant { "yes" } else { "no" }
        ),
        E::CredentialDeleted { credential_id } => format!(
            "event=credential_deleted credential={}",
            fingerprint(credential_id)
        ),
        E::UserTombstoned { user_id } => {
            format!("event=user_tombstoned user={}", fingerprint(user_id))
        }
        E::TombstoneCleared { user_id } => {
            format!("event=tombstone_cleared user={}", fingerprint(user_id))
        }
        E::RevocationCleared { credential_id } => format!(
            "event=revocation_cleared credential={}",
            fingerprint(credential_id)
        ),
        E::EnrollmentRefused { reason } => {
            format!("event=enrollment_refused reason={}", sanitize(reason))
        }
        E::StoreLimitReached { list } => {
            format!("event=store_limit_reached list={}", sanitize(list))
        }
        E::GrantIssued { user_id } => {
            format!(
                "event=enrollment_grant_issued user={}",
                fingerprint(user_id)
            )
        }
        E::GrantRedeemed { user_id } => format!(
            "event=enrollment_grant_redeemed user={}",
            fingerprint(user_id)
        ),
        E::GrantStoreFull => "event=grant_store_full".to_owned(),
        E::AuthenticationSucceeded {
            credential_id,
            user_id,
            user_verified,
        } => format!(
            "event=authentication_succeeded credential={} user={} uv={}",
            fingerprint(credential_id),
            user_id.map_or_else(|| UNKNOWN_USER.to_owned(), fingerprint),
            if user_verified { "yes" } else { "no" }
        ),
        E::AuthenticationFailed { code } => {
            format!("event=authentication_failed reason={}", code.as_str())
        }
        E::RevokedCredentialUsed { credential_id } => format!(
            "event=revoked_credential_used credential={}",
            fingerprint(credential_id)
        ),
        E::StoreNearLimit { list } => {
            format!("event=store_near_limit list={}", sanitize(list))
        }
    };
    format!("[webauthn-mcp] security {body}")
}

/// Salted, truncated SHA-256 of `value`, in hex.
fn fingerprint(value: &str) -> String {
    static SALT: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    let Some(salt) = SALT.get_or_init(|| random_bytes(SALT_BYTES).ok()) else {
        return NO_FINGERPRINT.to_owned();
    };
    let digest = sha256(&[salt.as_slice(), value.as_bytes()].concat());
    digest
        .get(..FINGERPRINT_BYTES)
        .map_or_else(|| NO_FINGERPRINT.to_owned(), to_hex)
}

/// Keep static categories to `[a-z0-9_]`, so a future caller cannot inject spaces, `=` or
/// line breaks into a line.
fn sanitize(category: &str) -> String {
    category
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "dmljdGltLXVzZXItaGFuZGxl";
    const CREDENTIAL: &str = "Y3JlZGVudGlhbC1pZC1ieXRlcw";

    fn every_event() -> Vec<SecurityEvent<'static>> {
        vec![
            SecurityEvent::CredentialRegistered {
                credential_id: CREDENTIAL,
                user_id: USER,
                with_grant: true,
            },
            SecurityEvent::CredentialDeleted {
                credential_id: CREDENTIAL,
            },
            SecurityEvent::UserTombstoned { user_id: USER },
            SecurityEvent::TombstoneCleared { user_id: USER },
            SecurityEvent::RevocationCleared {
                credential_id: CREDENTIAL,
            },
            SecurityEvent::EnrollmentRefused {
                reason: "grant_required",
            },
            SecurityEvent::StoreLimitReached { list: "tombstoned" },
            SecurityEvent::GrantIssued { user_id: USER },
            SecurityEvent::GrantRedeemed { user_id: USER },
            SecurityEvent::GrantStoreFull,
            SecurityEvent::AuthenticationSucceeded {
                credential_id: CREDENTIAL,
                user_id: Some(USER),
                user_verified: true,
            },
            SecurityEvent::AuthenticationSucceeded {
                credential_id: CREDENTIAL,
                user_id: None,
                user_verified: false,
            },
            SecurityEvent::AuthenticationFailed {
                code: ErrorCode::SignatureInvalid,
            },
            SecurityEvent::RevokedCredentialUsed {
                credential_id: CREDENTIAL,
            },
            SecurityEvent::StoreNearLimit { list: "revoked" },
        ]
    }

    #[test]
    fn sign_in_events_carry_fingerprints_and_fixed_categories_only() {
        let ok = format_event(SecurityEvent::AuthenticationSucceeded {
            credential_id: CREDENTIAL,
            user_id: Some(USER),
            user_verified: true,
        });
        assert_eq!(
            ok,
            format!(
                "[webauthn-mcp] security event=authentication_succeeded credential={} user={} uv=yes",
                fingerprint(CREDENTIAL),
                fingerprint(USER)
            )
        );
        let anonymous = format_event(SecurityEvent::AuthenticationSucceeded {
            credential_id: CREDENTIAL,
            user_id: None,
            user_verified: false,
        });
        assert!(anonymous.ends_with(" user=unknown uv=no"), "{anonymous}");
        for code in ErrorCode::ALL {
            let failed = format_event(SecurityEvent::AuthenticationFailed { code });
            assert_eq!(
                failed,
                format!(
                    "[webauthn-mcp] security event=authentication_failed reason={}",
                    code.as_str()
                )
            );
        }
        let revoked = format_event(SecurityEvent::RevokedCredentialUsed {
            credential_id: CREDENTIAL,
        });
        assert_eq!(
            revoked,
            format!(
                "[webauthn-mcp] security event=revoked_credential_used credential={}",
                fingerprint(CREDENTIAL)
            )
        );
    }

    #[test]
    fn lines_never_contain_raw_identifiers_and_are_single_lines() {
        for event in every_event() {
            let line = format_event(event);
            assert!(line.starts_with("[webauthn-mcp] security event="), "{line}");
            assert!(!line.contains(USER), "{line}");
            assert!(!line.contains(CREDENTIAL), "{line}");
            assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
        }
    }

    #[test]
    fn fingerprints_are_short_stable_and_distinct() {
        let a = fingerprint(USER);
        assert_eq!(a.len(), 2 * FINGERPRINT_BYTES);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert_eq!(a, fingerprint(USER), "stable within a process");
        assert_ne!(a, fingerprint(CREDENTIAL));
        let unsalted = to_hex(sha256(USER.as_bytes()).get(..FINGERPRINT_BYTES).unwrap());
        assert_ne!(a, unsalted, "salted");
    }

    #[test]
    fn categories_cannot_inject_fields_or_lines() {
        let line = format_event(SecurityEvent::EnrollmentRefused {
            reason: "x\nevent=forged user=1",
        });
        assert_eq!(
            line,
            "[webauthn-mcp] security event=enrollment_refused reason=x_event_forged_user_1"
        );
    }
}
