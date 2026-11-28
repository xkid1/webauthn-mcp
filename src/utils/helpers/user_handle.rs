//! WebAuthn user handles (§5.4.3 `PublicKeyCredentialUserEntity.id`): opaque byte strings of
//! 1..=64 bytes, carried as base64url.

use super::base64url::{self, validate_base64url_bytes};
use super::bytes::timing_safe_eq;
use super::errors::Result;

/// Upper bound on a decoded user handle (WebAuthn §5.4.3).
pub const MAX_USER_HANDLE_BYTES: usize = 64;

/// Validate an untrusted base64url user handle and return its decoded bytes.
///
/// `field` names the argument in the error message (e.g. `"userId"`). The value itself is
/// never echoed: it may be oversized or attacker-chosen. Every failure is `INVALID_INPUT`.
/// A thin wrapper over [`validate_base64url_bytes`] with [`MAX_USER_HANDLE_BYTES`].
pub fn validate_user_handle(field: &str, value: &str) -> Result<Vec<u8>> {
    validate_base64url_bytes(field, value, MAX_USER_HANDLE_BYTES)
}

/// Constant-time comparison of two base64url user handles on their decoded bytes.
/// Fails closed: a malformed handle is an error, never "equal".
pub fn user_handles_equal(a: &str, b: &str) -> Result<bool> {
    Ok(timing_safe_eq(
        &base64url::decode(a)?,
        &base64url::decode(b)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ErrorCode;
    use crate::utils::base64url::max_encoded_len;

    #[test]
    fn accepts_one_to_sixty_four_bytes() {
        for len in [1, 16, 32, MAX_USER_HANDLE_BYTES] {
            let encoded = base64url::encode(&vec![7u8; len]);
            assert_eq!(validate_user_handle("userId", &encoded).unwrap().len(), len);
        }
    }

    #[test]
    fn rejects_empty_oversized_and_malformed_handles_as_invalid_input() {
        let big = "A".repeat(512 * 1024);
        let sixty_five = base64url::encode(&[7u8; MAX_USER_HANDLE_BYTES + 1]);
        for bad in ["", "*", "AB=", "A", sixty_five.as_str(), big.as_str()] {
            let err = validate_user_handle("userId", bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "{bad:.16}");
            assert!(err.message.starts_with("userId must be"), "{}", err.message);
            assert!(err.message.len() < 80, "message must not echo the value");
        }
    }

    #[test]
    fn length_bound_matches_the_encoding_of_sixty_four_bytes() {
        let encoded = base64url::encode(&[0xFFu8; MAX_USER_HANDLE_BYTES]);
        assert_eq!(encoded.len(), max_encoded_len(MAX_USER_HANDLE_BYTES));
    }

    #[test]
    fn compares_decoded_bytes_and_fails_closed() {
        let a = base64url::encode(b"alice");
        let b = base64url::encode(b"bob");
        assert!(user_handles_equal(&a, &a).unwrap());
        assert!(!user_handles_equal(&a, &b).unwrap());
        assert!(user_handles_equal(&a, "***").is_err());
    }
}
