//! authenticatorData (WebAuthn §6.1) parsing and checks.

use crate::libs::cbor;
use crate::types::{
    AttestedCredentialData, AuthenticatorFlags, ErrorCode, ParsedAuthenticatorData,
};
use crate::utils::{Result, WebAuthnError, sha256, timing_safe_eq};

/// WebAuthn §6.1 – maximum credential ID length.
pub const MAX_CREDENTIAL_ID_LENGTH: usize = 1023;

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

fn fail<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::InvalidAuthenticatorData,
        format!("authenticatorData: {message}"),
    ))
}

pub fn parse_flags(raw: u8) -> AuthenticatorFlags {
    AuthenticatorFlags {
        user_present: raw & UP != 0,
        user_verified: raw & UV != 0,
        backup_eligible: raw & BE != 0,
        backed_up: raw & BS != 0,
        attested_credential_data: raw & AT != 0,
        extension_data: raw & ED != 0,
        raw,
    }
}

/// Parse authenticatorData, rejecting malformed or trailing bytes.
pub fn parse_authenticator_data(data: &[u8]) -> Result<ParsedAuthenticatorData> {
    let Some((header, mut rest)) = data.split_at_checked(37) else {
        return fail("too short");
    };
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(header.get(..32).unwrap_or(&[0; 32]));
    let flags = parse_flags(header.get(32).copied().unwrap_or(0));
    let mut counter = [0u8; 4];
    counter.copy_from_slice(header.get(33..37).unwrap_or(&[0; 4]));
    let sign_count = u32::from_be_bytes(counter);

    if flags.backed_up && !flags.backup_eligible {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidFlags,
            "Backup state set without backup eligibility",
        ));
    }

    let mut attested_credential_data = None;
    if flags.attested_credential_data {
        let Some((fixed, tail)) = rest.split_at_checked(18) else {
            return fail("truncated attested credential data");
        };
        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(fixed.get(..16).unwrap_or(&[0; 16]));
        let id_len = usize::from(u16::from_be_bytes([
            fixed.get(16).copied().unwrap_or(0),
            fixed.get(17).copied().unwrap_or(0),
        ]));
        if id_len == 0 {
            return fail("empty credential ID");
        }
        if id_len > MAX_CREDENTIAL_ID_LENGTH {
            return Err(WebAuthnError::new(
                ErrorCode::CredentialIdTooLong,
                "Credential ID exceeds 1023 bytes",
            ));
        }
        let Some((credential_id, tail)) = tail.split_at_checked(id_len) else {
            return fail("truncated credential ID");
        };
        let (key, key_len) = cbor::decode_first(tail)?;
        if key.as_map().is_none() {
            return fail("credential public key is not a COSE map");
        }
        let (key_bytes, tail) = tail.split_at_checked(key_len).unwrap_or((tail, &[]));
        attested_credential_data = Some(AttestedCredentialData {
            aaguid,
            credential_id: credential_id.to_vec(),
            credential_public_key: key_bytes.to_vec(),
        });
        rest = tail;
    }

    let mut extensions = None;
    if flags.extension_data {
        let (value, len) = cbor::decode_first(rest)?;
        if value.as_map().is_none() {
            return fail("extensions are not a CBOR map");
        }
        extensions = Some(value);
        rest = rest.get(len..).unwrap_or_default();
    }

    if !rest.is_empty() {
        return fail("unexpected trailing bytes");
    }
    Ok(ParsedAuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
        attested_credential_data,
        extensions,
    })
}

/// Assert `rpIdHash == SHA-256(rpId)` (constant time).
pub fn verify_rp_id_hash(parsed: &ParsedAuthenticatorData, rp_id: &str) -> Result<()> {
    if timing_safe_eq(&parsed.rp_id_hash, &sha256(rp_id.as_bytes())) {
        Ok(())
    } else {
        Err(WebAuthnError::new(
            ErrorCode::RpIdMismatch,
            "rpIdHash does not match the configured rpId",
        ))
    }
}

/// UP is always required; UV when `require_uv`.
pub fn verify_user_flags(parsed: &ParsedAuthenticatorData, require_uv: bool) -> Result<()> {
    if !parsed.flags.user_present {
        return Err(WebAuthnError::new(
            ErrorCode::UserPresenceRequired,
            "User presence flag (UP) not set",
        ));
    }
    if require_uv && !parsed.flags.user_verified {
        return Err(WebAuthnError::new(
            ErrorCode::UserVerificationRequired,
            "User verification flag (UV) not set",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(flags: u8) -> Vec<u8> {
        let mut v = vec![0u8; 32];
        v.push(flags);
        v.extend_from_slice(&7u32.to_be_bytes());
        v
    }

    #[test]
    fn parses_and_rejects() {
        let p = parse_authenticator_data(&header(0x1d)).unwrap();
        assert_eq!(p.sign_count, 7);
        assert!(
            p.flags.user_present
                && p.flags.user_verified
                && p.flags.backup_eligible
                && p.flags.backed_up
        );
        assert_eq!(
            parse_authenticator_data(&header(0x11)).unwrap_err().code,
            ErrorCode::InvalidFlags
        );
        assert!(parse_authenticator_data(&[0; 36]).is_err());
        let mut trailing = header(0x01);
        trailing.push(0);
        assert!(parse_authenticator_data(&trailing).is_err());
        assert!(parse_authenticator_data(&header(0x41)).is_err());
    }
}
