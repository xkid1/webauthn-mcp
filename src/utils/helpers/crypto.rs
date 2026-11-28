use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};

use super::errors::{Result, WebAuthnError};
use crate::types::ErrorCode;

/// Cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    if len == 0 || len > 65_536 {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "random length must be 1..=65536",
        ));
    }
    let mut buf = vec![0u8; len];
    SystemRandom::new().fill(&mut buf).map_err(|_| {
        WebAuthnError::new(
            ErrorCode::UnsupportedEnvironment,
            "OS random number generator failed",
        )
    })?;
    Ok(buf)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
