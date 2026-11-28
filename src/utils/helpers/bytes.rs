use super::errors::{Result, WebAuthnError};
use crate::types::ErrorCode;

/// Constant-time equality: runtime depends only on the lengths.
pub fn timing_safe_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len().max(b.len());
    let mut diff = u8::from(a.len() != b.len());
    for i in 0..len {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    std::hint::black_box(diff) == 0
}

pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Parse hex, ignoring `:` separators and whitespace (fingerprint format).
pub fn from_hex(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| *b != b':' && !b.is_ascii_whitespace())
        .collect();
    let err = || WebAuthnError::new(ErrorCode::EncodingError, "Invalid hex string");
    if clean.len() % 2 != 0 {
        return Err(err());
    }
    clean
        .chunks(2)
        .map(|pair| {
            let s = std::str::from_utf8(pair).map_err(|_| err())?;
            u8::from_str_radix(s, 16).map_err(|_| err())
        })
        .collect()
}

/// `AB:CD:…` uppercase colon-separated fingerprint form.
pub fn to_fingerprint(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Lowercase RFC 4122 UUID string from 16 bytes.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    let h = to_hex(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        h.get(0..8).unwrap_or_default(),
        h.get(8..12).unwrap_or_default(),
        h.get(12..16).unwrap_or_default(),
        h.get(16..20).unwrap_or_default(),
        h.get(20..32).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(timing_safe_eq(b"ab", b"ab"));
        assert!(!timing_safe_eq(b"ab", b"ac"));
        assert!(!timing_safe_eq(b"ab", b"ab\0"));
        assert_eq!(to_hex(&from_hex("DE:AD:be:ef").unwrap()), "deadbeef");
        assert!(from_hex("abc").is_err());
        assert_eq!(to_fingerprint(&[0xab, 0x01]), "AB:01");
        let id: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap() * 17);
        assert_eq!(format_uuid(&id), "00112233-4455-6677-8899-aabbccddeeff");
    }
}
