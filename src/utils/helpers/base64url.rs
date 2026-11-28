//! Strict RFC 4648 §5 base64url codec (and lenient standard-base64 input for PEM / bridges).

use super::errors::{Result, WebAuthnError};
use crate::types::ErrorCode;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn sextet(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

fn char_at(index: u32) -> char {
    char::from(ALPHABET.get(index as usize & 63).copied().unwrap_or(b'A'))
}

/// Encode bytes as unpadded base64url.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char_at(n >> 18));
        out.push(char_at(n >> 12));
        if chunk.len() > 1 {
            out.push(char_at(n >> 6));
        }
        if chunk.len() > 2 {
            out.push(char_at(n));
        }
    }
    out
}

/// Decode unpadded base64url. Rejects padding, `+`/`/`, bad lengths and non-canonical trailing bits.
pub fn decode(input: &str) -> Result<Vec<u8>> {
    decode_inner(input.as_bytes())
}

/// Accept standard base64 and padding too (Android bridges, PEM bodies). Whitespace is skipped.
pub fn decode_lenient(input: &str) -> Result<Vec<u8>> {
    let normalised: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'+' => b'-',
            b'/' => b'_',
            other => other,
        })
        .collect();
    let end = normalised
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |i| i + 1);
    decode_inner(normalised.get(..end).unwrap_or_default())
}

fn decode_inner(input: &[u8]) -> Result<Vec<u8>> {
    let err = |m: &str| WebAuthnError::new(ErrorCode::EncodingError, m);
    if input.len() % 4 == 1 {
        return Err(err("Invalid base64url length"));
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &c in input {
        let v = sextet(c).ok_or_else(|| err("Invalid base64url character"))?;
        buffer = ((buffer << 6) | v) & 0x00FF_FFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).unwrap_or(0));
        }
    }
    if bits > 0 && buffer & ((1 << bits) - 1) != 0 {
        return Err(err("Non-canonical base64url encoding"));
    }
    Ok(out)
}

pub fn is_base64url(value: &str) -> bool {
    !value.is_empty() && decode(value).is_ok()
}

/// Longest unpadded base64url string that can encode `max_bytes` bytes.
pub const fn max_encoded_len(max_bytes: usize) -> usize {
    max_bytes.saturating_mul(4).div_ceil(3)
}

/// Validate an untrusted base64url field and return its decoded bytes (1..=`max_bytes`).
///
/// The encoded length is checked before decoding, so an oversized value costs no decoding
/// work. Decoding is strict ([`decode`]). `field` names the argument in the error message;
/// the value itself is never echoed (it may be oversized or attacker-chosen). Every failure
/// is `INVALID_INPUT` with the same message.
pub fn validate_base64url_bytes(field: &str, value: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let invalid = || {
        WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be base64url encoding 1..={max_bytes} bytes"),
        )
    };
    if value.is_empty() || value.len() > max_encoded_len(max_bytes) {
        return Err(invalid());
    }
    let bytes = decode(value).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_bytes_accepts_one_to_max_bytes() {
        for len in [1, 2, 3, 31, 32] {
            let encoded = encode(&vec![0xA5; len]);
            assert_eq!(
                validate_base64url_bytes("f", &encoded, 32).unwrap().len(),
                len
            );
        }
    }

    #[test]
    fn validate_bytes_rejects_without_echoing_the_value() {
        let over = encode(&[1u8; 33]);
        let huge = "Q".repeat(512 * 1024);
        for bad in ["", "abc=", "ab+c", "a", "Zm9", over.as_str(), huge.as_str()] {
            let err = validate_base64url_bytes("credential.id", bad, 32).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "{bad:.16}");
            assert_eq!(
                err.message,
                "credential.id must be base64url encoding 1..=32 bytes"
            );
        }
    }

    #[test]
    fn max_encoded_len_matches_the_encoding_and_saturates() {
        for n in [1usize, 2, 3, 64, 1023] {
            assert_eq!(encode(&vec![0xFF; n]).len(), max_encoded_len(n), "{n}");
        }
        assert_eq!(max_encoded_len(usize::MAX), usize::MAX.div_ceil(3));
    }

    #[test]
    fn rfc4648_vectors_and_round_trip() {
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode(b"fo"), "Zm8");
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
        for n in 0..70u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
        }
    }

    #[test]
    fn rejects_invalid() {
        assert!(decode("ab+c").is_err());
        assert!(decode("abc=").is_err());
        assert!(decode("a").is_err());
        assert!(decode("Zm9").is_err());
        assert_eq!(decode_lenient("+/8=").unwrap(), vec![0xfb, 0xff]);
    }
}
