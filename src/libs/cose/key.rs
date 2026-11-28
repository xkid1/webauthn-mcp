use super::algorithms::{CoseAlgorithm, crv, kty, label};
use crate::libs::cbor;
use crate::types::{CborValue, ErrorCode};
use crate::utils::{Result, WebAuthnError};

const MIN_RSA_BITS: usize = 2048;

/// Cap on a caller-supplied COSE public key, in decoded bytes.
///
/// The largest key the verifier accepts is RSA-8192 (ring's limit): a 1024-byte modulus plus
/// the exponent and COSE map overhead is about 1.1 KB. 2048 leaves headroom for that and is
/// far above EC2 / OKP keys (< 100 bytes), while bounding the work done on untrusted input.
/// Enforced by `RelyingParty::finish_authentication` for a caller-supplied `credential`.
pub const MAX_COSE_KEY_BYTES: usize = 2048;

/// A validated COSE public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CosePublicKey {
    Ec2 {
        alg: CoseAlgorithm,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Okp {
        alg: CoseAlgorithm,
        x: Vec<u8>,
    },
    Rsa {
        alg: CoseAlgorithm,
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

impl CosePublicKey {
    pub fn alg(&self) -> CoseAlgorithm {
        match self {
            Self::Ec2 { alg, .. } | Self::Okp { alg, .. } | Self::Rsa { alg, .. } => *alg,
        }
    }

    /// SEC1 uncompressed point `0x04 || x || y` for EC2 keys.
    pub fn uncompressed_point(&self) -> Option<Vec<u8>> {
        match self {
            Self::Ec2 { x, y, .. } => {
                let mut out = Vec::with_capacity(1 + x.len() + y.len());
                out.push(0x04);
                out.extend_from_slice(x);
                out.extend_from_slice(y);
                Some(out)
            }
            _ => None,
        }
    }
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::InvalidPublicKey,
        format!("COSE key: {message}"),
    ))
}

fn bytes_param(map: &CborValue, key: i128, name: &str) -> Result<Vec<u8>> {
    match map.get_int(key).and_then(CborValue::as_bytes) {
        Some(b) => Ok(b.to_vec()),
        None => invalid(&format!("missing or invalid \"{name}\"")),
    }
}

fn strip_leading_zeros(b: &[u8]) -> Vec<u8> {
    let start = b
        .iter()
        .position(|&x| x != 0)
        .unwrap_or(b.len().saturating_sub(1));
    b.get(start..).unwrap_or_default().to_vec()
}

/// Parse a COSE_Key from bytes (no trailing data allowed).
pub fn parse_cose_key(bytes: &[u8]) -> Result<CosePublicKey> {
    let (value, len) = cbor::decode_first(bytes)?;
    if len != bytes.len() {
        return invalid("trailing bytes");
    }
    parse_cose_key_value(&value)
}

/// Validate a decoded COSE_Key: `alg` must be present, supported and consistent with `kty`/`crv`.
pub fn parse_cose_key_value(map: &CborValue) -> Result<CosePublicKey> {
    if map.as_map().is_none() {
        return invalid("not a CBOR map");
    }
    let Some(alg_id) = map.get_int(label::ALG).and_then(CborValue::as_integer) else {
        return invalid("missing \"alg\"");
    };
    let alg = i64::try_from(alg_id)
        .ok()
        .and_then(CoseAlgorithm::from_id)
        .ok_or_else(|| {
            WebAuthnError::new(
                ErrorCode::UnsupportedAlgorithm,
                format!("COSE algorithm {alg_id} is not supported"),
            )
        })?;
    let kty_value = map.get_int(label::KTY).and_then(CborValue::as_integer);
    let curve = map.get_int(label::CRV).and_then(CborValue::as_integer);

    match (kty_value, alg) {
        (Some(kty::EC2), CoseAlgorithm::Es256 | CoseAlgorithm::Es384) => {
            let (want_crv, size) = if alg == CoseAlgorithm::Es256 {
                (crv::P256, 32)
            } else {
                (crv::P384, 48)
            };
            if curve != Some(want_crv) {
                return invalid("curve does not match alg");
            }
            let x = bytes_param(map, label::X, "x")?;
            let y = bytes_param(map, label::Y, "y")?;
            if x.len() != size || y.len() != size {
                return invalid("bad coordinate length");
            }
            Ok(CosePublicKey::Ec2 { alg, x, y })
        }
        (Some(kty::OKP), CoseAlgorithm::EdDsa | CoseAlgorithm::Ed25519) => {
            if curve != Some(crv::ED25519) {
                return invalid("curve does not match alg");
            }
            let x = bytes_param(map, label::X, "x")?;
            if x.len() != 32 {
                return invalid("bad Ed25519 key length");
            }
            Ok(CosePublicKey::Okp { alg, x })
        }
        (
            Some(kty::RSA),
            CoseAlgorithm::Rs256
            | CoseAlgorithm::Rs384
            | CoseAlgorithm::Rs512
            | CoseAlgorithm::Ps256
            | CoseAlgorithm::Ps384
            | CoseAlgorithm::Ps512,
        ) => {
            let n = strip_leading_zeros(&bytes_param(map, label::N, "n")?);
            let e = strip_leading_zeros(&bytes_param(map, label::E, "e")?);
            if n.len() * 8 < MIN_RSA_BITS {
                return invalid("RSA modulus below 2048 bits");
            }
            if e.is_empty() || e.len() > 8 {
                return invalid("bad RSA exponent");
            }
            Ok(CosePublicKey::Rsa { alg, n, e })
        }
        (Some(_), _) => invalid("alg does not match kty"),
        (None, _) => invalid("missing \"kty\""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CborValue as C;

    fn key(entries: Vec<(i128, C)>) -> Vec<u8> {
        cbor::encode(&C::Map(
            entries
                .into_iter()
                .map(|(k, v)| (C::Integer(k), v))
                .collect(),
        ))
    }

    #[test]
    fn rejects_inconsistent_keys() {
        let x = C::Bytes(vec![0; 32]);
        let wrong_curve = key(vec![
            (1, C::Integer(2)),
            (3, C::Integer(-7)),
            (-1, C::Integer(2)),
            (-2, x.clone()),
            (-3, x.clone()),
        ]);
        assert_eq!(
            parse_cose_key(&wrong_curve).unwrap_err().code,
            ErrorCode::InvalidPublicKey
        );
        let rs1 = key(vec![
            (1, C::Integer(3)),
            (3, C::Integer(-65535)),
            (-1, C::Bytes(vec![1; 256])),
            (-2, C::Bytes(vec![1, 0, 1])),
        ]);
        assert_eq!(
            parse_cose_key(&rs1).unwrap_err().code,
            ErrorCode::UnsupportedAlgorithm
        );
        let small_rsa = key(vec![
            (1, C::Integer(3)),
            (3, C::Integer(-257)),
            (-1, C::Bytes(vec![1; 128])),
            (-2, C::Bytes(vec![1, 0, 1])),
        ]);
        assert!(
            parse_cose_key(&small_rsa)
                .unwrap_err()
                .message
                .contains("2048")
        );
        let no_alg = key(vec![
            (1, C::Integer(2)),
            (-1, C::Integer(1)),
            (-2, x.clone()),
            (-3, x),
        ]);
        assert!(parse_cose_key(&no_alg).unwrap_err().message.contains("alg"));
    }
}
