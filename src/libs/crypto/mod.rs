//! Signature verification on top of `ring`.
//!
//! ECDSA signatures are verified in their ASN.1 DER form directly (as produced by
//! authenticators and X.509), and ring enforces strict DER and on-curve points.

use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm};

use crate::libs::cose::{CoseAlgorithm, CosePublicKey};
use crate::types::ErrorCode;
use crate::utils::{Result, WebAuthnError};

fn rsa_params(alg: CoseAlgorithm) -> Option<&'static signature::RsaParameters> {
    Some(match alg {
        CoseAlgorithm::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        CoseAlgorithm::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        CoseAlgorithm::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        CoseAlgorithm::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
        CoseAlgorithm::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
        CoseAlgorithm::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
        _ => return None,
    })
}

/// Verify `signature` over `data` with a COSE key. Returns `SIGNATURE_INVALID` on mismatch.
pub fn verify_cose_signature(key: &CosePublicKey, signature: &[u8], data: &[u8]) -> Result<()> {
    let ok = match key {
        CosePublicKey::Ec2 { alg, .. } => {
            let algorithm: &dyn VerificationAlgorithm = match alg {
                CoseAlgorithm::Es256 => &signature::ECDSA_P256_SHA256_ASN1,
                CoseAlgorithm::Es384 => &signature::ECDSA_P384_SHA384_ASN1,
                _ => return Err(unsupported(*alg)),
            };
            let point = key.uncompressed_point().unwrap_or_default();
            UnparsedPublicKey::new(algorithm, point)
                .verify(data, signature)
                .is_ok()
        }
        CosePublicKey::Okp { x, .. } => UnparsedPublicKey::new(&signature::ED25519, x)
            .verify(data, signature)
            .is_ok(),
        CosePublicKey::Rsa { alg, n, e } => {
            let params = rsa_params(*alg).ok_or_else(|| unsupported(*alg))?;
            RsaPublicKeyComponents { n, e }
                .verify(params, data, signature)
                .is_ok()
        }
    };
    if ok {
        Ok(())
    } else {
        Err(WebAuthnError::new(
            ErrorCode::SignatureInvalid,
            "Signature verification failed",
        ))
    }
}

fn unsupported(alg: CoseAlgorithm) -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::UnsupportedAlgorithm,
        format!("{} is not supported here", alg.name()),
    )
}

/// Verify with a raw ring public key and algorithm (used for X.509 certificate keys).
pub fn verify_raw(
    algorithm: &'static dyn VerificationAlgorithm,
    public_key: &[u8],
    signature: &[u8],
    data: &[u8],
) -> bool {
    UnparsedPublicKey::new(algorithm, public_key)
        .verify(data, signature)
        .is_ok()
}
