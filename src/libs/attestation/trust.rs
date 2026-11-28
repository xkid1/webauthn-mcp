use crate::libs::asn1::{Certificate, parse_certificate};
use crate::libs::crypto::verify_raw;
use crate::types::ErrorCode;
use crate::utils::{Result, WebAuthnError, timing_safe_eq};

fn broken<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::AttestationInvalid,
        format!("certificate chain: {message}"),
    ))
}

/// Was `subject` signed by `issuer`'s key (and is the issuer named correctly)?
pub fn is_signed_by(subject: &Certificate, issuer: &Certificate) -> bool {
    timing_safe_eq(&subject.issuer, &issuer.subject)
        && subject
            .signature_verifier(issuer.public_key_kind)
            .is_some_and(|alg| {
                verify_raw(alg, &issuer.public_key, &subject.signature, &subject.tbs)
            })
}

/// Validate an attestation chain (leaf first) against DER trust anchors.
///
/// Checks validity windows, issuer/subject linkage, signatures, the CA flag on
/// intermediates, and termination at an anchor. Revocation is out of scope.
///
/// `Ok(true)`: chains to an anchor. `Ok(false)`: no anchors configured or none matched.
/// `Err`: the chain itself is broken or expired.
pub fn verify_certificate_chain(
    chain: &[Vec<u8>],
    trust_anchors: &[Vec<u8>],
    now_ms: i64,
) -> Result<bool> {
    let certs = chain
        .iter()
        .map(|c| parse_certificate(c))
        .collect::<Result<Vec<_>>>()?;
    if certs.iter().any(|c| !c.is_valid_at(now_ms)) {
        return broken("certificate is not within its validity period");
    }
    for pair in certs.windows(2) {
        let [child, issuer] = pair else { continue };
        if !issuer.is_ca()? {
            return broken("intermediate is not a CA");
        }
        if !is_signed_by(child, issuer) {
            return broken("broken signature link");
        }
    }
    let Some(last) = certs.last() else {
        return broken("empty chain");
    };
    for anchor_der in trust_anchors {
        if timing_safe_eq(anchor_der, &last.raw) {
            return Ok(true);
        }
        let Ok(anchor) = parse_certificate(anchor_der) else {
            continue;
        };
        if anchor.is_valid_at(now_ms) && is_signed_by(last, &anchor) {
            return Ok(true);
        }
    }
    Ok(false)
}
