//! Built-in attestation statement formats: `none` (§8.7), `packed` (§8.2), `fido-u2f` (§8.6).

use super::AttestationContext;
use super::statement::{assert_only_keys, invalid, stmt_bytes, stmt_certificates, stmt_int};
use super::trust::verify_certificate_chain;
use crate::libs::asn1::{PublicKeyKind, oid, parse_certificate};
use crate::libs::cose::{CoseAlgorithm, CosePublicKey, parse_cose_key};
use crate::libs::crypto::{verify_cose_signature, verify_raw};
use crate::types::{AttestationResult, AttestationType, ErrorCode};
use crate::utils::{Result, WebAuthnError, timing_safe_eq};

pub fn verify_none(ctx: &AttestationContext<'_>) -> Result<AttestationResult> {
    if !ctx.att_stmt.as_map().unwrap_or_default().is_empty() {
        return invalid("\"none\" attStmt must be empty");
    }
    Ok(AttestationResult {
        kind: AttestationType::None,
        trust_path: vec![],
        trusted: false,
    })
}

pub fn verify_packed(ctx: &AttestationContext<'_>) -> Result<AttestationResult> {
    assert_only_keys(ctx.att_stmt, &["alg", "sig", "x5c"])?;
    let alg_id = stmt_int(ctx.att_stmt, "alg")?;
    let sig = stmt_bytes(ctx.att_stmt, "sig")?;
    let x5c = stmt_certificates(ctx.att_stmt)?;
    let signed = [ctx.auth_data, ctx.client_data_hash.as_slice()].concat();
    let Some(credential) = &ctx.parsed_auth_data.attested_credential_data else {
        return invalid("packed: missing attested credential");
    };

    let Some(x5c) = x5c else {
        // Self attestation: signed by the credential key itself.
        let key = parse_cose_key(&credential.credential_public_key)?;
        if key.alg().id() != alg_id {
            return invalid("packed: alg does not match credential public key");
        }
        verify_cose_signature(&key, sig, &signed)
            .or_else(|_| invalid("packed: self attestation signature is invalid"))?;
        return Ok(AttestationResult {
            kind: AttestationType::SelfAttestation,
            trust_path: vec![],
            trusted: false,
        });
    };

    let alg = CoseAlgorithm::from_id(alg_id).ok_or_else(|| {
        WebAuthnError::new(
            ErrorCode::UnsupportedAlgorithm,
            format!("packed: alg {alg_id} is not supported"),
        )
    })?;
    let leaf = parse_certificate(x5c.first().map_or(&[][..], Vec::as_slice))?;

    // §8.2.1 attestation certificate requirements
    if leaf.version != 3 {
        return invalid("packed: attestation certificate must be X.509 v3");
    }
    if [oid::COUNTRY, oid::ORGANIZATION, oid::COMMON_NAME]
        .iter()
        .any(|o| leaf.subject_attribute(o).is_none_or(str::is_empty))
    {
        return invalid("packed: attestation certificate subject is incomplete");
    }
    if leaf.subject_attribute(oid::ORGANIZATIONAL_UNIT) != Some("Authenticator Attestation") {
        return invalid("packed: certificate OU must be \"Authenticator Attestation\"");
    }
    if leaf.is_ca()? {
        return invalid("packed: attestation certificate must not be a CA");
    }
    if let Some(aaguid) = leaf.aaguid()? {
        if !timing_safe_eq(&aaguid, &credential.aaguid) {
            return invalid("packed: certificate AAGUID does not match authenticator data");
        }
    }
    let Some(verifier) = leaf.cose_verifier(alg) else {
        return invalid("packed: alg does not match certificate key");
    };
    if !verify_raw(verifier, &leaf.public_key, sig, &signed) {
        return invalid("packed: signature is invalid");
    }
    let trusted = verify_certificate_chain(&x5c, ctx.trust_anchors, ctx.now_ms)?;
    Ok(AttestationResult {
        kind: AttestationType::Basic,
        trust_path: x5c,
        trusted,
    })
}

pub fn verify_fido_u2f(ctx: &AttestationContext<'_>) -> Result<AttestationResult> {
    assert_only_keys(ctx.att_stmt, &["sig", "x5c"])?;
    let sig = stmt_bytes(ctx.att_stmt, "sig")?;
    let Some(x5c) = stmt_certificates(ctx.att_stmt)? else {
        return invalid("fido-u2f: missing x5c");
    };
    let [leaf_der] = x5c.as_slice() else {
        return invalid("fido-u2f: x5c must contain exactly one certificate");
    };
    let Some(credential) = &ctx.parsed_auth_data.attested_credential_data else {
        return invalid("fido-u2f: missing attested credential");
    };
    if credential.aaguid.iter().any(|&b| b != 0) {
        return invalid("fido-u2f: AAGUID must be zero");
    }
    let key = parse_cose_key(&credential.credential_public_key)?;
    let (
        CosePublicKey::Ec2 {
            alg: CoseAlgorithm::Es256,
            ..
        },
        Some(point),
    ) = (&key, key.uncompressed_point())
    else {
        return invalid("fido-u2f: credential key must be ES256");
    };
    let leaf = parse_certificate(leaf_der)?;
    if leaf.public_key_kind != PublicKeyKind::EcP256 {
        return invalid("fido-u2f: attestation key must be P-256");
    }
    let data = [
        &[0x00][..],
        &ctx.parsed_auth_data.rp_id_hash,
        ctx.client_data_hash,
        &credential.credential_id,
        &point,
    ]
    .concat();
    if !verify_raw(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        &leaf.public_key,
        sig,
        &data,
    ) {
        return invalid("fido-u2f: signature is invalid");
    }
    let trusted = verify_certificate_chain(&x5c, ctx.trust_anchors, ctx.now_ms)?;
    Ok(AttestationResult {
        kind: AttestationType::Basic,
        trust_path: x5c,
        trusted,
    })
}
