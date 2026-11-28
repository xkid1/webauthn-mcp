//! Minimal X.509 v3 parser for FIDO attestation certificates.

use ring::signature::{self as sig, VerificationAlgorithm};

use super::der::{self, Tlv, tag};
use crate::libs::cose::CoseAlgorithm;
use crate::types::ErrorCode;
use crate::utils::{Result, WebAuthnError};

pub mod oid {
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    pub const ED25519: &str = "1.3.101.112";
    pub const P256: &str = "1.2.840.10045.3.1.7";
    pub const P384: &str = "1.3.132.0.34";
    pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    pub const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
    pub const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
    pub const RSA_SHA384: &str = "1.2.840.113549.1.1.12";
    pub const RSA_SHA512: &str = "1.2.840.113549.1.1.13";
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    pub const COMMON_NAME: &str = "2.5.4.3";
    pub const COUNTRY: &str = "2.5.4.6";
    pub const ORGANIZATION: &str = "2.5.4.10";
    pub const ORGANIZATIONAL_UNIT: &str = "2.5.4.11";
    /// id-fido-gen-ce-aaguid
    pub const FIDO_AAGUID: &str = "1.3.6.1.4.1.45724.1.1.4";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyKind {
    EcP256,
    EcP384,
    Rsa,
    Ed25519,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub critical: bool,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub raw: Vec<u8>,
    pub version: u8,
    pub tbs: Vec<u8>,
    pub signature_algorithm: String,
    pub signature: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub subject_attributes: Vec<(String, String)>,
    pub not_before: i64,
    pub not_after: i64,
    pub public_key_kind: PublicKeyKind,
    /// subjectPublicKey BIT STRING contents (EC point, RSAPublicKey DER, or Ed25519 key).
    pub public_key: Vec<u8>,
    pub extensions: Vec<(String, Extension)>,
}

fn fail<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::Asn1Error,
        format!("X.509: {message}"),
    ))
}

fn parse_name(name: &Tlv<'_>) -> Result<Vec<(String, String)>> {
    let mut attrs = Vec::new();
    for rdn in der::children(name)? {
        let rdn = der::expect(Some(&rdn), tag::SET, "RDN")?;
        for atv in der::children(&rdn)? {
            let atv = der::expect(Some(&atv), tag::SEQUENCE, "AttributeTypeAndValue")?;
            let parts = der::children(&atv)?;
            let oid =
                der::decode_oid(der::expect(parts.first(), tag::OID, "attribute type")?.content)?;
            // Unsupported string types (e.g. BMPString) are skipped, not fatal.
            if let Some(Ok(value)) = parts.get(1).map(der::decode_string) {
                attrs.push((oid, value));
            }
        }
    }
    Ok(attrs)
}

pub fn parse_certificate(raw: &[u8]) -> Result<Certificate> {
    let cert = der::expect(Some(&der::read_single(raw)?), tag::SEQUENCE, "Certificate")?;
    let top = der::children(&cert)?;
    if top.len() != 3 {
        return fail("Certificate must have exactly 3 fields");
    }
    let tbs = der::expect(top.first(), tag::SEQUENCE, "tbsCertificate")?;
    let sig_alg = der::expect(top.get(1), tag::SEQUENCE, "signatureAlgorithm")?;
    let signature = der::bit_string(&der::expect(top.get(2), tag::BIT_STRING, "signatureValue")?)?;

    let fields = der::children(&tbs)?;
    let (version, i) = match fields.first() {
        Some(t) if t.tag == 0xa0 => {
            let inner = der::children(t)?;
            let v = der::expect(inner.first(), tag::INTEGER, "version")?;
            (v.content.first().copied().unwrap_or(0).saturating_add(1), 1)
        }
        _ => (1, 0),
    };
    der::expect(fields.get(i), tag::INTEGER, "serialNumber")?;
    der::expect(fields.get(i + 1), tag::SEQUENCE, "signature")?;
    let issuer = der::expect(fields.get(i + 2), tag::SEQUENCE, "issuer")?;
    let validity = der::children(&der::expect(fields.get(i + 3), tag::SEQUENCE, "validity")?)?;
    let subject = der::expect(fields.get(i + 4), tag::SEQUENCE, "subject")?;
    let spki = der::expect(fields.get(i + 5), tag::SEQUENCE, "subjectPublicKeyInfo")?;

    let spki_parts = der::children(&spki)?;
    let alg_id = der::children(&der::expect(
        spki_parts.first(),
        tag::SEQUENCE,
        "AlgorithmIdentifier",
    )?)?;
    let key_oid = der::decode_oid(der::expect(alg_id.first(), tag::OID, "key OID")?.content)?;
    let params_oid = match alg_id.get(1) {
        Some(p) if p.tag == tag::OID => Some(der::decode_oid(p.content)?),
        _ => None,
    };
    let public_key_kind = match (key_oid.as_str(), params_oid.as_deref()) {
        (oid::EC_PUBLIC_KEY, Some(oid::P256)) => PublicKeyKind::EcP256,
        (oid::EC_PUBLIC_KEY, Some(oid::P384)) => PublicKeyKind::EcP384,
        (oid::RSA_ENCRYPTION, _) => PublicKeyKind::Rsa,
        (oid::ED25519, _) => PublicKeyKind::Ed25519,
        _ => PublicKeyKind::Other,
    };
    let public_key = der::bit_string(&der::expect(
        spki_parts.get(1),
        tag::BIT_STRING,
        "subjectPublicKey",
    )?)?;

    let mut extensions: Vec<(String, Extension)> = Vec::new();
    for field in fields.iter().skip(i + 6).filter(|f| f.tag == 0xa3) {
        let wrapper = der::children(field)?;
        let list = der::expect(wrapper.first(), tag::SEQUENCE, "Extensions")?;
        for ext in der::children(&list)? {
            let parts = der::children(&der::expect(Some(&ext), tag::SEQUENCE, "Extension")?)?;
            let ext_oid = der::decode_oid(der::expect(parts.first(), tag::OID, "extnID")?.content)?;
            let critical = parts.len() == 3
                && parts.get(1).is_some_and(|p| {
                    p.tag == tag::BOOLEAN && p.content.first().is_some_and(|&b| b != 0)
                });
            let value = der::expect(parts.last(), tag::OCTET_STRING, "extnValue")?
                .content
                .to_vec();
            if extensions.iter().any(|(o, _)| *o == ext_oid) {
                return fail("duplicate extension");
            }
            extensions.push((ext_oid, Extension { critical, value }));
        }
    }

    let sig_oid = der::decode_oid(
        der::expect(der::children(&sig_alg)?.first(), tag::OID, "signature OID")?.content,
    )?;
    Ok(Certificate {
        raw: raw.to_vec(),
        version,
        tbs: tbs.whole.to_vec(),
        signature_algorithm: sig_oid,
        signature,
        issuer: issuer.whole.to_vec(),
        subject: subject.whole.to_vec(),
        subject_attributes: parse_name(&subject)?,
        not_before: der::decode_time(validity.first().ok_or_else(|| err("missing notBefore"))?)?,
        not_after: der::decode_time(validity.get(1).ok_or_else(|| err("missing notAfter"))?)?,
        public_key_kind,
        public_key,
        extensions,
    })
}

fn err(message: &str) -> WebAuthnError {
    WebAuthnError::new(ErrorCode::Asn1Error, format!("X.509: {message}"))
}

impl Certificate {
    pub fn extension(&self, oid: &str) -> Option<&Extension> {
        self.extensions
            .iter()
            .find(|(o, _)| o == oid)
            .map(|(_, e)| e)
    }

    pub fn subject_attribute(&self, oid: &str) -> Option<&str> {
        self.subject_attributes
            .iter()
            .find(|(o, _)| o == oid)
            .map(|(_, v)| v.as_str())
    }

    /// BasicConstraints cA (false when absent).
    pub fn is_ca(&self) -> Result<bool> {
        let Some(ext) = self.extension(oid::BASIC_CONSTRAINTS) else {
            return Ok(false);
        };
        let seq = der::expect(
            Some(&der::read_single(&ext.value)?),
            tag::SEQUENCE,
            "BasicConstraints",
        )?;
        Ok(der::children(&seq)?
            .first()
            .is_some_and(|f| f.tag == tag::BOOLEAN && f.content.first().is_some_and(|&b| b != 0)))
    }

    /// FIDO AAGUID extension value (16 bytes) when present.
    pub fn aaguid(&self) -> Result<Option<[u8; 16]>> {
        let Some(ext) = self.extension(oid::FIDO_AAGUID) else {
            return Ok(None);
        };
        if ext.critical {
            return fail("AAGUID extension must not be critical");
        }
        let inner = der::expect(
            Some(&der::read_single(&ext.value)?),
            tag::OCTET_STRING,
            "AAGUID",
        )?;
        match <[u8; 16]>::try_from(inner.content) {
            Ok(a) => Ok(Some(a)),
            Err(_) => fail("AAGUID must be 16 bytes"),
        }
    }

    pub fn is_valid_at(&self, now_ms: i64) -> bool {
        (self.not_before..=self.not_after).contains(&now_ms)
    }

    /// ring algorithm that verifies this certificate's *own* signature with an issuer of kind `issuer_key`.
    pub fn signature_verifier(
        &self,
        issuer_key: PublicKeyKind,
    ) -> Option<&'static dyn VerificationAlgorithm> {
        use PublicKeyKind as K;
        Some(match (self.signature_algorithm.as_str(), issuer_key) {
            (oid::ECDSA_SHA256, K::EcP256) => &sig::ECDSA_P256_SHA256_ASN1,
            (oid::ECDSA_SHA256, K::EcP384) => &sig::ECDSA_P384_SHA256_ASN1,
            (oid::ECDSA_SHA384, K::EcP256) => &sig::ECDSA_P256_SHA384_ASN1,
            (oid::ECDSA_SHA384, K::EcP384) => &sig::ECDSA_P384_SHA384_ASN1,
            (oid::RSA_SHA256, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA256,
            (oid::RSA_SHA384, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA384,
            (oid::RSA_SHA512, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA512,
            (oid::ED25519, K::Ed25519) => &sig::ED25519,
            _ => return None,
        })
    }

    /// ring algorithm for verifying a WebAuthn signature made with this certificate's key using `alg`.
    pub fn cose_verifier(&self, alg: CoseAlgorithm) -> Option<&'static dyn VerificationAlgorithm> {
        use PublicKeyKind as K;
        Some(match (alg, self.public_key_kind) {
            (CoseAlgorithm::Es256, K::EcP256) => &sig::ECDSA_P256_SHA256_ASN1,
            (CoseAlgorithm::Es384, K::EcP384) => &sig::ECDSA_P384_SHA384_ASN1,
            (CoseAlgorithm::Rs256, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA256,
            (CoseAlgorithm::Rs384, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA384,
            (CoseAlgorithm::Rs512, K::Rsa) => &sig::RSA_PKCS1_2048_8192_SHA512,
            (CoseAlgorithm::Ps256, K::Rsa) => &sig::RSA_PSS_2048_8192_SHA256,
            (CoseAlgorithm::Ps384, K::Rsa) => &sig::RSA_PSS_2048_8192_SHA384,
            (CoseAlgorithm::Ps512, K::Rsa) => &sig::RSA_PSS_2048_8192_SHA512,
            (CoseAlgorithm::EdDsa | CoseAlgorithm::Ed25519, K::Ed25519) => &sig::ED25519,
            _ => return None,
        })
    }
}
