//! ASN.1 DER + X.509 (attestation certificates only).

pub mod der;
mod x509;

pub use x509::{Certificate, Extension, PublicKeyKind, oid, parse_certificate};

/// Extract DER certificates from PEM text (`-----BEGIN CERTIFICATE-----` blocks).
pub fn pem_certificates(pem: &str) -> crate::utils::Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = rest.get(start + BEGIN.len()..).unwrap_or_default();
        let Some(end) = after.find(END) else {
            return der::fail("unterminated PEM block");
        };
        out.push(crate::utils::base64url::decode_lenient(
            after.get(..end).unwrap_or_default(),
        )?);
        rest = after.get(end + END.len()..).unwrap_or_default();
    }
    Ok(out)
}
