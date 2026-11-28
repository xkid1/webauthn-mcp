//! Android (Credential Manager) relying-party helpers.

use serde::Serialize;

use crate::types::ErrorCode;
use crate::utils::{Result, WebAuthnError, base64url, from_hex, is_android_origin, to_fingerprint};

const PREFIX: &str = "android:apk-key-hash:";

/// Longest accepted Android package name, in bytes (package names are ASCII).
pub const MAX_PACKAGE_NAME_LEN: usize = 255;

/// Most `sha256CertFingerprints` accepted for one app (signing keys plus rotation history).
pub const MAX_FINGERPRINTS: usize = 32;

fn fingerprint_bytes(fp: &str) -> Result<Vec<u8>> {
    let bytes = from_hex(fp)?;
    if bytes.len() != 32 {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "Expected a 32-byte SHA-256 certificate fingerprint",
        ));
    }
    Ok(bytes)
}

/// `FA:C6:…` (keytool / Play Console) → `android:apk-key-hash:<base64url>` for `origins`.
pub fn android_origin_from_fingerprint(sha256_fingerprint: &str) -> Result<String> {
    Ok(format!(
        "{PREFIX}{}",
        base64url::encode(&fingerprint_bytes(sha256_fingerprint)?)
    ))
}

/// Inverse of [`android_origin_from_fingerprint`].
pub fn fingerprint_from_android_origin(origin: &str) -> Result<String> {
    if !is_android_origin(origin) {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "Not an android:apk-key-hash origin",
        ));
    }
    Ok(to_fingerprint(&base64url::decode(
        origin.get(PREFIX.len()..).unwrap_or_default(),
    )?))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetLinkTarget {
    pub namespace: &'static str,
    pub package_name: String,
    pub sha256_cert_fingerprints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetLinkStatement {
    pub relation: Vec<&'static str>,
    pub target: AssetLinkTarget,
}

/// Shape check. The length bound ([`MAX_PACKAGE_NAME_LEN`]) is applied before splitting so
/// the work done on untrusted input stays bounded.
fn is_package_name(name: &str) -> bool {
    if name.len() > MAX_PACKAGE_NAME_LEN {
        return false;
    }
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            let mut chars = p.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Build `/.well-known/assetlinks.json` for one app.
pub fn build_asset_link(
    package_name: &str,
    fingerprints: &[String],
    include_login_credentials: bool,
) -> Result<AssetLinkStatement> {
    // Untrusted input is never echoed back: an oversized or malformed name is only described.
    if package_name.len() > MAX_PACKAGE_NAME_LEN {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("Android package name must be at most {MAX_PACKAGE_NAME_LEN} bytes"),
        ));
    }
    if !is_package_name(package_name) {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            "Invalid Android package name (expected dot-separated segments such as com.example.app)",
        ));
    }
    if fingerprints.is_empty() || fingerprints.len() > MAX_FINGERPRINTS {
        return Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("sha256CertFingerprints must contain 1..={MAX_FINGERPRINTS} entries"),
        ));
    }
    let mut relation = vec!["delegate_permission/common.handle_all_urls"];
    if include_login_credentials {
        relation.push("delegate_permission/common.get_login_creds");
    }
    Ok(AssetLinkStatement {
        relation,
        target: AssetLinkTarget {
            namespace: "android_app",
            package_name: package_name.to_owned(),
            sha256_cert_fingerprints: fingerprints
                .iter()
                .map(|f| fingerprint_bytes(f).map(|b| to_fingerprint(&b)))
                .collect::<Result<_>>()?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_round_trip_and_asset_links() {
        let fp = to_fingerprint(&crate::utils::sha256(b"release-key"));
        let origin = android_origin_from_fingerprint(&fp.to_lowercase()).unwrap();
        assert!(is_android_origin(&origin));
        assert_eq!(fingerprint_from_android_origin(&origin).unwrap(), fp);
        assert!(android_origin_from_fingerprint("AB:CD").is_err());
        let link = build_asset_link("com.example.app", &[fp.to_lowercase()], true).unwrap();
        assert_eq!(link.relation.len(), 2);
        assert_eq!(link.target.sha256_cert_fingerprints, vec![fp]);
        assert!(build_asset_link("bad", &["00".repeat(32)], true).is_err());
    }

    fn fingerprints(n: usize) -> Vec<String> {
        vec!["00".repeat(32); n]
    }

    /// `com.` + `a…` padded to exactly `len` bytes; a valid package name for any `len >= 5`.
    fn package_name(len: usize) -> String {
        format!("com.{}", "a".repeat(len - 4))
    }

    #[test]
    fn package_name_length_is_bounded_without_echo() {
        let at_cap = package_name(MAX_PACKAGE_NAME_LEN);
        assert!(build_asset_link(&at_cap, &fingerprints(1), false).is_ok());

        let over = package_name(MAX_PACKAGE_NAME_LEN + 1);
        let huge = package_name(512 * 1024);
        for name in [&over, &huge] {
            let err = build_asset_link(name, &fingerprints(1), false).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert_eq!(
                err.message,
                "Android package name must be at most 255 bytes"
            );
            assert!(!is_package_name(name));
        }
    }

    #[test]
    fn package_name_limit_counts_bytes() {
        // 4 + 2 * 126 = 256 bytes but only 130 characters: over the byte limit.
        let multibyte = format!("com.{}", "é".repeat(126));
        let err = build_asset_link(&multibyte, &fingerprints(1), false).unwrap_err();
        assert_eq!(
            err.message,
            "Android package name must be at most 255 bytes"
        );
    }

    #[test]
    fn invalid_package_name_is_not_echoed() {
        for name in ["bad", "com..app", "1com.app", "com.app!", "<script>.x"] {
            let err = build_asset_link(name, &fingerprints(1), false).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "{name}");
            assert!(!err.message.contains(name), "{name}: {}", err.message);
        }
    }

    #[test]
    fn fingerprint_count_is_bounded() {
        assert!(
            build_asset_link("com.example.app", &fingerprints(MAX_FINGERPRINTS), false).is_ok()
        );
        for n in [0, MAX_FINGERPRINTS + 1, 5_000] {
            let err = build_asset_link("com.example.app", &fingerprints(n), false).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "{n}");
            assert_eq!(
                err.message,
                "sha256CertFingerprints must contain 1..=32 entries"
            );
        }
    }
}
