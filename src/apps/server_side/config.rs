//! Configuration loading (JSON file + `WEBAUTHN_*` environment) and strict validation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::libs::asn1::{parse_certificate, pem_certificates};
use crate::libs::attestation::{AttestationVerifier, built_in_verifiers};
use crate::libs::cose::CoseAlgorithm;
use crate::types::{
    AttestationConveyancePreference, AuthenticatorSelectionCriteria, CounterPolicy, ErrorCode,
    ExistingUserEnrollment, PublicKeyCredentialHint, RelyingPartyConfig, ResidentKeyRequirement,
    UserVerificationRequirement,
};
use crate::utils::{
    Result, WebAuthnError, is_host_within_rp_id, is_valid_origin, is_valid_rp_id, origin_host,
};

/// Ceremony timeout used when neither the config nor the request sets one.
pub const DEFAULT_TIMEOUT_MS: u64 = 300_000;
/// Smallest accepted ceremony timeout (config `timeoutMs` and per-request `timeoutMs`).
pub const MIN_TIMEOUT_MS: u64 = 10_000;
/// Largest accepted ceremony timeout (config `timeoutMs` and per-request `timeoutMs`).
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// Check a caller-supplied per-request `timeoutMs` (`INVALID_INPUT` when out of range).
pub(super) fn check_request_timeout(timeout_ms: Option<u64>) -> Result<()> {
    match timeout_ms {
        Some(t) if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&t) => Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("timeoutMs must be {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"),
        )),
        _ => Ok(()),
    }
}

/// Whether the UV flag is required: the operator's `requireUserVerification` is a floor that a
/// per-call value can raise but never lower (`config || call`).
pub(super) fn effective_uv_requirement(config: &ResolvedConfig, call: Option<bool>) -> bool {
    config.require_user_verification || call.unwrap_or(false)
}

/// Fully validated, immutable configuration.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub origins: Vec<String>,
    pub timeout_ms: u64,
    pub user_verification: UserVerificationRequirement,
    pub require_user_verification: bool,
    pub attestation: AttestationConveyancePreference,
    pub supported_algorithms: Vec<CoseAlgorithm>,
    pub authenticator_selection: AuthenticatorSelectionCriteria,
    pub hints: Vec<PublicKeyCredentialHint>,
    pub challenge_size: usize,
    pub allow_cross_origin: bool,
    pub allowed_top_origins: Vec<String>,
    pub counter_policy: CounterPolicy,
    pub trust_anchors: Vec<Vec<u8>>,
    pub require_trusted_attestation: bool,
    pub credentials_file: Option<PathBuf>,
    pub max_pending_ceremonies: usize,
    pub attestation_verifiers: BTreeMap<String, AttestationVerifier>,
    /// Whether `RelyingParty::finish_authentication` may verify against a caller-supplied
    /// credential whose ID is not in the store. Default `false`.
    pub allow_caller_credentials: bool,
    /// Policy for adding a credential to a user who has stored credentials or is tombstoned.
    /// Default [`ExistingUserEnrollment::Grant`].
    pub existing_user_enrollment: ExistingUserEnrollment,
    /// Whether `RelyingParty::finish_*` accept `ChallengeSource::Explicit`. Default `false`.
    pub allow_explicit_challenge: bool,
}

/// Public, secret-free view of the configuration (for the `webauthn_get_config` tool).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSummary<'a> {
    pub rp_id: &'a str,
    pub rp_name: &'a str,
    pub origins: &'a [String],
    pub timeout_ms: u64,
    pub user_verification: UserVerificationRequirement,
    pub require_user_verification: bool,
    pub attestation: AttestationConveyancePreference,
    pub supported_algorithms: Vec<&'static str>,
    pub authenticator_selection: &'a AuthenticatorSelectionCriteria,
    pub challenge_size: usize,
    pub allow_cross_origin: bool,
    pub allowed_top_origins: &'a [String],
    pub counter_policy: CounterPolicy,
    pub trust_anchor_count: usize,
    pub require_trusted_attestation: bool,
    pub attestation_formats: Vec<&'a str>,
    pub persistent_credential_store: bool,
    pub allow_caller_credentials: bool,
    pub existing_user_enrollment: ExistingUserEnrollment,
    pub allow_explicit_challenge: bool,
}

impl ResolvedConfig {
    pub fn summary(&self) -> ConfigSummary<'_> {
        ConfigSummary {
            rp_id: &self.rp_id,
            rp_name: &self.rp_name,
            origins: &self.origins,
            timeout_ms: self.timeout_ms,
            user_verification: self.user_verification,
            require_user_verification: self.require_user_verification,
            attestation: self.attestation,
            supported_algorithms: self.supported_algorithms.iter().map(|a| a.name()).collect(),
            authenticator_selection: &self.authenticator_selection,
            challenge_size: self.challenge_size,
            allow_cross_origin: self.allow_cross_origin,
            allowed_top_origins: &self.allowed_top_origins,
            counter_policy: self.counter_policy,
            trust_anchor_count: self.trust_anchors.len(),
            require_trusted_attestation: self.require_trusted_attestation,
            attestation_formats: self
                .attestation_verifiers
                .keys()
                .map(String::as_str)
                .collect(),
            persistent_credential_store: self.credentials_file.is_some(),
            allow_caller_credentials: self.allow_caller_credentials,
            existing_user_enrollment: self.existing_user_enrollment,
            allow_explicit_challenge: self.allow_explicit_challenge,
        }
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(WebAuthnError::new(ErrorCode::InvalidConfig, message))
}

/// Validate a configuration, failing fast on anything that would weaken security.
pub fn resolve(config: RelyingPartyConfig) -> Result<ResolvedConfig> {
    let Some(rp_id) = config.rp_id.filter(|r| is_valid_rp_id(r)) else {
        return invalid(
            "rpId must be a lowercase domain such as \"example.com\" (no scheme, port or path)",
        );
    };
    let Some(rp_name) = config.rp_name.filter(|n| !n.trim().is_empty()) else {
        return invalid("rpName is required");
    };
    if config.origins.is_empty() {
        return invalid("origins must be a non-empty list");
    }
    for origin in &config.origins {
        if !is_valid_origin(origin) {
            return invalid(format!(
                "Invalid origin \"{origin}\". Use https://host[:port], http://localhost[:port] or android:apk-key-hash:…"
            ));
        }
        if let Some(host) = origin_host(origin) {
            if !is_host_within_rp_id(host, &rp_id) {
                return invalid(format!(
                    "Origin \"{origin}\" is not within rpId \"{rp_id}\""
                ));
            }
        }
    }

    let timeout_ms = config.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return invalid(format!(
            "timeoutMs must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
        ));
    }
    let challenge_size = config.challenge_size.unwrap_or(32);
    if !(16..=64).contains(&challenge_size) {
        return invalid("challengeSize must be between 16 and 64 bytes");
    }

    let ids = config
        .supported_algorithms
        .unwrap_or_else(|| CoseAlgorithm::DEFAULTS.to_vec());
    if ids.is_empty() {
        return invalid("supportedAlgorithms must not be empty");
    }
    let supported_algorithms = ids
        .iter()
        .map(|&id| {
            CoseAlgorithm::from_id(id)
                .map_or_else(|| invalid(format!("Unsupported COSE algorithm {id}")), Ok)
        })
        .collect::<Result<Vec<_>>>()?;

    let allow_cross_origin = config.allow_cross_origin.unwrap_or(false);
    if allow_cross_origin && config.allowed_top_origins.is_empty() {
        return invalid("allowCrossOrigin requires a non-empty allowedTopOrigins list");
    }
    if let Some(bad) = config
        .allowed_top_origins
        .iter()
        .find(|o| !is_valid_origin(o))
    {
        return invalid(format!("Invalid top origin \"{bad}\""));
    }

    let trust_anchors = load_trust_anchors(&config.trust_anchors)?;
    let require_trusted_attestation = config.require_trusted_attestation.unwrap_or(false);
    if require_trusted_attestation && trust_anchors.is_empty() {
        return invalid("requireTrustedAttestation needs at least one trust anchor");
    }

    let max_pending_ceremonies = config.max_pending_ceremonies.unwrap_or(10_000);
    if !(1..=1_000_000).contains(&max_pending_ceremonies) {
        return invalid("maxPendingCeremonies must be between 1 and 1000000");
    }

    let user_verification = config.user_verification.unwrap_or_default();
    let authenticator_selection = AuthenticatorSelectionCriteria {
        resident_key: Some(ResidentKeyRequirement::Preferred),
        ..AuthenticatorSelectionCriteria::default()
    }
    .merged(&config.authenticator_selection.unwrap_or_default());

    Ok(ResolvedConfig {
        rp_id,
        rp_name,
        origins: config.origins,
        timeout_ms,
        user_verification,
        require_user_verification: config
            .require_user_verification
            .unwrap_or(user_verification == UserVerificationRequirement::Required),
        attestation: config.attestation.unwrap_or_default(),
        supported_algorithms,
        authenticator_selection,
        hints: config.hints,
        challenge_size,
        allow_cross_origin,
        allowed_top_origins: config.allowed_top_origins,
        counter_policy: config.counter_policy.unwrap_or_default(),
        trust_anchors,
        require_trusted_attestation,
        credentials_file: config.credentials_file.map(PathBuf::from),
        max_pending_ceremonies,
        attestation_verifiers: built_in_verifiers(),
        allow_caller_credentials: config.allow_caller_credentials.unwrap_or(false),
        existing_user_enrollment: config.existing_user_enrollment.unwrap_or_default(),
        allow_explicit_challenge: config.allow_explicit_challenge.unwrap_or(false),
    })
}

fn load_trust_anchors(paths: &[String]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for path in paths {
        let bytes = std::fs::read(path).map_err(|e| {
            WebAuthnError::new(
                ErrorCode::InvalidConfig,
                format!("Cannot read trust anchor {path}: {e}"),
            )
        })?;
        let ders = match std::str::from_utf8(&bytes) {
            Ok(text) if text.contains("-----BEGIN CERTIFICATE-----") => pem_certificates(text)?,
            _ => vec![bytes],
        };
        for der in ders {
            parse_certificate(&der).map_err(|e| {
                WebAuthnError::new(
                    ErrorCode::InvalidConfig,
                    format!("Invalid trust anchor {path}: {}", e.message),
                )
            })?;
            out.push(der);
        }
    }
    Ok(out)
}

/// Enum values ("required", "direct", "lenient"…) go through serde so env and file accept the same set.
fn as_enum<T: serde::de::DeserializeOwned>(name: &str, v: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(v.trim().to_ascii_lowercase()))
        .map_err(|e| WebAuthnError::new(ErrorCode::InvalidConfig, format!("{name}: {e}")))
}

/// Read the optional JSON config file, then apply `WEBAUTHN_*` overrides from `env`.
pub fn load_config(
    path: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<RelyingPartyConfig> {
    let mut config: RelyingPartyConfig = match path {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| {
                WebAuthnError::new(
                    ErrorCode::InvalidConfig,
                    format!("Cannot read config {}: {e}", p.display()),
                )
            })?;
            serde_json::from_str(&text).map_err(|e| {
                WebAuthnError::new(
                    ErrorCode::InvalidConfig,
                    format!("Invalid config JSON: {e}"),
                )
            })?
        }
        None => RelyingPartyConfig::default(),
    };

    let list = |v: String| {
        v.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    };
    let number = |name: &str, v: String| {
        v.trim().parse::<u64>().map_err(|_| {
            WebAuthnError::new(
                ErrorCode::InvalidConfig,
                format!("{name} must be an integer"),
            )
        })
    };
    let boolean = |name: &str, v: String| match v.trim() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => invalid(format!("{name} must be true or false")),
    };

    if let Some(v) = env("WEBAUTHN_RP_ID") {
        config.rp_id = Some(v.trim().to_owned());
    }
    if let Some(v) = env("WEBAUTHN_RP_NAME") {
        config.rp_name = Some(v);
    }
    if let Some(v) = env("WEBAUTHN_ORIGINS") {
        config.origins = list(v);
    }
    if let Some(v) = env("WEBAUTHN_TIMEOUT_MS") {
        config.timeout_ms = Some(number("WEBAUTHN_TIMEOUT_MS", v)?);
    }
    if let Some(v) = env("WEBAUTHN_USER_VERIFICATION") {
        config.user_verification = Some(as_enum("WEBAUTHN_USER_VERIFICATION", &v)?);
    }
    if let Some(v) = env("WEBAUTHN_REQUIRE_USER_VERIFICATION") {
        config.require_user_verification = Some(boolean("WEBAUTHN_REQUIRE_USER_VERIFICATION", v)?);
    }
    if let Some(v) = env("WEBAUTHN_ATTESTATION") {
        config.attestation = Some(as_enum("WEBAUTHN_ATTESTATION", &v)?);
    }
    if let Some(v) = env("WEBAUTHN_ALGORITHMS") {
        config.supported_algorithms = Some(
            list(v)
                .iter()
                .map(|s| {
                    s.parse::<i64>().map_err(|_| {
                        WebAuthnError::new(
                            ErrorCode::InvalidConfig,
                            "WEBAUTHN_ALGORITHMS must be COSE ids, e.g. -8,-7,-257",
                        )
                    })
                })
                .collect::<Result<_>>()?,
        );
    }
    if let Some(v) = env("WEBAUTHN_COUNTER_POLICY") {
        config.counter_policy = Some(as_enum("WEBAUTHN_COUNTER_POLICY", &v)?);
    }
    if let Some(v) = env("WEBAUTHN_TRUST_ANCHORS") {
        config.trust_anchors = list(v);
    }
    if let Some(v) = env("WEBAUTHN_REQUIRE_TRUSTED_ATTESTATION") {
        config.require_trusted_attestation =
            Some(boolean("WEBAUTHN_REQUIRE_TRUSTED_ATTESTATION", v)?);
    }
    if let Some(v) = env("WEBAUTHN_CREDENTIALS_FILE") {
        config.credentials_file = Some(v);
    }
    if let Some(v) = env("WEBAUTHN_ALLOW_CALLER_CREDENTIALS") {
        config.allow_caller_credentials = Some(boolean("WEBAUTHN_ALLOW_CALLER_CREDENTIALS", v)?);
    }
    if let Some(v) = env("WEBAUTHN_EXISTING_USER_ENROLLMENT") {
        config.existing_user_enrollment = Some(as_enum("WEBAUTHN_EXISTING_USER_ENROLLMENT", &v)?);
    }
    if let Some(v) = env("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE") {
        config.allow_explicit_challenge = Some(boolean("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", v)?);
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> RelyingPartyConfig {
        RelyingPartyConfig {
            rp_id: Some("example.com".into()),
            rp_name: Some("Example".into()),
            origins: vec!["https://example.com".into()],
            ..RelyingPartyConfig::default()
        }
    }

    #[test]
    fn secure_defaults() {
        let c = resolve(base()).unwrap();
        assert_eq!(c.timeout_ms, 300_000);
        assert_eq!(c.user_verification, UserVerificationRequirement::Preferred);
        assert!(!c.require_user_verification);
        assert_eq!(c.attestation, AttestationConveyancePreference::None);
        assert_eq!(
            c.supported_algorithms
                .iter()
                .map(|a| a.id())
                .collect::<Vec<_>>(),
            vec![-8, -7, -257]
        );
        assert_eq!(c.counter_policy, CounterPolicy::Strict);
        assert!(!c.allow_caller_credentials);
        assert!(!c.summary().allow_caller_credentials);
        assert_eq!(c.existing_user_enrollment, ExistingUserEnrollment::Grant);
        assert!(!c.allow_explicit_challenge);
        let summary = serde_json::to_value(c.summary()).unwrap();
        assert_eq!(summary["existingUserEnrollment"], "grant");
        assert_eq!(summary["allowExplicitChallenge"], false);
        let uv = resolve(RelyingPartyConfig {
            user_verification: Some(UserVerificationRequirement::Required),
            ..base()
        })
        .unwrap();
        assert!(uv.require_user_verification);
    }

    #[test]
    fn rejects_weak_configs() {
        let cases: Vec<RelyingPartyConfig> = vec![
            RelyingPartyConfig {
                rp_id: Some("https://example.com".into()),
                ..base()
            },
            RelyingPartyConfig {
                origins: vec!["http://example.com".into()],
                ..base()
            },
            RelyingPartyConfig {
                origins: vec!["https://evil.com".into()],
                ..base()
            },
            RelyingPartyConfig {
                origins: vec![],
                ..base()
            },
            RelyingPartyConfig {
                challenge_size: Some(8),
                ..base()
            },
            RelyingPartyConfig {
                supported_algorithms: Some(vec![-65535]),
                ..base()
            },
            RelyingPartyConfig {
                supported_algorithms: Some(vec![-36]),
                ..base()
            },
            RelyingPartyConfig {
                allow_cross_origin: Some(true),
                ..base()
            },
            RelyingPartyConfig {
                timeout_ms: Some(3_600_000),
                ..base()
            },
            RelyingPartyConfig {
                require_trusted_attestation: Some(true),
                ..base()
            },
        ];
        for c in cases {
            assert_eq!(resolve(c).unwrap_err().code, ErrorCode::InvalidConfig);
        }
    }

    #[test]
    fn env_overrides() {
        let env = |k: &str| match k {
            "WEBAUTHN_RP_ID" => Some("example.com".to_owned()),
            "WEBAUTHN_RP_NAME" => Some("Ex".to_owned()),
            "WEBAUTHN_ORIGINS" => Some("https://example.com, https://login.example.com".to_owned()),
            "WEBAUTHN_USER_VERIFICATION" => Some("Required".to_owned()),
            "WEBAUTHN_ALGORITHMS" => Some("-7".to_owned()),
            _ => None,
        };
        let c = resolve(load_config(None, &env).unwrap()).unwrap();
        assert_eq!(c.origins.len(), 2);
        assert!(c.require_user_verification);
        assert_eq!(c.supported_algorithms, vec![CoseAlgorithm::Es256]);
        let bad = |k: &str| (k == "WEBAUTHN_TIMEOUT_MS").then(|| "soon".to_owned());
        assert!(load_config(None, &bad).is_err());
    }

    #[test]
    fn allow_caller_credentials_from_file_and_env() {
        let file: RelyingPartyConfig =
            serde_json::from_str(r#"{ "allowCallerCredentials": true }"#).unwrap();
        assert_eq!(file.allow_caller_credentials, Some(true));
        let on = resolve(RelyingPartyConfig {
            allow_caller_credentials: Some(true),
            ..base()
        })
        .unwrap();
        assert!(on.allow_caller_credentials);
        let summary = serde_json::to_value(on.summary()).unwrap();
        assert_eq!(summary["allowCallerCredentials"], true);

        for (value, expected) in [("true", true), ("1", true), ("no", false)] {
            let env = |k: &str| match k {
                "WEBAUTHN_RP_ID" => Some("example.com".to_owned()),
                "WEBAUTHN_RP_NAME" => Some("Ex".to_owned()),
                "WEBAUTHN_ORIGINS" => Some("https://example.com".to_owned()),
                "WEBAUTHN_ALLOW_CALLER_CREDENTIALS" => Some(value.to_owned()),
                _ => None,
            };
            let c = resolve(load_config(None, &env).unwrap()).unwrap();
            assert_eq!(c.allow_caller_credentials, expected, "{value}");
        }
        let bad = |k: &str| (k == "WEBAUTHN_ALLOW_CALLER_CREDENTIALS").then(|| "maybe".to_owned());
        assert_eq!(
            load_config(None, &bad).unwrap_err().code,
            ErrorCode::InvalidConfig
        );
    }

    fn env_with(name: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |k: &str| match k {
            "WEBAUTHN_RP_ID" => Some("example.com".to_owned()),
            "WEBAUTHN_RP_NAME" => Some("Ex".to_owned()),
            "WEBAUTHN_ORIGINS" => Some("https://example.com".to_owned()),
            _ if k == name => Some(value.to_owned()),
            _ => None,
        }
    }

    #[test]
    fn existing_user_enrollment_from_file_and_env() {
        let file: RelyingPartyConfig =
            serde_json::from_str(r#"{ "existingUserEnrollment": "deny" }"#).unwrap();
        let deny = resolve(RelyingPartyConfig {
            existing_user_enrollment: file.existing_user_enrollment,
            ..base()
        })
        .unwrap();
        assert_eq!(deny.existing_user_enrollment, ExistingUserEnrollment::Deny);
        let summary = serde_json::to_value(deny.summary()).unwrap();
        assert_eq!(summary["existingUserEnrollment"], "deny");

        for (value, expected) in [
            ("grant", ExistingUserEnrollment::Grant),
            (" Deny ", ExistingUserEnrollment::Deny),
        ] {
            let env = env_with("WEBAUTHN_EXISTING_USER_ENROLLMENT", value);
            let c = resolve(load_config(None, &env).unwrap()).unwrap();
            assert_eq!(c.existing_user_enrollment, expected, "{value}");
        }
        for bad in ["allow", "none", ""] {
            let env = env_with("WEBAUTHN_EXISTING_USER_ENROLLMENT", bad);
            assert_eq!(
                load_config(None, &env).unwrap_err().code,
                ErrorCode::InvalidConfig,
                "{bad}"
            );
        }
        assert!(
            serde_json::from_str::<RelyingPartyConfig>(r#"{ "existingUserEnrollment": "open" }"#)
                .is_err()
        );
    }

    #[test]
    fn allow_explicit_challenge_from_file_and_env() {
        let file: RelyingPartyConfig =
            serde_json::from_str(r#"{ "allowExplicitChallenge": true }"#).unwrap();
        let on = resolve(RelyingPartyConfig {
            allow_explicit_challenge: file.allow_explicit_challenge,
            ..base()
        })
        .unwrap();
        assert!(on.allow_explicit_challenge);
        assert_eq!(
            serde_json::to_value(on.summary()).unwrap()["allowExplicitChallenge"],
            true
        );
        for (value, expected) in [("yes", true), ("0", false)] {
            let env = env_with("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", value);
            let c = resolve(load_config(None, &env).unwrap()).unwrap();
            assert_eq!(c.allow_explicit_challenge, expected, "{value}");
        }
        let env = env_with("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", "sometimes");
        assert_eq!(
            load_config(None, &env).unwrap_err().code,
            ErrorCode::InvalidConfig
        );
    }

    #[test]
    fn user_verification_requirement_is_a_floor() {
        let strict = ResolvedConfig {
            require_user_verification: true,
            ..resolve(base()).unwrap()
        };
        let relaxed = resolve(base()).unwrap();
        for call in [None, Some(false), Some(true)] {
            assert!(effective_uv_requirement(&strict, call), "{call:?}");
        }
        assert!(!effective_uv_requirement(&relaxed, None));
        assert!(!effective_uv_requirement(&relaxed, Some(false)));
        assert!(effective_uv_requirement(&relaxed, Some(true)));
    }

    #[test]
    fn request_timeout_bounds() {
        for ok in [None, Some(MIN_TIMEOUT_MS), Some(MAX_TIMEOUT_MS)] {
            assert!(check_request_timeout(ok).is_ok(), "{ok:?}");
        }
        for bad in [MIN_TIMEOUT_MS - 1, MAX_TIMEOUT_MS + 1, 0, u64::MAX] {
            let err = check_request_timeout(Some(bad)).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert_eq!(err.message, "timeoutMs must be 10000..=600000");
        }
    }
}
