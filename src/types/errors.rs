use serde::Serialize;

/// Stable, machine-readable error codes. Match on these, never on messages.
/// Identical to the codes of the `@xkid1/webauthn` TypeScript package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    // Input / environment
    InvalidInput,
    InvalidConfig,
    EncodingError,
    CborError,
    Asn1Error,
    UnsupportedEnvironment,
    // Client data
    TypeMismatch,
    ChallengeMismatch,
    ChallengeNotFound,
    OriginMismatch,
    CrossOriginNotAllowed,
    TopOriginMismatch,
    // Authenticator data
    RpIdMismatch,
    UserPresenceRequired,
    UserVerificationRequired,
    InvalidFlags,
    InvalidAuthenticatorData,
    // Keys & signatures
    UnsupportedAlgorithm,
    InvalidPublicKey,
    SignatureInvalid,
    // Attestation
    AttestationInvalid,
    AttestationFormatUnsupported,
    AttestationUntrusted,
    // Credentials
    CredentialIdMismatch,
    CredentialIdTooLong,
    CredentialNotFound,
    UserHandleMismatch,
    CounterRegression,
    /// Adding a credential to a user who has (or had) credentials was not authorised: no
    /// valid enrollment grant, or the `existingUserEnrollment` policy is `deny`.
    EnrollmentNotAuthorized,
    // Storage
    StorageError,
    /// A bounded security list of the credential store (revoked credential IDs or tombstoned
    /// users) is full. The change is refused rather than evicting an entry (fail closed); an
    /// operator must prune the list.
    StoreLimitReached,
}

impl ErrorCode {
    /// The wire representation, e.g. `"CHALLENGE_MISMATCH"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::EncodingError => "ENCODING_ERROR",
            Self::CborError => "CBOR_ERROR",
            Self::Asn1Error => "ASN1_ERROR",
            Self::UnsupportedEnvironment => "UNSUPPORTED_ENVIRONMENT",
            Self::TypeMismatch => "TYPE_MISMATCH",
            Self::ChallengeMismatch => "CHALLENGE_MISMATCH",
            Self::ChallengeNotFound => "CHALLENGE_NOT_FOUND",
            Self::OriginMismatch => "ORIGIN_MISMATCH",
            Self::CrossOriginNotAllowed => "CROSS_ORIGIN_NOT_ALLOWED",
            Self::TopOriginMismatch => "TOP_ORIGIN_MISMATCH",
            Self::RpIdMismatch => "RP_ID_MISMATCH",
            Self::UserPresenceRequired => "USER_PRESENCE_REQUIRED",
            Self::UserVerificationRequired => "USER_VERIFICATION_REQUIRED",
            Self::InvalidFlags => "INVALID_FLAGS",
            Self::InvalidAuthenticatorData => "INVALID_AUTHENTICATOR_DATA",
            Self::UnsupportedAlgorithm => "UNSUPPORTED_ALGORITHM",
            Self::InvalidPublicKey => "INVALID_PUBLIC_KEY",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
            Self::AttestationInvalid => "ATTESTATION_INVALID",
            Self::AttestationFormatUnsupported => "ATTESTATION_FORMAT_UNSUPPORTED",
            Self::AttestationUntrusted => "ATTESTATION_UNTRUSTED",
            Self::CredentialIdMismatch => "CREDENTIAL_ID_MISMATCH",
            Self::CredentialIdTooLong => "CREDENTIAL_ID_TOO_LONG",
            Self::CredentialNotFound => "CREDENTIAL_NOT_FOUND",
            Self::UserHandleMismatch => "USER_HANDLE_MISMATCH",
            Self::CounterRegression => "COUNTER_REGRESSION",
            Self::EnrollmentNotAuthorized => "ENROLLMENT_NOT_AUTHORIZED",
            Self::StorageError => "STORAGE_ERROR",
            Self::StoreLimitReached => "STORE_LIMIT_REACHED",
        }
    }

    /// Every code, for documentation resources.
    pub const ALL: [Self; 31] = [
        Self::InvalidInput,
        Self::InvalidConfig,
        Self::EncodingError,
        Self::CborError,
        Self::Asn1Error,
        Self::UnsupportedEnvironment,
        Self::TypeMismatch,
        Self::ChallengeMismatch,
        Self::ChallengeNotFound,
        Self::OriginMismatch,
        Self::CrossOriginNotAllowed,
        Self::TopOriginMismatch,
        Self::RpIdMismatch,
        Self::UserPresenceRequired,
        Self::UserVerificationRequired,
        Self::InvalidFlags,
        Self::InvalidAuthenticatorData,
        Self::UnsupportedAlgorithm,
        Self::InvalidPublicKey,
        Self::SignatureInvalid,
        Self::AttestationInvalid,
        Self::AttestationFormatUnsupported,
        Self::AttestationUntrusted,
        Self::CredentialIdMismatch,
        Self::CredentialIdTooLong,
        Self::CredentialNotFound,
        Self::UserHandleMismatch,
        Self::CounterRegression,
        Self::EnrollmentNotAuthorized,
        Self::StorageError,
        Self::StoreLimitReached,
    ];
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_match_serde_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for code in ErrorCode::ALL {
            let serde_name = serde_json::to_value(code).unwrap();
            assert_eq!(serde_name, code.as_str(), "{code:?}");
            assert!(seen.insert(code.as_str()), "duplicate {code:?}");
        }
        assert_eq!(
            ErrorCode::EnrollmentNotAuthorized.as_str(),
            "ENROLLMENT_NOT_AUTHORIZED"
        );
        assert_eq!(ErrorCode::StoreLimitReached.as_str(), "STORE_LIMIT_REACHED");
    }
}
