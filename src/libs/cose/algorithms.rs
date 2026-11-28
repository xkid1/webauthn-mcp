use crate::types::CoseAlgorithmIdentifier;

/// COSE algorithms this server can verify (IANA registry values).
/// ES512 / P-521 is intentionally absent: `ring` does not implement it.
/// RS1 (-65535) is never supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// -8: EdDSA (Ed25519 in WebAuthn)
    EdDsa,
    /// -19: fully-specified Ed25519
    Ed25519,
    /// -7: ECDSA P-256 / SHA-256
    Es256,
    /// -35: ECDSA P-384 / SHA-384
    Es384,
    /// -257/-258/-259: RSASSA-PKCS1-v1_5
    Rs256,
    Rs384,
    Rs512,
    /// -37/-38/-39: RSASSA-PSS
    Ps256,
    Ps384,
    Ps512,
}

impl CoseAlgorithm {
    pub const ALL: [Self; 10] = [
        Self::EdDsa,
        Self::Ed25519,
        Self::Es256,
        Self::Es384,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
    ];

    /// Default `pubKeyCredParams`: EdDSA, ES256, RS256 – covers essentially every authenticator.
    pub const DEFAULTS: [CoseAlgorithmIdentifier; 3] = [-8, -7, -257];

    pub fn from_id(id: CoseAlgorithmIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    pub fn id(self) -> CoseAlgorithmIdentifier {
        match self {
            Self::EdDsa => -8,
            Self::Ed25519 => -19,
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Rs256 => -257,
            Self::Rs384 => -258,
            Self::Rs512 => -259,
            Self::Ps256 => -37,
            Self::Ps384 => -38,
            Self::Ps512 => -39,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Ed25519 => "Ed25519",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
        }
    }
}

/// COSE key types (RFC 9053).
pub mod kty {
    pub const OKP: i128 = 1;
    pub const EC2: i128 = 2;
    pub const RSA: i128 = 3;
}

/// COSE curves.
pub mod crv {
    pub const P256: i128 = 1;
    pub const P384: i128 = 2;
    pub const ED25519: i128 = 6;
}

/// COSE_Key labels.
pub mod label {
    pub const KTY: i128 = 1;
    pub const ALG: i128 = 3;
    pub const CRV: i128 = -1;
    pub const X: i128 = -2;
    pub const Y: i128 = -3;
    pub const N: i128 = -1;
    pub const E: i128 = -2;
}
