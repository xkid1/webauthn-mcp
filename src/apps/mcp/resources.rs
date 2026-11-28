//! Read-only MCP resources.

use std::fmt::Write as _;

use serde_json::{Value, json};

use super::tools;
use crate::apps::server_side::RelyingParty;
use crate::types::ErrorCode;

pub const CONFIG_URI: &str = "webauthn://config";
pub const ERROR_CODES_URI: &str = "webauthn://error-codes";
pub const GUIDE_URI: &str = "webauthn://guide";

pub fn list() -> Vec<Value> {
    vec![
        json!({ "uri": CONFIG_URI, "name": "config", "title": "Relying-party configuration", "mimeType": "application/json", "description": "Active rpId, origins and policies (allowCallerCredentials, existingUserEnrollment, allowExplicitChallenge) and revocation / tombstone list usage and capacity (no secrets)." }),
        json!({ "uri": ERROR_CODES_URI, "name": "error-codes", "title": "Error code reference", "mimeType": "text/markdown", "description": "Every WebAuthnError code and what to do about it." }),
        json!({ "uri": GUIDE_URI, "name": "guide", "title": "Ceremony guide", "mimeType": "text/markdown", "description": "How to drive registration and sign-in with these tools." }),
    ]
}

fn explain(code: ErrorCode) -> &'static str {
    use ErrorCode as E;
    match code {
        E::InvalidInput => {
            "Malformed arguments or credential JSON. Fix the input; do not retry unchanged."
        }
        E::InvalidConfig => {
            "Server misconfiguration. Fix the config file / WEBAUTHN_* env and restart."
        }
        E::EncodingError => "A value is not valid base64url / hex.",
        E::CborError | E::Asn1Error => "Binary structure is malformed (possibly tampered).",
        E::UnsupportedEnvironment => "The OS random number generator failed.",
        E::TypeMismatch => "A registration response was sent to sign-in (or vice versa).",
        E::ChallengeMismatch => {
            "The response was produced for a different challenge (stale or replayed)."
        }
        E::ChallengeNotFound => {
            "ceremonyId unknown, expired, already used, or of the wrong type. Start a new ceremony."
        }
        E::OriginMismatch => {
            "The page / app origin is not in `origins`. Add it to the config if legitimate."
        }
        E::CrossOriginNotAllowed | E::TopOriginMismatch => {
            "Ceremony ran in a cross-origin iframe that is not allowed."
        }
        E::RpIdMismatch => "Authenticator scoped the credential to another rpId.",
        E::UserPresenceRequired => "The authenticator did not confirm user presence.",
        E::UserVerificationRequired => "UV (PIN / biometric) was required but not performed.",
        E::InvalidFlags => "Inconsistent authenticator flags (BS without BE).",
        E::InvalidAuthenticatorData => {
            "authenticatorData is malformed or missing attested credential data."
        }
        E::UnsupportedAlgorithm => "Credential uses an algorithm not in supportedAlgorithms.",
        E::InvalidPublicKey => "COSE public key is malformed or inconsistent.",
        E::SignatureInvalid => "Signature does not verify – treat as an attack, do not sign in.",
        E::AttestationInvalid => "Attestation statement failed verification.",
        E::AttestationFormatUnsupported => {
            "Attestation format has no verifier. Request attestation \"none\"."
        }
        E::AttestationUntrusted => "Attestation does not chain to a configured trust anchor.",
        E::CredentialIdMismatch => "id / rawId / authenticatorData credential IDs disagree.",
        E::CredentialIdTooLong => "Credential ID exceeds 1023 bytes.",
        E::CredentialNotFound => {
            "Credential is not in the store, or was deleted. An unknown credential must be \
             registered first (a caller-supplied `credential` is accepted only when \
             allowCallerCredentials is enabled). A deleted ID is refused while it is on the \
             revocation list; register a new passkey instead."
        }
        E::EnrollmentNotAuthorized => {
            "Adding a passkey to this user.id is not allowed. If the user already has a passkey, \
             sign in with it first (webauthn_verify_authentication with a ceremonyId) and pass \
             the returned `enrollmentGrant` (single use, 5 minutes). If existingUserEnrollment \
             is \"deny\", or all of the user's passkeys were deleted (tombstoned), an operator \
             must act; do not retry."
        }
        E::UserHandleMismatch => {
            "Credential belongs to a different user, or a caller-supplied `credential` was sent \
             for a user who has stored credentials."
        }
        E::CounterRegression => "Signature counter went backwards – possible cloned authenticator.",
        E::StorageError => "Credential store file could not be read or written.",
        E::StoreLimitReached => {
            "A deletion was refused because the revocation list or the tombstone list is full; \
             entries are never evicted, so revocation cannot be silently undone. Nothing \
             changed. An operator must prune the list (library-only clear_revocation / \
             clear_tombstone). Also reported at startup when a credentials file exceeds the \
             limits. Do not retry."
        }
    }
}

const GUIDE: &str = "# Driving WebAuthn with webauthn-mcp\n\n\
## Register a passkey\n\
1. `webauthn_generate_registration_options` with `{ user: { name } }` (pass `user.id` for existing accounts).\n\
   To add a passkey to a user who already has one, first sign them in with an existing passkey and pass the \
`enrollmentGrant` from `webauthn_verify_authentication` (single use, valid 5 minutes, bound to that user; a secret: never log or show it).\n\
2. Give `options` to the client: browser `navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })`, \
`@xkid1/webauthn/client` `startRegistration({ optionsJSON: options })`, or Android Credential Manager.\n\
3. `webauthn_verify_registration` with the client's JSON `response` and the `ceremonyId`. It adds a sign-in method \
to the account: confirm with the user first.\n\n\
## Sign in\n\
1. `webauthn_generate_authentication_options` (omit `userId` for passkey autofill).\n\
2. Client runs `navigator.credentials.get(...)`.\n\
3. `webauthn_verify_authentication` with `response` and `ceremonyId`.\n\n\
## Rules\n\
- ceremonyIds are single-use and expire after `timeoutMs`; a failed verification consumes them. \
`expectedChallenge` is refused unless the operator enables `allowExplicitChallenge` (off by default); use the `ceremonyId`.\n\
- Only a successful `webauthn_verify_*` result means the user is authenticated. `webauthn_inspect` never verifies.\n\
- The signed-in account is `userId` from `webauthn_verify_authentication` (the credential owner). If `userId` is absent the owner is unknown and nobody is identified. `userHandle` is an unverified client claim: never use it for identity, and never pass it as `expectedUserHandle`.\n\
- The server store is the authority. A caller-supplied `credential` is accepted only when the server enables `allowCallerCredentials` (off by default) and the ID is not stored, and never for a user who has stored credentials.\n\
- `webauthn_delete_credential` is permanent: a deleted ID cannot sign in on any path or be registered again while it is on the revocation list. \
Entries are never evicted: when the revocation or tombstone list is full, deletion is refused with `STORE_LIMIT_REACHED` (nothing changes) until an operator prunes it.\n\
- Deleting a user's last passkey tombstones the user: no new passkey can be registered for that `user.id` until an operator clears the tombstone. \
With `existingUserEnrollment: \"deny\"` passkeys can only be registered for new users.\n\
- `requireUserVerification` on the verify tools can only strengthen the server's configured requirement, never relax it.\n\
- An `enrollmentGrant` is issued only after a user-verified (PIN / biometric) sign-in with no counter warning; otherwise add passkeys only to new users.\n\
- Security events (registrations, deletions, tombstones, enrollment grants and refusals, store limits) are logged to the server's stderr as sanitized key=value lines (fingerprints only, never secrets).\n\
- Never fabricate or edit credential responses.\n";

/// `Some(contents)` for a known URI.
pub fn read(rp: &RelyingParty, uri: &str) -> Option<Value> {
    let (mime, text) = match uri {
        CONFIG_URI => (
            "application/json",
            serde_json::to_string_pretty(&tools::config_view(rp).ok()?).ok()?,
        ),
        ERROR_CODES_URI => {
            let mut md = String::from("# Error codes\n\n| Code | Meaning |\n| --- | --- |\n");
            for code in ErrorCode::ALL {
                let _ = writeln!(md, "| `{}` | {} |", code.as_str(), explain(code));
            }
            ("text/markdown", md)
        }
        GUIDE_URI => ("text/markdown", GUIDE.to_owned()),
        _ => return None,
    };
    Some(json!({ "contents": [{ "uri": uri, "mimeType": mime, "text": text }] }))
}
