//! MCP tool catalogue and handlers. Every argument is untrusted model output:
//! it is deserialised into strict types (`deny_unknown_fields`) before use.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::apps::android::{
    MAX_FINGERPRINTS, MAX_PACKAGE_NAME_LEN, android_origin_from_fingerprint, build_asset_link,
    fingerprint_from_android_origin,
};
use crate::apps::server_side::inspect::{
    inspect_attestation_object, inspect_authenticator_data, inspect_client_data,
};
use crate::apps::server_side::response::{MAX_DESCRIPTORS, sanitize_transports};
use crate::apps::server_side::{
    ChallengeSource, ENROLLMENT_GRANT_BYTES, MAX_DISPLAY_NAME_CHARS, MAX_EXPLICIT_CHALLENGE_BYTES,
    MAX_REVOKED, MAX_TIMEOUT_MS, MAX_TOMBSTONED_USERS, MAX_USER_NAME_CHARS,
    MIN_EXPLICIT_CHALLENGE_BYTES, MIN_TIMEOUT_MS, RelyingParty,
};
use crate::libs::authenticator_data::MAX_CREDENTIAL_ID_LENGTH;
use crate::libs::cose::MAX_COSE_KEY_BYTES;
use crate::types::map_only::map_only_struct;
use crate::types::{
    AuthenticationOptionsInput, AuthenticationResponseJson, CredentialDescriptorInput, ErrorCode,
    PublicKeyCredentialHint, RegistrationOptionsInput, RegistrationResponseJson, StoredCredential,
    UserVerificationRequirement,
};
use crate::utils::base64url::max_encoded_len;
use crate::utils::{
    MAX_USER_HANDLE_BYTES, Result, WebAuthnError, base64url, validate_base64url_bytes,
    validate_user_handle,
};

// --- webauthn_inspect input limits (decoded bytes unless noted) ---------------------------
// Checked on the encoded length before anything is decoded, and advertised as the schema's
// `maxLength`, so the two cannot drift. Each is well above what a real authenticator sends.

/// `clientDataJSON` (the same cap the client-data parser applies).
const MAX_INSPECT_CLIENT_DATA_BYTES: usize = 16 * 1024;
/// `authenticatorData`: 37 fixed bytes + attested credential data (18 + a 1023-byte ID + a
/// COSE key of up to 2048 bytes) is about 3.1 KB; the rest is room for extensions.
const MAX_INSPECT_AUTHENTICATOR_DATA_BYTES: usize = 8 * 1024;
/// `attestationObject`: authenticatorData plus an attestation statement with its x5c chain.
const MAX_INSPECT_ATTESTATION_OBJECT_BYTES: usize = 64 * 1024;
/// `signature`: an RSA-8192 signature (the largest the verifier accepts) is 1024 bytes.
const MAX_INSPECT_SIGNATURE_BYTES: usize = 1024;
/// `response.publicKey` (SubjectPublicKeyInfo DER): an RSA-8192 key is about 1.1 KB.
const MAX_INSPECT_PUBLIC_KEY_BYTES: usize = 2048;
/// Short text fields (`type`, `authenticatorAttachment`, each `transports` entry), in characters.
const MAX_INSPECT_LABEL_CHARS: usize = 32;
/// `response.transports` entries.
const MAX_INSPECT_TRANSPORTS: usize = 16;

/// Most `apps` entries accepted by `webauthn_build_asset_links`.
const MAX_ASSET_LINK_APPS: usize = 32;

/// Cap on the serde detail copied into an `INVALID_INPUT` message.
const MAX_ERROR_DETAIL_CHARS: usize = 200;

const INSPECT_ONE_FIELD: &str = "Provide exactly one of registrationResponse, \
    authenticationResponse, attestationObject, authenticatorData or clientDataJSON";

const ANDROID_ONE_FIELD: &str = "Provide exactly one of fingerprint or origin";

/// Result of a tool call: structured JSON, or a tool-level error the model can read and correct.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolOutcome {
    Ok(Value),
    Err(WebAuthnError),
}

struct ToolDef {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    schema: fn() -> Value,
}

fn b64(description: &str) -> Value {
    json!({ "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": description })
}

/// [`b64`] whose `maxLength` is the longest encoding of `max_bytes` decoded bytes.
fn b64_max(description: &str, max_bytes: usize) -> Value {
    merge(
        b64(description),
        json!({ "maxLength": max_encoded_len(max_bytes) }),
    )
}

fn credential_id(description: &str) -> Value {
    b64_max(description, MAX_CREDENTIAL_ID_LENGTH)
}

fn user_handle(description: &str) -> Value {
    b64_max(description, MAX_USER_HANDLE_BYTES)
}

fn timeout_ms() -> Value {
    json!({ "type": "integer", "minimum": MIN_TIMEOUT_MS, "maximum": MAX_TIMEOUT_MS })
}

fn descriptor_list() -> Value {
    json!({
        "type": "array",
        "maxItems": MAX_DESCRIPTORS,
        "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["id"],
            "properties": {
                "id": credential_id(&format!("Credential ID (1..={MAX_CREDENTIAL_ID_LENGTH} bytes)")),
                "transports": { "type": "array", "items": { "type": "string" } }
            }
        }
    })
}

fn hints() -> Value {
    json!({ "type": "array", "items": { "enum": ["security-key", "client-device", "hybrid"] } })
}

fn uv() -> Value {
    json!({ "enum": ["required", "preferred", "discouraged"] })
}

/// `expectedChallenge`: unpadded base64url of `n` bytes is exactly `max_encoded_len(n)`
/// characters, so the same helper gives both the shortest and the longest accepted encoding.
fn explicit_challenge() -> Value {
    merge(
        b64(&format!(
            "Disabled unless the operator sets allowExplicitChallenge (off by default: refused \
             with INVALID_INPUT); use ceremonyId. When enabled, the challenge you generated and \
             stored yourself ({MIN_EXPLICIT_CHALLENGE_BYTES}..={MAX_EXPLICIT_CHALLENGE_BYTES} \
             bytes); single use and expiry are then your responsibility."
        )),
        json!({
            "minLength": max_encoded_len(MIN_EXPLICIT_CHALLENGE_BYTES),
            "maxLength": max_encoded_len(MAX_EXPLICIT_CHALLENGE_BYTES)
        }),
    )
}

/// `enrollmentGrant`: always exactly [`ENROLLMENT_GRANT_BYTES`] bytes.
fn enrollment_grant() -> Value {
    merge(
        b64_max(
            "Required to add a passkey to a user.id that already has one; not needed for a new \
             user. Obtained from a successful webauthn_verify_authentication for that same user. \
             Single use and valid for 5 minutes. Treat it as a secret: never log it or show it \
             to the end user.",
            ENROLLMENT_GRANT_BYTES,
        ),
        json!({ "minLength": max_encoded_len(ENROLLMENT_GRANT_BYTES) }),
    )
}

/// `requireUserVerification` of both verify tools: a per-call floor on top of the config.
fn require_user_verification() -> Value {
    json!({
        "type": "boolean",
        "description": "Require the UV flag (PIN / biometric) for this call. Can only strengthen the server's configured requirement (requireUserVerification in webauthn_get_config), never relax it: false or omitted keeps the configured requirement."
    })
}

fn bounded_string(max_chars: usize) -> Value {
    json!({ "type": "string", "maxLength": max_chars })
}

/// `webauthn_inspect`'s response objects: the length caps of [`check_inspect_response`].
/// `fields` are the base64url members of `response` besides `clientDataJSON`.
fn inspect_response_schema(fields: &[(&str, usize)], with_transports: bool) -> Value {
    let mut response = serde_json::Map::new();
    response.insert(
        "clientDataJSON".into(),
        bounded_string(max_encoded_len(MAX_INSPECT_CLIENT_DATA_BYTES)),
    );
    for (name, max_bytes) in fields {
        response.insert((*name).into(), bounded_string(max_encoded_len(*max_bytes)));
    }
    if with_transports {
        response.insert(
            "transports".into(),
            json!({ "type": "array", "maxItems": MAX_INSPECT_TRANSPORTS, "items": bounded_string(MAX_INSPECT_LABEL_CHARS) }),
        );
    }
    let id = bounded_string(max_encoded_len(MAX_CREDENTIAL_ID_LENGTH));
    json!({
        "type": "object",
        "description": "PublicKeyCredential.toJSON() output, decoded without verification.",
        "properties": {
            "id": id,
            "rawId": id,
            "type": bounded_string(MAX_INSPECT_LABEL_CHARS),
            "authenticatorAttachment": bounded_string(MAX_INSPECT_LABEL_CHARS),
            "response": { "type": "object", "properties": response }
        }
    })
}

fn ceremony_props() -> Value {
    json!({
        "ceremonyId": { "type": "string", "description": "Handle returned by the matching generate_* tool (single use)." },
        "expectedChallenge": explicit_challenge()
    })
}

fn credential_response(kind: &str) -> Value {
    json!({ "type": "object", "description": format!("The {kind} JSON exactly as returned by the browser / authenticator (PublicKeyCredential.toJSON()).") })
}

fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(a), Value::Object(b)) = (base.as_object_mut(), extra) {
        a.extend(b);
    }
    base
}

const TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "webauthn_generate_registration_options",
        title: "Start passkey registration",
        description: "Create PublicKeyCredentialCreationOptionsJSON for navigator.credentials.create() / Android Credential Manager. Returns `options` and a single-use `ceremonyId` to pass to webauthn_verify_registration. If `user.id` is omitted a random user handle is generated – persist it with the account. A new user needs nothing else. For a user.id that already has a passkey, pass `enrollmentGrant` from a successful webauthn_verify_authentication of that user; without it, or when the operator set existingUserEnrollment to \"deny\", or when all of the user's passkeys were deleted (tombstoned until an operator clears it), the call is refused with ENROLLMENT_NOT_AUTHORIZED.",
        read_only: false,
        destructive: false,
        idempotent: false,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["user"],
                "properties": {
                    "user": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name"],
                        "properties": {
                            "id": user_handle(&format!("Opaque user handle (1..={MAX_USER_HANDLE_BYTES} bytes). Never an email or other PII.")),
                            "name": { "type": "string", "minLength": 1, "maxLength": MAX_USER_NAME_CHARS, "description": "Account name shown to the user (e.g. email)." },
                            "displayName": { "type": "string", "maxLength": MAX_DISPLAY_NAME_CHARS, "description": "Human-friendly name shown to the user." }
                        }
                    },
                    "enrollmentGrant": enrollment_grant(),
                    "excludeCredentials": descriptor_list(),
                    "authenticatorSelection": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "authenticatorAttachment": { "enum": ["platform", "cross-platform"] },
                            "residentKey": { "enum": ["required", "preferred", "discouraged"] },
                            "requireResidentKey": { "type": "boolean" },
                            "userVerification": uv()
                        }
                    },
                    "attestation": { "enum": ["none", "indirect", "direct", "enterprise"] },
                    "hints": hints(),
                    "timeoutMs": timeout_ms(),
                    "extensions": { "type": "object" }
                }
            })
        },
    },
    ToolDef {
        name: "webauthn_verify_registration",
        title: "Verify passkey registration",
        description: "Verify a RegistrationResponseJSON (WebAuthn §7.1: challenge, origin, rpIdHash, flags, algorithm, attestation) and, by default, add it to the account as a new sign-in method: the host should confirm with the user before calling. On success returns the credential. With `ceremonyId` (and `store` not false) it is saved in the server store, owned by the ceremony's user (`userId`); an already-registered credential ID is rejected, and a deleted credential ID still on the revocation list is refused (INVALID_INPUT). The enrollment policy is checked again (ENROLLMENT_NOT_AUTHORIZED): adding to a user who has a passkey needs the ceremony to have been started with a valid enrollmentGrant, and is refused under existingUserEnrollment \"deny\" or for a tombstoned user. `expectedChallenge` is refused unless the operator enables allowExplicitChallenge; on that path nothing is stored and no `userId` is returned: record the owner yourself.",
        read_only: false,
        destructive: true,
        idempotent: false,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["response"],
                "properties": merge(ceremony_props(), json!({
                    "response": credential_response("registration response"),
                    "requireUserVerification": require_user_verification(),
                    "store": { "type": "boolean", "default": true, "description": "Save the credential in the server store for the ceremony's user. Ignored with expectedChallenge (never stored)." }
                }))
            })
        },
    },
    ToolDef {
        name: "webauthn_generate_authentication_options",
        title: "Start passkey sign-in",
        description: "Create PublicKeyCredentialRequestOptionsJSON for navigator.credentials.get(). Omit userId for discoverable-credential / passkey-autofill sign-in. Pass userId to restrict the ceremony to that user: verification then succeeds only for a credential whose owner is that user, and an empty allowCredentials is filled from their stored credentials. Returns `options` and a single-use `ceremonyId`.",
        read_only: false,
        destructive: false,
        idempotent: false,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "userId": user_handle(&format!("Restrict the ceremony to this user handle (1..={MAX_USER_HANDLE_BYTES} bytes).")),
                    "allowCredentials": descriptor_list(),
                    "userVerification": uv(),
                    "hints": hints(),
                    "timeoutMs": timeout_ms(),
                    "extensions": { "type": "object" }
                }
            })
        },
    },
    ToolDef {
        name: "webauthn_verify_authentication",
        title: "Verify passkey sign-in",
        description: "Verify an AuthenticationResponseJSON (WebAuthn §7.2: challenge, origin, rpIdHash, flags, signature, counter). The server store always wins: if response.id is stored, that record (key, counter, owner) is used and `credential` is ignored. A deleted credential ID is refused (CREDENTIAL_NOT_FOUND) while it is on the revocation list. `credential` is used only when the server has allowCallerCredentials enabled (off by default; see webauthn_get_config) and response.id is not in the server store; even then it is refused (USER_HANDLE_MISMATCH) if the declared owner or the ceremony's user has (or had) credentials in the server store. Output `userId` is the verified identity (the credential owner; absent when the owner is unknown). Output `userHandle` is an unverified client claim and must never be used for identity. If you keep your own store, persist `newCounter` and `backedUp`. After a user-verified (PIN / biometric) sign-in with a stored credential, a `ceremonyId` and no counter warning (and existingUserEnrollment \"grant\", the default), the output also has `enrollmentGrant` and `enrollmentGrantExpiresAtMs` (Unix ms, 5 minutes): a short-lived single-use secret whose only use is webauthn_generate_registration_options to add a passkey to this same user. Never log it or show it to the end user.",
        read_only: false,
        destructive: false,
        idempotent: false,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["response"],
                "properties": merge(ceremony_props(), json!({
                    "response": credential_response("authentication response"),
                    "credential": {
                        "type": "object",
                        "description": "Your own record for response.id. Used only when the server has allowCallerCredentials enabled (off by default: then it is refused with CREDENTIAL_NOT_FOUND) and response.id is not in the server store (a stored record always wins). Refused for a deleted credential ID, and when the declared owner or the ceremony's user has (or had) credentials in the server store. Pair it with expectedUserHandle to declare its owner.",
                        "additionalProperties": false,
                        "required": ["id", "publicKey", "counter"],
                        "properties": {
                            "id": credential_id(&format!("Credential ID (1..={MAX_CREDENTIAL_ID_LENGTH} bytes); must equal response.id.")),
                            "publicKey": b64_max(&format!("COSE public key from registration (1..={MAX_COSE_KEY_BYTES} bytes)."), MAX_COSE_KEY_BYTES),
                            "counter": { "type": "integer", "minimum": 0, "maximum": u32::MAX },
                            "transports": { "type": "array", "items": { "type": "string" } }
                        }
                    },
                    "expectedUserHandle": user_handle("The credential OWNER's user handle from your records — never copy response.userHandle. With `credential` it is the declared owner and becomes the returned userId; with a stored credential it must equal the stored owner. Required for a user-restricted ceremony when the credential comes from `credential` (response.id not in the server store)."),
                    "requireUserVerification": require_user_verification()
                }))
            })
        },
    },
    ToolDef {
        name: "webauthn_list_credentials",
        title: "List stored credentials",
        description: "List credentials in the server store, optionally filtered by owner user handle. Each record's `userId` is the owner recorded at registration.",
        read_only: true,
        destructive: false,
        idempotent: true,
        schema: || {
            let user_id = user_handle(&format!(
                "Owner user handle filter (1..={MAX_USER_HANDLE_BYTES} bytes)."
            ));
            json!({ "type": "object", "additionalProperties": false, "properties": { "userId": user_id } })
        },
    },
    ToolDef {
        name: "webauthn_delete_credential",
        title: "Delete a stored credential",
        description: "Permanently delete a credential from the server store and revoke its ID (e.g. the user removed a passkey). Irreversible: the ID can no longer sign in on any path (stored or caller-supplied `credential`) and cannot be registered again while it is on the revocation list. Entries are never evicted: when the revocation list (or, for a user's last credential, the tombstone list) is full, the deletion is refused with STORE_LIMIT_REACHED and nothing changes; an operator must prune the list, do not retry. Deleting a user's last credential also tombstones the user: no new passkey can be registered for that user.id until an operator clears the tombstone. An ID that is not stored changes nothing (`deleted: false`). Also remove it from any store of your own.",
        read_only: false,
        destructive: true,
        idempotent: true,
        schema: || {
            let id = credential_id(&format!(
                "Credential ID (1..={MAX_CREDENTIAL_ID_LENGTH} bytes)."
            ));
            json!({ "type": "object", "additionalProperties": false, "required": ["credentialId"], "properties": { "credentialId": id } })
        },
    },
    ToolDef {
        name: "webauthn_inspect",
        title: "Decode WebAuthn data (no verification)",
        description: "Decode exactly one registration/authentication response, attestationObject, authenticatorData or clientDataJSON into readable JSON for debugging. Performs NO security verification – never use it, or any userHandle it shows, to decide whether or as whom to sign someone in.",
        read_only: true,
        destructive: false,
        idempotent: true,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "minProperties": 1,
                "maxProperties": 1,
                "properties": {
                    "registrationResponse": inspect_response_schema(&[
                        ("attestationObject", MAX_INSPECT_ATTESTATION_OBJECT_BYTES),
                        ("authenticatorData", MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
                        ("publicKey", MAX_INSPECT_PUBLIC_KEY_BYTES),
                    ], true),
                    "authenticationResponse": inspect_response_schema(&[
                        ("authenticatorData", MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
                        ("signature", MAX_INSPECT_SIGNATURE_BYTES),
                        ("userHandle", MAX_USER_HANDLE_BYTES),
                    ], false),
                    "attestationObject": b64_max(&format!("base64url attestationObject (up to {MAX_INSPECT_ATTESTATION_OBJECT_BYTES} bytes)"), MAX_INSPECT_ATTESTATION_OBJECT_BYTES),
                    "authenticatorData": b64_max(&format!("base64url authenticatorData (up to {MAX_INSPECT_AUTHENTICATOR_DATA_BYTES} bytes)"), MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
                    "clientDataJSON": b64_max(&format!("base64url clientDataJSON (up to {MAX_INSPECT_CLIENT_DATA_BYTES} bytes)"), MAX_INSPECT_CLIENT_DATA_BYTES)
                }
            })
        },
    },
    ToolDef {
        name: "webauthn_android_origin",
        title: "Android origin ⇄ certificate fingerprint",
        description: "Convert an APK signing-certificate SHA-256 fingerprint (AB:CD:…) to the android:apk-key-hash origin that must be added to `origins`, or the reverse.",
        read_only: true,
        destructive: false,
        idempotent: true,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "minProperties": 1,
                "maxProperties": 1,
                "properties": {
                    "fingerprint": { "type": "string", "description": "SHA-256 fingerprint, hex with optional colons" },
                    "origin": { "type": "string", "description": "android:apk-key-hash:… origin" }
                }
            })
        },
    },
    ToolDef {
        name: "webauthn_build_asset_links",
        title: "Build assetlinks.json",
        description: "Generate the Digital Asset Links document to serve at https://<rpId>/.well-known/assetlinks.json so Android apps can use passkeys for this rpId.",
        read_only: true,
        destructive: false,
        idempotent: true,
        schema: || {
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["apps"],
                "properties": {
                    "apps": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_ASSET_LINK_APPS,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["packageName", "sha256CertFingerprints"],
                            "properties": {
                                "packageName": { "type": "string", "maxLength": MAX_PACKAGE_NAME_LEN, "description": "Android application ID (e.g. com.example.app)." },
                                "sha256CertFingerprints": { "type": "array", "minItems": 1, "maxItems": MAX_FINGERPRINTS, "items": { "type": "string" }, "description": "SHA-256 signing-certificate fingerprints, hex with optional colons." },
                                "includeLoginCredentials": { "type": "boolean", "default": true }
                            }
                        }
                    }
                }
            })
        },
    },
    ToolDef {
        name: "webauthn_get_config",
        title: "Show relying-party configuration",
        description: "Return the active relying-party configuration (rpId, origins, policies such as allowCallerCredentials, existingUserEnrollment and allowExplicitChallenge) plus store limits: `revokedCredentials` / `maxRevokedCredentials` (deleted credential IDs on the revocation list and its capacity) and `tombstonedUsers` / `maxTombstonedUsers`. When either list is full, deletions fail with STORE_LIMIT_REACHED until an operator prunes it. Contains no secrets.",
        read_only: true,
        destructive: false,
        idempotent: true,
        schema: || json!({ "type": "object", "additionalProperties": false, "properties": {} }),
    },
];

/// The `tools` array for `tools/list`, in deterministic order.
pub fn list() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "title": t.title,
                "description": t.description,
                "inputSchema": merge(json!({ "$schema": "https://json-schema.org/draft/2020-12/schema" }), (t.schema)()),
                "annotations": {
                    "title": t.title,
                    "readOnlyHint": t.read_only,
                    "destructiveHint": t.destructive,
                    "idempotentHint": t.idempotent,
                    "openWorldHint": false
                }
            })
        })
        .collect()
}

pub fn exists(name: &str) -> bool {
    TOOLS.iter().any(|t| t.name == name)
}

// ---------------------------------------------------------------------------
// Argument types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifyRegistrationArgs {
    response: RegistrationResponseJson,
    ceremony_id: Option<String>,
    expected_challenge: Option<String>,
    require_user_verification: Option<bool>,
    store: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthenticationOptionsArgs {
    user_id: Option<String>,
    #[serde(default)]
    allow_credentials: Vec<CredentialDescriptorInput>,
    user_verification: Option<UserVerificationRequirement>,
    hints: Option<Vec<PublicKeyCredentialHint>>,
    timeout_ms: Option<u64>,
    extensions: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifyAuthenticationArgs {
    response: AuthenticationResponseJson,
    ceremony_id: Option<String>,
    expected_challenge: Option<String>,
    credential: Option<StoredCredentialArg>,
    expected_user_handle: Option<String>,
    require_user_verification: Option<bool>,
}

map_only_struct! {
    /// `credential` of `webauthn_verify_authentication`. Deserialises from a JSON object only
    /// (unknown keys rejected); see [`crate::types::map_only`].
    #[derive(Debug)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct StoredCredentialArg {
        id: String,
        public_key: String,
        counter: u32,
        #[serde(default)]
        transports: Vec<String>,
    }
}

impl StoredCredentialArg {
    /// Enforce the schema's base64url `pattern` and length caps at the tool boundary, so the
    /// argument is rejected as `INVALID_INPUT` whatever the relying party's policy decides.
    fn into_stored(self) -> Result<StoredCredential> {
        validate_base64url_bytes("credential.id", &self.id, MAX_CREDENTIAL_ID_LENGTH)?;
        validate_base64url_bytes("credential.publicKey", &self.public_key, MAX_COSE_KEY_BYTES)?;
        Ok(StoredCredential {
            id: self.id,
            public_key: self.public_key,
            counter: self.counter,
            transports: sanitize_transports(&self.transports),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UserFilterArgs {
    user_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteArgs {
    credential_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectArgs {
    registration_response: Option<RegistrationResponseJson>,
    authentication_response: Option<AuthenticationResponseJson>,
    attestation_object: Option<String>,
    authenticator_data: Option<String>,
    #[serde(rename = "clientDataJSON")]
    client_data_json: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AndroidOriginArgs {
    fingerprint: Option<String>,
    origin: Option<String>,
}

map_only_struct! {
    /// One `apps` entry of `webauthn_build_asset_links`. Deserialises from a JSON object only
    /// (unknown keys rejected); see [`crate::types::map_only`].
    #[derive(Debug)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct AssetLinksApp {
        package_name: String,
        sha256_cert_fingerprints: Vec<String>,
        include_login_credentials: Option<bool>,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetLinksArgs {
    apps: Vec<AssetLinksApp>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

fn invalid(message: impl Into<String>) -> WebAuthnError {
    WebAuthnError::new(ErrorCode::InvalidInput, message)
}

/// Deserialize tool arguments (always a JSON object) into a strict type. The error keeps
/// serde's expected-type / field-name detail but never echoes a client-supplied value.
fn parse<T: DeserializeOwned>(args: Value) -> Result<T> {
    if !args.is_object() {
        return Err(invalid("Invalid arguments: expected a JSON object"));
    }
    serde_json::from_value(args).map_err(|e| {
        let detail = cap_chars(
            &redact_serde_message(&e.to_string()),
            MAX_ERROR_DETAIL_CHARS,
        );
        invalid(format!("Invalid arguments: {detail}"))
    })
}

/// Rewrite a serde error so it carries only static text: the kind of the offending value,
/// what was expected, and field names from our own types. String values, unknown keys and
/// unknown enum variants are client-controlled and dropped. Unrecognised shapes fall back to
/// a generic message rather than risk echoing input.
fn redact_serde_message(message: &str) -> String {
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let kind = unexpected_kind(rest);
            return match expected_tail(rest).filter(|tail| is_plain_text(tail)) {
                Some(expected) => format!("{prefix}{kind}, expected {expected}"),
                None => format!("{prefix}{kind}"),
            };
        }
    }
    for prefix in ["unknown field", "unknown variant"] {
        if message.starts_with(prefix) {
            // Checked first: the client-chosen name sits before this static suffix.
            if message.ends_with(", there are no fields") {
                return format!("{prefix}, there are no fields");
            }
            // Only a serde-shaped name list is kept: with `flatten` / empty enums serde adds
            // no tail, and the client-chosen name could then fake one.
            return match expected_tail(message).filter(|tail| is_name_list(tail)) {
                Some(expected) => format!("{prefix}, expected {expected}"),
                None => prefix.to_owned(),
            };
        }
    }
    // Field names here come from our own types; lengths are plain numbers.
    if ["missing field `", "duplicate field `", "invalid length "]
        .iter()
        .any(|p| message.starts_with(p))
    {
        return message.to_owned();
    }
    "does not match the input schema".to_owned()
}

/// serde's `expected …` text is static and always last, so the final separator is the real
/// one even if a client value contains `, expected ` itself.
fn expected_tail(message: &str) -> Option<&str> {
    message.rsplit_once(", expected ").map(|(_, tail)| tail)
}

/// Characters serde's static expectation texts use (`a JSON object`, `u32`, `` `a`, `b-c` ``).
fn is_plain_text(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '`' | ','))
}

/// serde's field / variant lists: `` `a` ``, `` `a` or `b` ``, `` one of `a`, `b`, `c` ``.
fn is_name_list(tail: &str) -> bool {
    let list = tail.strip_prefix("one of ").unwrap_or(tail);
    is_plain_text(list) && list.starts_with('`') && list.ends_with('`')
}

/// The value kind from serde's `Unexpected` text (`string "…"`, `integer `5``, `sequence`),
/// cut before any quoted value. Anything that is not a short plain word phrase becomes `value`.
fn unexpected_kind(rest: &str) -> &str {
    let head = rest
        .split(['"', '`', ','])
        .next()
        .unwrap_or_default()
        .trim();
    let is_plain = !head.is_empty()
        && head.len() <= 32
        && head.chars().all(|c| c.is_ascii_alphabetic() || c == ' ');
    if is_plain { head } else { "value" }
}

fn cap_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut capped: String = text.chars().take(max.saturating_sub(1)).collect();
    capped.push('…');
    capped
}

/// Strict base64url (RFC 4648 §5, unpadded, canonical). The value is never echoed.
fn require_base64url(field: &str, value: &str) -> Result<()> {
    if base64url::is_base64url(value) {
        Ok(())
    } else {
        Err(invalid(format!("{field} must be non-empty base64url")))
    }
}

/// Enforce the `enrollmentGrant` schema (base64url of exactly [`ENROLLMENT_GRANT_BYTES`]
/// bytes) as `INVALID_INPUT`. Only a well-formed grant reaches the relying party, which
/// decides whether it is valid (`ENROLLMENT_NOT_AUTHORIZED` otherwise). The value is never
/// echoed.
fn require_enrollment_grant_shape(grant: &str) -> Result<()> {
    let exact = validate_base64url_bytes("enrollmentGrant", grant, ENROLLMENT_GRANT_BYTES)
        .is_ok_and(|bytes| bytes.len() == ENROLLMENT_GRANT_BYTES);
    if exact {
        Ok(())
    } else {
        Err(invalid(format!(
            "enrollmentGrant must be base64url encoding exactly {ENROLLMENT_GRANT_BYTES} bytes \
             ({} characters)",
            max_encoded_len(ENROLLMENT_GRANT_BYTES)
        )))
    }
}

/// Enforce a schema's `minProperties: 1, maxProperties: 1`: exactly one key, even if null.
fn require_single_field(args: &Value, message: &str) -> Result<()> {
    match args.as_object() {
        Some(object) if object.len() == 1 => Ok(()),
        _ => Err(invalid(message)),
    }
}

fn source<'a>(
    ceremony_id: Option<&'a str>,
    expected: Option<&'a str>,
) -> Result<ChallengeSource<'a>> {
    match (ceremony_id, expected) {
        (Some(id), None) => Ok(ChallengeSource::Ceremony(id)),
        (None, Some(challenge)) => {
            require_base64url("expectedChallenge", challenge)?;
            Ok(ChallengeSource::Explicit(challenge))
        }
        _ => Err(invalid(
            "Provide exactly one of ceremonyId or expectedChallenge",
        )),
    }
}

/// Serialize a tool result. Unreachable in practice: every result type is plain data with
/// string map keys and no fallible `Serialize` impl. The message is static so that, should it
/// ever fire, no serialized value is echoed.
fn to_value<T: serde::Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| {
        WebAuthnError::new(
            ErrorCode::InvalidInput,
            "Internal error: the result could not be serialized",
        )
    })
}

/// Execute a tool. `name` must satisfy [`exists`].
pub fn call(rp: &mut RelyingParty, name: &str, args: Value) -> ToolOutcome {
    match dispatch(rp, name, args) {
        Ok(v) => ToolOutcome::Ok(v),
        Err(e) => ToolOutcome::Err(e),
    }
}

fn dispatch(rp: &mut RelyingParty, name: &str, args: Value) -> Result<Value> {
    match name {
        "webauthn_generate_registration_options" => {
            let input: RegistrationOptionsInput = parse(args)?;
            if let Some(grant) = &input.enrollment_grant {
                require_enrollment_grant_shape(grant)?;
            }
            to_value(&rp.start_registration(input)?)
        }
        "webauthn_verify_registration" => {
            let a: VerifyRegistrationArgs = parse(args)?;
            let src = source(a.ceremony_id.as_deref(), a.expected_challenge.as_deref())?;
            to_value(&rp.finish_registration(
                src,
                &a.response,
                a.require_user_verification,
                a.store.unwrap_or(true),
            )?)
        }
        "webauthn_generate_authentication_options" => {
            let a: AuthenticationOptionsArgs = parse(args)?;
            let input = AuthenticationOptionsInput {
                allow_credentials: a.allow_credentials,
                user_verification: a.user_verification,
                hints: a.hints,
                timeout_ms: a.timeout_ms,
                extensions: a.extensions,
            };
            to_value(&rp.start_authentication(input, a.user_id)?)
        }
        "webauthn_verify_authentication" => {
            let a: VerifyAuthenticationArgs = parse(args)?;
            let src = source(a.ceremony_id.as_deref(), a.expected_challenge.as_deref())?;
            let credential = a
                .credential
                .map(StoredCredentialArg::into_stored)
                .transpose()?;
            to_value(&rp.finish_authentication(
                src,
                &a.response,
                credential,
                a.expected_user_handle,
                a.require_user_verification,
            )?)
        }
        "webauthn_list_credentials" => {
            let a: UserFilterArgs = parse(args)?;
            if let Some(user_id) = &a.user_id {
                validate_user_handle("userId", user_id)?;
            }
            let records = rp.credentials().list(a.user_id.as_deref());
            Ok(
                json!({ "count": records.len(), "persistent": rp.credentials().is_persistent(), "credentials": records }),
            )
        }
        "webauthn_delete_credential" => {
            let a: DeleteArgs = parse(args)?;
            validate_base64url_bytes("credentialId", &a.credential_id, MAX_CREDENTIAL_ID_LENGTH)?;
            let deleted = rp.credentials_mut().delete(&a.credential_id)?;
            Ok(json!({ "deleted": deleted, "credentialId": a.credential_id }))
        }
        "webauthn_inspect" => {
            require_single_field(&args, INSPECT_ONE_FIELD)?;
            inspect(parse(args)?)
        }
        "webauthn_android_origin" => {
            require_single_field(&args, ANDROID_ONE_FIELD)?;
            android_origin(parse(args)?)
        }
        "webauthn_build_asset_links" => asset_links(rp, &parse(args)?),
        "webauthn_get_config" => {
            let _: EmptyArgs = parse(args)?;
            config_view(rp)
        }
        _ => Err(WebAuthnError::new(
            ErrorCode::InvalidInput,
            format!("Unknown tool {name}"),
        )),
    }
}

fn android_origin(a: AndroidOriginArgs) -> Result<Value> {
    let origin = match (a.fingerprint, a.origin) {
        (Some(fp), None) => android_origin_from_fingerprint(&fp)?,
        (None, Some(origin)) => origin,
        _ => return Err(invalid(ANDROID_ONE_FIELD)),
    };
    let fingerprint = fingerprint_from_android_origin(&origin)?;
    Ok(json!({ "origin": origin, "fingerprint": fingerprint }))
}

/// The configuration summary plus `revokedCredentials` (the revocation list's length). Shared
/// by `webauthn_get_config` and the `webauthn://config` resource.
pub(super) fn config_view(rp: &RelyingParty) -> Result<Value> {
    let mut view = to_value(&rp.config().summary())?;
    if let Some(object) = view.as_object_mut() {
        let store = rp.credentials();
        object.insert("revokedCredentials".into(), json!(store.revoked_count()));
        object.insert("maxRevokedCredentials".into(), json!(MAX_REVOKED));
        object.insert("tombstonedUsers".into(), json!(store.tombstoned_count()));
        object.insert("maxTombstonedUsers".into(), json!(MAX_TOMBSTONED_USERS));
    }
    Ok(view)
}

fn asset_links(rp: &RelyingParty, a: &AssetLinksArgs) -> Result<Value> {
    if a.apps.is_empty() || a.apps.len() > MAX_ASSET_LINK_APPS {
        return Err(invalid(format!(
            "apps must contain 1..={MAX_ASSET_LINK_APPS} entries"
        )));
    }
    let statements = a
        .apps
        .iter()
        .map(|app| {
            build_asset_link(
                &app.package_name,
                &app.sha256_cert_fingerprints,
                app.include_login_credentials.unwrap_or(true),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "path": "/.well-known/assetlinks.json",
        "url": format!("https://{}/.well-known/assetlinks.json", rp.config().rp_id),
        "contentType": "application/json",
        "assetlinks": statements
    }))
}

/// Reject a base64url field whose encoding is longer than `max_bytes` can need, before it
/// is decoded. The value is never echoed.
fn check_encoded_len(field: &str, value: &str, max_bytes: usize) -> Result<()> {
    if value.len() > max_encoded_len(max_bytes) {
        return Err(invalid(format!("{field} exceeds {max_bytes} bytes")));
    }
    Ok(())
}

fn check_label(field: &str, value: Option<&str>) -> Result<()> {
    match value {
        Some(text) if text.chars().count() > MAX_INSPECT_LABEL_CHARS => Err(invalid(format!(
            "{field} exceeds {MAX_INSPECT_LABEL_CHARS} characters"
        ))),
        _ => Ok(()),
    }
}

/// The checks every `webauthn_inspect` response object shares (`prefix` names the argument).
fn check_inspect_common(
    prefix: &str,
    id: &str,
    raw_id: &str,
    kind: &str,
    attachment: Option<&str>,
    client_data: &str,
) -> Result<()> {
    check_encoded_len(&format!("{prefix}.id"), id, MAX_CREDENTIAL_ID_LENGTH)?;
    check_encoded_len(&format!("{prefix}.rawId"), raw_id, MAX_CREDENTIAL_ID_LENGTH)?;
    check_label(&format!("{prefix}.type"), Some(kind))?;
    check_label(&format!("{prefix}.authenticatorAttachment"), attachment)?;
    check_encoded_len(
        &format!("{prefix}.response.clientDataJSON"),
        client_data,
        MAX_INSPECT_CLIENT_DATA_BYTES,
    )
}

fn check_inspect_registration(r: &RegistrationResponseJson) -> Result<()> {
    check_inspect_common(
        "registrationResponse",
        &r.id,
        &r.raw_id,
        &r.kind,
        r.authenticator_attachment.as_deref(),
        &r.response.client_data_json,
    )?;
    check_encoded_len(
        "registrationResponse.response.attestationObject",
        &r.response.attestation_object,
        MAX_INSPECT_ATTESTATION_OBJECT_BYTES,
    )?;
    if let Some(data) = &r.response.authenticator_data {
        check_encoded_len(
            "registrationResponse.response.authenticatorData",
            data,
            MAX_INSPECT_AUTHENTICATOR_DATA_BYTES,
        )?;
    }
    if let Some(key) = &r.response.public_key {
        check_encoded_len(
            "registrationResponse.response.publicKey",
            key,
            MAX_INSPECT_PUBLIC_KEY_BYTES,
        )?;
    }
    let transports = r.response.transports.as_deref().unwrap_or_default();
    if transports.len() > MAX_INSPECT_TRANSPORTS {
        return Err(invalid(format!(
            "registrationResponse.response.transports exceeds {MAX_INSPECT_TRANSPORTS} entries"
        )));
    }
    for transport in transports {
        check_label(
            "registrationResponse.response.transports[]",
            Some(transport),
        )?;
    }
    Ok(())
}

fn check_inspect_authentication(r: &AuthenticationResponseJson) -> Result<()> {
    check_inspect_common(
        "authenticationResponse",
        &r.id,
        &r.raw_id,
        &r.kind,
        r.authenticator_attachment.as_deref(),
        &r.response.client_data_json,
    )?;
    check_encoded_len(
        "authenticationResponse.response.authenticatorData",
        &r.response.authenticator_data,
        MAX_INSPECT_AUTHENTICATOR_DATA_BYTES,
    )?;
    check_encoded_len(
        "authenticationResponse.response.signature",
        &r.response.signature,
        MAX_INSPECT_SIGNATURE_BYTES,
    )?;
    if let Some(handle) = &r.response.user_handle {
        check_encoded_len(
            "authenticationResponse.response.userHandle",
            handle,
            MAX_USER_HANDLE_BYTES,
        )?;
    }
    Ok(())
}

fn inspect(a: InspectArgs) -> Result<Value> {
    if let Some(r) = a.registration_response {
        check_inspect_registration(&r)?;
        return Ok(json!({
            "kind": "registration",
            "id": r.id,
            "clientData": inspect_client_data(&r.response.client_data_json)?,
            "attestationObject": inspect_attestation_object(&r.response.attestation_object)?,
            "transports": r.response.transports,
            "authenticatorAttachment": r.authenticator_attachment,
            "clientExtensionResults": r.client_extension_results,
            "verified": false
        }));
    }
    if let Some(r) = a.authentication_response {
        check_inspect_authentication(&r)?;
        return Ok(json!({
            "kind": "authentication",
            "id": r.id,
            "clientData": inspect_client_data(&r.response.client_data_json)?,
            "authenticatorData": inspect_authenticator_data(&r.response.authenticator_data)?,
            "userHandle": r.response.user_handle,
            "signatureLength": base64url::decode(&r.response.signature)?.len(),
            "verified": false
        }));
    }
    if let Some(v) = a.attestation_object {
        check_encoded_len(
            "attestationObject",
            &v,
            MAX_INSPECT_ATTESTATION_OBJECT_BYTES,
        )?;
        return inspect_attestation_object(&v);
    }
    if let Some(v) = a.authenticator_data {
        check_encoded_len(
            "authenticatorData",
            &v,
            MAX_INSPECT_AUTHENTICATOR_DATA_BYTES,
        )?;
        return inspect_authenticator_data(&v);
    }
    if let Some(v) = a.client_data_json {
        check_encoded_len("clientDataJSON", &v, MAX_INSPECT_CLIENT_DATA_BYTES)?;
        return inspect_client_data(&v);
    }
    // The single key was null.
    Err(invalid(INSPECT_ONE_FIELD))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::apps::server_side::{ENROLLMENT_GRANT_TTL_MS, resolve};
    use crate::types::RelyingPartyConfig;

    const SECRET: &str = "ATTACKER_VALUE_7f3a";

    fn rp() -> RelyingParty {
        let config = resolve(RelyingPartyConfig {
            rp_id: Some("example.com".into()),
            rp_name: Some("Example".into()),
            origins: vec!["https://example.com".into()],
            ..RelyingPartyConfig::default()
        })
        .unwrap();
        RelyingParty::new(config).unwrap()
    }

    fn rejected(name: &str, args: Value) -> WebAuthnError {
        match call(&mut rp(), name, args) {
            ToolOutcome::Err(e) => e,
            ToolOutcome::Ok(v) => panic!("{name} accepted invalid input: {v}"),
        }
    }

    fn assert_invalid_input(name: &str, args: Value) -> String {
        let err = rejected(name, args);
        assert_eq!(err.code, ErrorCode::InvalidInput, "{name}: {}", err.message);
        assert!(
            !err.message.contains(SECRET),
            "{name} echoed input: {}",
            err.message
        );
        err.message
    }

    fn schema_of(name: &str) -> Value {
        list().into_iter().find(|t| t["name"] == name).unwrap()["inputSchema"].clone()
    }

    fn tool(name: &str) -> Value {
        list().into_iter().find(|t| t["name"] == name).unwrap()
    }

    fn assert_tokens(text: &str, tokens: &[&str]) {
        for token in tokens {
            assert!(text.contains(token), "missing `{token}` in: {text}");
        }
    }

    // --- descriptions and annotations -------------------------------------------------------

    #[test]
    fn verify_authentication_description_names_identity_and_caller_policy() {
        let tool = tool("webauthn_verify_authentication");
        assert_tokens(
            tool["description"].as_str().unwrap(),
            &[
                "store always wins",
                "`userId`",
                "verified identity",
                "`userHandle`",
                "unverified",
                "allowCallerCredentials",
                "deleted",
                "CREDENTIAL_NOT_FOUND",
                "USER_HANDLE_MISMATCH",
            ],
        );
        let properties = &tool["inputSchema"]["properties"];
        assert_tokens(
            properties["credential"]["description"].as_str().unwrap(),
            &["allowCallerCredentials", "deleted", "expectedUserHandle"],
        );
        let expected = properties["expectedUserHandle"]["description"]
            .as_str()
            .unwrap();
        assert_tokens(expected, &["OWNER", "never copy response.userHandle"]);
    }

    #[test]
    fn enrollment_grant_is_documented_as_a_short_lived_secret() {
        // Descriptions say "5 minutes": keep them in step with the constant.
        assert_eq!(ENROLLMENT_GRANT_TTL_MS, 5 * 60 * 1000);
        let generate = tool("webauthn_generate_registration_options");
        assert_tokens(
            generate["description"].as_str().unwrap(),
            &[
                "enrollmentGrant",
                "ENROLLMENT_NOT_AUTHORIZED",
                "deny",
                "tombstoned",
            ],
        );
        assert_tokens(
            generate["inputSchema"]["properties"]["enrollmentGrant"]["description"]
                .as_str()
                .unwrap(),
            &[
                "already has one",
                "webauthn_verify_authentication",
                "Single use",
                "5 minutes",
                "secret",
                "never log",
            ],
        );
        assert_tokens(
            tool("webauthn_verify_authentication")["description"]
                .as_str()
                .unwrap(),
            &[
                "`enrollmentGrant`",
                "`enrollmentGrantExpiresAtMs`",
                "5 minutes",
                "secret",
                "same user",
                "Never log",
            ],
        );
    }

    #[test]
    fn verify_registration_description_names_side_effect_and_refusals() {
        assert_tokens(
            tool("webauthn_verify_registration")["description"]
                .as_str()
                .unwrap(),
            &[
                "sign-in method",
                "confirm with the user",
                "deleted credential ID",
                "INVALID_INPUT",
                "ENROLLMENT_NOT_AUTHORIZED",
                "allowExplicitChallenge",
            ],
        );
        for name in [
            "webauthn_verify_registration",
            "webauthn_verify_authentication",
        ] {
            let schema = schema_of(name);
            assert_tokens(
                schema["properties"]["expectedChallenge"]["description"]
                    .as_str()
                    .unwrap(),
                &["Disabled", "allowExplicitChallenge", "INVALID_INPUT"],
            );
        }
    }

    #[test]
    fn delete_description_states_permanent_fail_closed_revocation() {
        let description = tool("webauthn_delete_credential")["description"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_tokens(
            &description,
            &[
                "Irreversible",
                "revoke",
                "any path",
                "registered again",
                "never evicted",
                "STORE_LIMIT_REACHED",
                "tombstones the user",
                "operator",
            ],
        );
        assert!(
            !description.contains("not a revocation list"),
            "{description}"
        );
    }

    /// Nothing is evicted from the revocation / tombstone lists any more: no text may claim
    /// a "most recent N" window or that old deletions are forgotten.
    #[test]
    fn no_text_describes_revocation_eviction() {
        let mut texts: Vec<String> = list()
            .iter()
            .map(|t| serde_json::to_string(t).unwrap())
            .collect();
        texts.push(super::super::protocol::INSTRUCTIONS.to_owned());
        let rp = rp();
        for uri in [
            super::super::resources::GUIDE_URI,
            super::super::resources::ERROR_CODES_URI,
        ] {
            let contents = super::super::resources::read(&rp, uri).unwrap();
            texts.push(contents["contents"][0]["text"].as_str().unwrap().to_owned());
        }
        for text in &texts {
            for banned in [
                "most recent",
                "forgotten",
                "10,000",
                "always refused",
                "can never",
            ] {
                assert!(!text.contains(banned), "`{banned}` in: {text}");
            }
        }
    }

    #[test]
    fn verify_tools_document_the_user_verification_floor() {
        for name in [
            "webauthn_verify_registration",
            "webauthn_verify_authentication",
        ] {
            let schema = schema_of(name);
            assert_tokens(
                schema["properties"]["requireUserVerification"]["description"]
                    .as_str()
                    .unwrap(),
                &["only strengthen", "never relax"],
            );
        }
        assert_tokens(
            tool("webauthn_verify_authentication")["description"]
                .as_str()
                .unwrap(),
            &["user-verified", "no counter warning"],
        );
    }

    #[test]
    fn tool_annotations_match_side_effects() {
        // (name, read_only, destructive, idempotent)
        let expected = [
            (
                "webauthn_generate_registration_options",
                false,
                false,
                false,
            ),
            // Stores a credential on an account by default: a new sign-in method.
            ("webauthn_verify_registration", false, true, false),
            (
                "webauthn_generate_authentication_options",
                false,
                false,
                false,
            ),
            ("webauthn_verify_authentication", false, false, false),
            ("webauthn_list_credentials", true, false, true),
            ("webauthn_delete_credential", false, true, true),
            ("webauthn_inspect", true, false, true),
            ("webauthn_android_origin", true, false, true),
            ("webauthn_build_asset_links", true, false, true),
            ("webauthn_get_config", true, false, true),
        ];
        assert_eq!(
            list().len(),
            expected.len(),
            "a tool has no expectation row"
        );
        for (name, read_only, destructive, idempotent) in expected {
            let annotations = &tool(name)["annotations"];
            assert_eq!(annotations["readOnlyHint"], read_only, "{name}");
            assert_eq!(annotations["destructiveHint"], destructive, "{name}");
            assert_eq!(annotations["idempotentHint"], idempotent, "{name}");
            assert_eq!(annotations["openWorldHint"], false, "{name}");
        }
    }

    // --- schema limits come from the enforcing constants ------------------------------------

    #[test]
    fn schemas_advertise_shared_limits() {
        let handle_len = json!(max_encoded_len(MAX_USER_HANDLE_BYTES));
        let id_len = json!(max_encoded_len(MAX_CREDENTIAL_ID_LENGTH));
        assert_eq!(handle_len, json!(86));

        let gen_reg = schema_of("webauthn_generate_registration_options");
        let reg = &gen_reg["properties"];
        assert_eq!(reg["user"]["properties"]["id"]["maxLength"], handle_len);
        assert_eq!(
            reg["user"]["properties"]["name"]["maxLength"],
            json!(MAX_USER_NAME_CHARS)
        );
        assert_eq!(
            reg["user"]["properties"]["displayName"]["maxLength"],
            json!(MAX_DISPLAY_NAME_CHARS)
        );
        let grant_len = json!(max_encoded_len(ENROLLMENT_GRANT_BYTES));
        assert_eq!(reg["enrollmentGrant"]["maxLength"], grant_len);
        assert_eq!(reg["enrollmentGrant"]["minLength"], grant_len);
        assert_eq!(reg["enrollmentGrant"]["pattern"], "^[A-Za-z0-9_-]+$");
        assert_eq!(reg["timeoutMs"]["minimum"], json!(MIN_TIMEOUT_MS));
        assert_eq!(reg["timeoutMs"]["maximum"], json!(MAX_TIMEOUT_MS));
        assert_eq!(
            reg["excludeCredentials"]["maxItems"],
            json!(MAX_DESCRIPTORS)
        );
        assert_eq!(
            reg["excludeCredentials"]["items"]["properties"]["id"]["maxLength"],
            id_len
        );

        let gen_auth = schema_of("webauthn_generate_authentication_options");
        let auth = &gen_auth["properties"];
        assert_eq!(auth["userId"]["maxLength"], handle_len);
        assert_eq!(auth["allowCredentials"]["maxItems"], json!(MAX_DESCRIPTORS));
        assert_eq!(auth["timeoutMs"]["maximum"], json!(MAX_TIMEOUT_MS));

        for name in [
            "webauthn_verify_registration",
            "webauthn_verify_authentication",
        ] {
            let challenge = &schema_of(name)["properties"]["expectedChallenge"];
            assert_eq!(
                challenge["minLength"],
                json!(base64url::encode(&[0u8; MIN_EXPLICIT_CHALLENGE_BYTES]).len()),
                "{name}"
            );
            assert_eq!(
                challenge["maxLength"],
                json!(base64url::encode(&[0u8; MAX_EXPLICIT_CHALLENGE_BYTES]).len()),
                "{name}"
            );
        }

        let verify = schema_of("webauthn_verify_authentication");
        let props = &verify["properties"];
        assert_eq!(props["expectedUserHandle"]["maxLength"], handle_len);
        let credential = &props["credential"]["properties"];
        assert_eq!(credential["id"]["maxLength"], id_len);
        assert_eq!(
            credential["publicKey"]["maxLength"],
            json!(max_encoded_len(MAX_COSE_KEY_BYTES))
        );

        assert_eq!(
            schema_of("webauthn_list_credentials")["properties"]["userId"]["maxLength"],
            handle_len
        );
        assert_eq!(
            schema_of("webauthn_delete_credential")["properties"]["credentialId"]["maxLength"],
            id_len
        );
        assert_eq!(
            schema_of("webauthn_build_asset_links")["properties"]["apps"]["maxItems"],
            json!(MAX_ASSET_LINK_APPS)
        );
    }

    // --- webauthn_verify_authentication: `credential` is checked at the tool boundary -------

    /// The `credential` checks run before the relying party looks the ceremony up, so an
    /// unknown `ceremonyId` would surface as CHALLENGE_NOT_FOUND if they ever regressed.
    fn verify_with_credential(id: &str, public_key: &str) -> String {
        let args = json!({
            "ceremonyId": "not-a-ceremony",
            "response": {
                "id": "AQID", "rawId": "AQID", "type": "public-key",
                "response": { "clientDataJSON": "AQID", "authenticatorData": "AQID", "signature": "AQID" }
            },
            "credential": { "id": id, "publicKey": public_key, "counter": 0 }
        });
        assert_invalid_input("webauthn_verify_authentication", args)
    }

    #[test]
    fn caller_credential_fields_are_validated_before_the_policy() {
        let long_id = base64url::encode(&[1u8; MAX_CREDENTIAL_ID_LENGTH + 1]);
        let long_key = base64url::encode(&[1u8; MAX_COSE_KEY_BYTES + 1]);
        let huge = "A".repeat(512 * 1024);
        for bad in [
            "",
            "***",
            "AQ==",
            "A",
            long_id.as_str(),
            huge.as_str(),
            SECRET,
        ] {
            let message = verify_with_credential(bad, "AQID");
            assert!(message.contains("credential.id"), "{message}");
        }
        for bad in ["", "***", "AQ==", long_key.as_str(), huge.as_str(), SECRET] {
            let message = verify_with_credential("AQID", bad);
            assert!(message.contains("credential.publicKey"), "{message}");
        }
    }

    fn authentication_ceremony(rp: &mut RelyingParty) -> String {
        let ToolOutcome::Ok(started) =
            call(rp, "webauthn_generate_authentication_options", json!({}))
        else {
            panic!("generate_authentication_options rejected");
        };
        started["ceremonyId"].as_str().unwrap().to_owned()
    }

    #[test]
    fn well_formed_caller_credential_reaches_the_policy() {
        let mut rp = rp();
        let ceremony_id = authentication_ceremony(&mut rp);
        let at_cap = base64url::encode(&[1u8; MAX_COSE_KEY_BYTES]);
        let args = json!({
            "ceremonyId": ceremony_id,
            "response": {
                "id": "AQID", "rawId": "AQID", "type": "public-key",
                "response": { "clientDataJSON": "AQID", "authenticatorData": "AQID", "signature": "AQID" }
            },
            "credential": { "id": "AQID", "publicKey": at_cap, "counter": 0 }
        });
        // Default config: allowCallerCredentials is off, so the RP refuses the caller record.
        let ToolOutcome::Err(err) = call(&mut rp, "webauthn_verify_authentication", args) else {
            panic!("caller credential accepted with allowCallerCredentials off");
        };
        assert_eq!(err.code, ErrorCode::CredentialNotFound, "{}", err.message);
    }

    #[test]
    fn explicit_challenge_is_refused_by_default() {
        let challenge = base64url::encode(&[7u8; MIN_EXPLICIT_CHALLENGE_BYTES]);
        for name in [
            "webauthn_verify_registration",
            "webauthn_verify_authentication",
        ] {
            let response = if name == "webauthn_verify_registration" {
                json!({
                    "id": "AQID", "rawId": "AQID", "type": "public-key",
                    "response": { "clientDataJSON": "AQID", "attestationObject": "AQID" }
                })
            } else {
                json!({
                    "id": "AQID", "rawId": "AQID", "type": "public-key",
                    "response": { "clientDataJSON": "AQID", "authenticatorData": "AQID", "signature": "AQID" }
                })
            };
            let args = json!({ "expectedChallenge": challenge, "response": response });
            let message = assert_invalid_input(name, args);
            assert!(
                message.contains("allowExplicitChallenge"),
                "{name}: {message}"
            );
        }
    }

    // --- enrollmentGrant: shape checked at the tool boundary --------------------------------

    fn register_with_grant(grant: &str) -> ToolOutcome {
        let args = json!({ "user": { "name": "alice" }, "enrollmentGrant": grant });
        call(&mut rp(), "webauthn_generate_registration_options", args)
    }

    #[test]
    fn malformed_enrollment_grants_are_invalid_input() {
        let short = base64url::encode(&[1u8; ENROLLMENT_GRANT_BYTES - 1]);
        let long = base64url::encode(&[1u8; ENROLLMENT_GRANT_BYTES + 1]);
        let huge = "A".repeat(512 * 1024);
        let stars = "*".repeat(max_encoded_len(ENROLLMENT_GRANT_BYTES));
        let padded = format!("{}==", base64url::encode(&[1u8; ENROLLMENT_GRANT_BYTES]));
        for bad in [
            "",
            short.as_str(),
            &short[..short.len() - 1],
            long.as_str(),
            stars.as_str(),
            padded.as_str(),
            huge.as_str(),
            SECRET,
        ] {
            let ToolOutcome::Err(err) = register_with_grant(bad) else {
                panic!("malformed enrollmentGrant accepted");
            };
            assert_eq!(err.code, ErrorCode::InvalidInput, "{}", err.message);
            assert_eq!(
                err.message,
                "enrollmentGrant must be base64url encoding exactly 16 bytes (22 characters)"
            );
        }
        // 21 and 23 characters: one short of / one past the only accepted length.
        let exact = base64url::encode(&[1u8; ENROLLMENT_GRANT_BYTES]);
        for bad in [&exact[..exact.len() - 1], &format!("{exact}A")] {
            let ToolOutcome::Err(err) = register_with_grant(bad) else {
                panic!("enrollmentGrant of the wrong length accepted");
            };
            assert_eq!(err.code, ErrorCode::InvalidInput, "{}", err.message);
        }
    }

    #[test]
    fn well_formed_unknown_enrollment_grant_reaches_the_relying_party() {
        let grant = base64url::encode(&[1u8; ENROLLMENT_GRANT_BYTES]);
        assert_eq!(grant.len(), max_encoded_len(ENROLLMENT_GRANT_BYTES));
        let ToolOutcome::Err(err) = register_with_grant(&grant) else {
            panic!("unknown enrollmentGrant accepted");
        };
        assert_eq!(
            err.code,
            ErrorCode::EnrollmentNotAuthorized,
            "{}",
            err.message
        );
        assert!(!err.message.contains(&grant), "{}", err.message);
    }

    // --- webauthn_get_config ---------------------------------------------------------------

    #[test]
    fn get_config_reports_caller_policy_and_revocations() {
        let ToolOutcome::Ok(v) = call(&mut rp(), "webauthn_get_config", json!({})) else {
            panic!("get_config rejected");
        };
        assert_eq!(v["allowCallerCredentials"], false);
        assert_eq!(v["revokedCredentials"], 0);
        assert_eq!(v["maxRevokedCredentials"], json!(MAX_REVOKED));
        assert_eq!(v["tombstonedUsers"], 0);
        assert_eq!(v["maxTombstonedUsers"], json!(MAX_TOMBSTONED_USERS));
        assert_eq!(v["rpId"], "example.com");
    }

    #[test]
    fn asset_links_rejects_too_many_apps() {
        let app = json!({ "packageName": "com.example.app", "sha256CertFingerprints": ["AB"] });
        let apps = vec![app; MAX_ASSET_LINK_APPS + 1];
        let message = assert_invalid_input("webauthn_build_asset_links", json!({ "apps": apps }));
        assert!(
            message.contains(&MAX_ASSET_LINK_APPS.to_string()),
            "{message}"
        );
    }

    #[test]
    fn asset_links_schema_advertises_android_limits() {
        let item = &schema_of("webauthn_build_asset_links")["properties"]["apps"]["items"];
        assert_eq!(
            item["properties"]["packageName"]["maxLength"],
            json!(MAX_PACKAGE_NAME_LEN)
        );
        assert_eq!(
            item["properties"]["sha256CertFingerprints"]["maxItems"],
            json!(MAX_FINGERPRINTS)
        );
    }

    // --- webauthn_list_credentials ---------------------------------------------------------

    #[test]
    fn list_rejects_invalid_user_ids() {
        let oversized = base64url::encode(&[7u8; MAX_USER_HANDLE_BYTES + 1]);
        let huge = "A".repeat(512 * 1024);
        for bad in [
            "",
            "not base64url!",
            "AQ==",
            oversized.as_str(),
            huge.as_str(),
            SECRET,
        ] {
            assert_invalid_input("webauthn_list_credentials", json!({ "userId": bad }));
        }
    }

    #[test]
    fn list_accepts_a_valid_user_id_and_no_filter() {
        for args in [json!({ "userId": "AQID" }), json!({})] {
            let ToolOutcome::Ok(v) = call(&mut rp(), "webauthn_list_credentials", args) else {
                panic!("valid list call rejected");
            };
            assert_eq!(v["count"], 0);
        }
    }

    // --- webauthn_delete_credential --------------------------------------------------------

    #[test]
    fn delete_rejects_invalid_credential_ids() {
        let too_long = base64url::encode(&[1u8; MAX_CREDENTIAL_ID_LENGTH + 1]);
        let huge = "A".repeat(512 * 1024);
        for bad in [
            "",
            "a+b/",
            "AQ==",
            "A",
            too_long.as_str(),
            huge.as_str(),
            SECRET,
        ] {
            let message =
                assert_invalid_input("webauthn_delete_credential", json!({ "credentialId": bad }));
            assert!(message.contains("credentialId"), "{message}");
        }
    }

    #[test]
    fn delete_accepts_ids_up_to_the_webauthn_maximum() {
        for len in [1, 16, MAX_CREDENTIAL_ID_LENGTH] {
            let id = base64url::encode(&vec![9u8; len]);
            let outcome = call(
                &mut rp(),
                "webauthn_delete_credential",
                json!({ "credentialId": id }),
            );
            assert_eq!(
                outcome,
                ToolOutcome::Ok(json!({ "deleted": false, "credentialId": id }))
            );
        }
    }

    // --- expectedChallenge -----------------------------------------------------------------

    #[test]
    fn explicit_challenge_must_be_base64url() {
        for bad in ["", "abc+def", "AQ==", "A", SECRET] {
            let err = source(None, Some(bad)).map(|_| ()).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(err.message.contains("expectedChallenge"));
            assert!(!err.message.contains(SECRET));
        }
        assert!(matches!(
            source(None, Some("AQID")),
            Ok(ChallengeSource::Explicit("AQID"))
        ));
        assert!(matches!(
            source(Some("c1"), None),
            Ok(ChallengeSource::Ceremony("c1"))
        ));
        assert!(source(Some("c1"), Some("AQID")).is_err());
        assert!(source(None, None).is_err());
    }

    // --- webauthn_inspect: per-field length limits -------------------------------------------

    fn registration_response() -> Value {
        json!({
            "id": "AQID", "rawId": "AQID", "type": "public-key",
            "response": { "clientDataJSON": "AQID", "attestationObject": "AQID" }
        })
    }

    fn authentication_response() -> Value {
        json!({
            "id": "AQID", "rawId": "AQID", "type": "public-key",
            "response": { "clientDataJSON": "AQID", "authenticatorData": "AQID", "signature": "AQID" }
        })
    }

    /// One character over the longest encoding of `max_bytes`; starts with SECRET.
    fn over(max_bytes: usize) -> String {
        let len = max_encoded_len(max_bytes) + 1;
        format!("{SECRET}{}", "A".repeat(len - SECRET.len()))
    }

    fn set(mut value: Value, path: &[&str], field: Value) -> Value {
        let mut target = &mut value;
        for key in &path[..path.len() - 1] {
            target = &mut target[*key];
        }
        target[path[path.len() - 1]] = field;
        value
    }

    type OversizedCase = (&'static str, Value, String);

    fn oversized_label() -> Value {
        json!(format!("{SECRET}{}", "x".repeat(MAX_INSPECT_LABEL_CHARS)))
    }

    /// `(argument, value, field named in the error)` for the top-level string fields.
    fn oversized_top_level_cases() -> Vec<OversizedCase> {
        [
            ("attestationObject", MAX_INSPECT_ATTESTATION_OBJECT_BYTES),
            ("authenticatorData", MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
            ("clientDataJSON", MAX_INSPECT_CLIENT_DATA_BYTES),
        ]
        .into_iter()
        .map(|(key, max)| (key, json!(over(max)), key.to_owned()))
        .collect()
    }

    /// Cases that replace `path` inside a valid response object (`argument`).
    fn oversized_nested_cases(
        argument: &'static str,
        base: &Value,
        fields: Vec<(&[&str], Value)>,
    ) -> Vec<OversizedCase> {
        fields
            .into_iter()
            .map(|(path, value)| {
                let field = format!("{argument}.{}", path.join("."));
                (argument, set(base.clone(), path, value), field)
            })
            .collect()
    }

    fn oversized_inspect_cases() -> Vec<OversizedCase> {
        let id = || json!(over(MAX_CREDENTIAL_ID_LENGTH));
        let client_data = || json!(over(MAX_INSPECT_CLIENT_DATA_BYTES));
        let auth_data = || json!(over(MAX_INSPECT_AUTHENTICATOR_DATA_BYTES));
        let mut cases = oversized_top_level_cases();
        cases.extend(oversized_nested_cases(
            "registrationResponse",
            &registration_response(),
            vec![
                (&["id"], id()),
                (&["rawId"], id()),
                (&["type"], oversized_label()),
                (&["authenticatorAttachment"], oversized_label()),
                (&["response", "clientDataJSON"], client_data()),
                (
                    &["response", "attestationObject"],
                    json!(over(MAX_INSPECT_ATTESTATION_OBJECT_BYTES)),
                ),
                (&["response", "authenticatorData"], auth_data()),
                (
                    &["response", "publicKey"],
                    json!(over(MAX_INSPECT_PUBLIC_KEY_BYTES)),
                ),
                (
                    &["response", "transports"],
                    json!(vec!["usb"; MAX_INSPECT_TRANSPORTS + 1]),
                ),
            ],
        ));
        cases.push((
            "registrationResponse",
            set(
                registration_response(),
                &["response", "transports"],
                json!([oversized_label()]),
            ),
            "registrationResponse.response.transports[]".to_owned(),
        ));
        cases.extend(oversized_nested_cases(
            "authenticationResponse",
            &authentication_response(),
            vec![
                (&["id"], id()),
                (&["response", "clientDataJSON"], client_data()),
                (&["response", "authenticatorData"], auth_data()),
                (
                    &["response", "signature"],
                    json!(over(MAX_INSPECT_SIGNATURE_BYTES)),
                ),
                (
                    &["response", "userHandle"],
                    json!(over(MAX_USER_HANDLE_BYTES)),
                ),
            ],
        ));
        cases
    }

    #[test]
    fn inspect_rejects_oversized_fields_before_decoding() {
        for (key, value, field) in oversized_inspect_cases() {
            let message = assert_invalid_input("webauthn_inspect", json!({ key: value }));
            assert!(
                message.starts_with(&format!("{field} exceeds ")),
                "{field}: {message}"
            );
        }
    }

    #[test]
    fn inspect_accepts_fields_at_their_limits() {
        // At the cap the length check passes; decoding then fails on content, not length.
        for (key, max_bytes) in [
            ("attestationObject", MAX_INSPECT_ATTESTATION_OBJECT_BYTES),
            ("authenticatorData", MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
            ("clientDataJSON", MAX_INSPECT_CLIENT_DATA_BYTES),
        ] {
            let at_cap = base64url::encode(&vec![0u8; max_bytes]);
            if let ToolOutcome::Err(err) =
                call(&mut rp(), "webauthn_inspect", json!({ key: at_cap }))
            {
                assert!(!err.message.contains("exceeds"), "{key}: {}", err.message);
            }
        }
    }

    #[test]
    fn inspect_schema_advertises_the_enforced_limits() {
        let schema = schema_of("webauthn_inspect");
        let props = &schema["properties"];
        for (key, max_bytes) in [
            ("attestationObject", MAX_INSPECT_ATTESTATION_OBJECT_BYTES),
            ("authenticatorData", MAX_INSPECT_AUTHENTICATOR_DATA_BYTES),
            ("clientDataJSON", MAX_INSPECT_CLIENT_DATA_BYTES),
        ] {
            assert_eq!(
                props[key]["maxLength"],
                json!(max_encoded_len(max_bytes)),
                "{key}"
            );
        }
        let id_len = json!(max_encoded_len(MAX_CREDENTIAL_ID_LENGTH));
        let reg = &props["registrationResponse"]["properties"];
        assert_eq!(reg["id"]["maxLength"], id_len);
        assert_eq!(reg["rawId"]["maxLength"], id_len);
        assert_eq!(reg["type"]["maxLength"], json!(MAX_INSPECT_LABEL_CHARS));
        let reg_response = &reg["response"]["properties"];
        assert_eq!(
            reg_response["attestationObject"]["maxLength"],
            json!(max_encoded_len(MAX_INSPECT_ATTESTATION_OBJECT_BYTES))
        );
        assert_eq!(
            reg_response["publicKey"]["maxLength"],
            json!(max_encoded_len(MAX_INSPECT_PUBLIC_KEY_BYTES))
        );
        assert_eq!(
            reg_response["transports"]["maxItems"],
            json!(MAX_INSPECT_TRANSPORTS)
        );
        let auth_response =
            &props["authenticationResponse"]["properties"]["response"]["properties"];
        assert_eq!(
            auth_response["signature"]["maxLength"],
            json!(max_encoded_len(MAX_INSPECT_SIGNATURE_BYTES))
        );
        assert_eq!(
            auth_response["userHandle"]["maxLength"],
            json!(max_encoded_len(MAX_USER_HANDLE_BYTES))
        );
        assert_eq!(
            auth_response["clientDataJSON"]["maxLength"],
            json!(max_encoded_len(MAX_INSPECT_CLIENT_DATA_BYTES))
        );
    }

    // --- map-only nested arguments ---------------------------------------------------------

    #[test]
    fn stored_credential_arg_is_map_only() {
        let ok: StoredCredentialArg =
            serde_json::from_value(json!({ "id": "AQID", "publicKey": "AQID", "counter": 3 }))
                .unwrap();
        assert_eq!((ok.counter, ok.transports.len()), (3, 0));
        for bad in [
            json!(["AQID", "AQID", 0]),
            json!([]),
            json!("AQID"),
            json!({ "id": "AQID", "publicKey": "AQID", "counter": 0, "extra": 1 }),
        ] {
            assert!(
                serde_json::from_value::<StoredCredentialArg>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn asset_links_app_is_map_only() {
        let ok: AssetLinksApp = serde_json::from_value(
            json!({ "packageName": "com.example.app", "sha256CertFingerprints": ["AB"] }),
        )
        .unwrap();
        assert_eq!(ok.package_name, "com.example.app");
        for bad in [
            json!(["com.example.app", ["AB"], true]),
            json!({ "packageName": "a", "sha256CertFingerprints": [], "extra": 1 }),
        ] {
            assert!(
                serde_json::from_value::<AssetLinksApp>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn positional_nested_arguments_are_invalid_input() {
        assert_invalid_input(
            "webauthn_build_asset_links",
            json!({ "apps": [["com.example.app", ["AB"], true]] }),
        );
    }

    // --- one-of tools ----------------------------------------------------------------------

    #[test]
    fn inspect_requires_exactly_one_field() {
        let client_data = base64url::encode(br#"{"type":"webauthn.get"}"#);
        for args in [
            json!({}),
            json!({ "clientDataJSON": client_data, "authenticatorData": "AQID" }),
            json!({ "clientDataJSON": client_data, "attestationObject": null }),
            json!({ "clientDataJSON": null }),
        ] {
            let message = assert_invalid_input("webauthn_inspect", args);
            assert_eq!(message, INSPECT_ONE_FIELD);
        }
    }

    #[test]
    fn android_origin_requires_exactly_one_field() {
        assert_invalid_input(
            "webauthn_android_origin",
            json!({ "origin": "android:apk-key-hash:AQID", "fingerprint": null }),
        );
    }

    // --- parse() error messages ------------------------------------------------------------

    #[test]
    fn parse_errors_do_not_echo_client_values() {
        let cases = [
            ("webauthn_list_credentials", json!({ "userId": 5 })),
            (
                "webauthn_delete_credential",
                json!({ "credentialId": [SECRET] }),
            ),
            ("webauthn_get_config", json!({ SECRET: 1 })),
            ("webauthn_list_credentials", json!({ SECRET: 1 })),
            (
                "webauthn_generate_authentication_options",
                json!({ "userVerification": SECRET }),
            ),
            ("webauthn_verify_registration", json!({ "store": SECRET })),
        ];
        for (name, args) in cases {
            let message = assert_invalid_input(name, args);
            assert!(message.starts_with("Invalid arguments: "), "{message}");
            assert!(
                message.chars().count() <= MAX_ERROR_DETAIL_CHARS + 32,
                "{message}"
            );
        }
    }

    #[test]
    fn redaction_keeps_kind_expected_type_and_our_field_names() {
        assert_eq!(
            redact_serde_message("invalid type: string \"x, expected y\", expected a boolean"),
            "invalid type: string, expected a boolean"
        );
        assert_eq!(
            redact_serde_message("invalid value: integer `5000000000`, expected u32"),
            "invalid value: integer, expected u32"
        );
        assert_eq!(
            redact_serde_message("unknown field `evil`, expected `userId`"),
            "unknown field, expected `userId`"
        );
        assert_eq!(
            redact_serde_message("unknown field `x, expected `y``, there are no fields"),
            "unknown field, there are no fields"
        );
        assert_eq!(
            redact_serde_message("unknown variant `evil`, expected one of `a`, `b`"),
            "unknown variant, expected one of `a`, `b`"
        );
        assert_eq!(
            redact_serde_message("missing field `response`"),
            "missing field `response`"
        );
        assert_eq!(
            redact_serde_message("something new with \"value\""),
            "does not match the input schema"
        );
    }

    #[test]
    fn redaction_drops_a_fake_expected_tail_inside_a_client_key() {
        // A real unknown key containing the separator: serde's static tail still wins.
        let message = assert_invalid_input(
            "webauthn_list_credentials",
            json!({ format!("a, expected {SECRET}"): 1 }),
        );
        assert_eq!(
            message,
            "Invalid arguments: unknown field, expected `userId`"
        );
        // Tail-less shapes (`flatten`, empty enums): a client-made tail is not a name list.
        for raw in [
            format!("unknown field `a, expected {SECRET}!`"),
            format!("unknown variant `a, expected {SECRET}`, there are no variants"),
        ] {
            let redacted = redact_serde_message(&raw);
            assert!(!redacted.contains(SECRET), "{redacted}");
        }
        assert_eq!(
            redact_serde_message("invalid type: map, expected <script>"),
            "invalid type: map"
        );
    }

    #[test]
    fn parse_rejects_non_object_arguments() {
        for bad in [json!([]), json!("x"), json!(1), json!(null)] {
            let err = parse::<EmptyArgs>(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
        }
    }

    #[test]
    fn cap_chars_bounds_length_on_char_boundaries() {
        let capped = cap_chars(&"é".repeat(500), MAX_ERROR_DETAIL_CHARS);
        assert_eq!(capped.chars().count(), MAX_ERROR_DETAIL_CHARS);
        assert!(capped.ends_with('…'));
        assert_eq!(cap_chars("short", MAX_ERROR_DETAIL_CHARS), "short");
    }
}
