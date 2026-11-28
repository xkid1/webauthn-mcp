//! Decode (but never verify) WebAuthn structures for debugging.

use serde_json::{Value, json};

use crate::libs::attestation::parse_attestation_object;
use crate::libs::authenticator_data::parse_authenticator_data;
use crate::libs::cbor::{self, to_json};
use crate::libs::client_data::parse_client_data_json;
use crate::libs::cose::parse_cose_key;
use crate::types::ParsedAuthenticatorData;
use crate::utils::{Result, base64url, format_uuid, to_hex};

pub fn authenticator_data_to_json(parsed: &ParsedAuthenticatorData) -> Value {
    let attested = parsed.attested_credential_data.as_ref().map(|a| {
        let key = parse_cose_key(&a.credential_public_key);
        json!({
            "aaguid": format_uuid(&a.aaguid),
            "credentialId": base64url::encode(&a.credential_id),
            "credentialIdLength": a.credential_id.len(),
            "credentialPublicKey": base64url::encode(&a.credential_public_key),
            "algorithm": key.as_ref().map_or_else(|e| Value::String(format!("invalid: {}", e.code)), |k| Value::String(k.alg().name().into())),
            "coseKey": cbor::decode(&a.credential_public_key).map_or(Value::Null, |v| to_json(&v)),
        })
    });
    json!({
        "rpIdHash": to_hex(&parsed.rp_id_hash),
        "flags": parsed.flags,
        "signCount": parsed.sign_count,
        "attestedCredentialData": attested,
        "extensions": parsed.extensions.as_ref().map(to_json),
    })
}

pub fn inspect_authenticator_data(b64: &str) -> Result<Value> {
    Ok(authenticator_data_to_json(&parse_authenticator_data(
        &base64url::decode(b64)?,
    )?))
}

pub fn inspect_client_data(b64: &str) -> Result<Value> {
    let parsed = parse_client_data_json(b64)?;
    Ok(json!({ "clientData": parsed.data, "sha256": to_hex(&crate::utils::sha256(&parsed.raw)) }))
}

pub fn inspect_attestation_object(b64: &str) -> Result<Value> {
    let obj = parse_attestation_object(&base64url::decode(b64)?)?;
    let auth = parse_authenticator_data(&obj.auth_data)?;
    Ok(json!({
        "fmt": obj.fmt,
        "attStmt": to_json(&obj.att_stmt),
        "authData": authenticator_data_to_json(&auth),
    }))
}
