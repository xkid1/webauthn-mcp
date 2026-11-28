use crate::libs::cbor;
use crate::types::{CborValue, ErrorCode};
use crate::utils::{Result, WebAuthnError};

#[derive(Debug, Clone)]
pub struct AttestationObject {
    pub fmt: String,
    pub att_stmt: CborValue,
    pub auth_data: Vec<u8>,
}

pub fn invalid<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::AttestationInvalid,
        format!("attestation: {message}"),
    ))
}

pub fn parse_attestation_object(bytes: &[u8]) -> Result<AttestationObject> {
    let value = cbor::decode(bytes)?;
    if value.as_map().is_none() {
        return invalid("attestationObject is not a map");
    }
    let fmt = value
        .get_text("fmt")
        .and_then(CborValue::as_text)
        .filter(|f| !f.is_empty());
    let att_stmt = value.get_text("attStmt").filter(|s| s.as_map().is_some());
    let auth_data = value.get_text("authData").and_then(CborValue::as_bytes);
    match (fmt, att_stmt, auth_data) {
        (Some(fmt), Some(att_stmt), Some(auth_data)) => Ok(AttestationObject {
            fmt: fmt.to_owned(),
            att_stmt: att_stmt.clone(),
            auth_data: auth_data.to_vec(),
        }),
        _ => invalid("missing fmt / attStmt / authData"),
    }
}

pub fn stmt_bytes<'a>(stmt: &'a CborValue, key: &str) -> Result<&'a [u8]> {
    stmt.get_text(key)
        .and_then(CborValue::as_bytes)
        .map_or_else(|| invalid(&format!("\"{key}\" must be a byte string")), Ok)
}

pub fn stmt_int(stmt: &CborValue, key: &str) -> Result<i64> {
    stmt.get_text(key)
        .and_then(CborValue::as_integer)
        .and_then(|i| i64::try_from(i).ok())
        .map_or_else(|| invalid(&format!("\"{key}\" must be an integer")), Ok)
}

/// x5c: non-empty array of DER certificates, or `None` when absent.
pub fn stmt_certificates(stmt: &CborValue) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(v) = stmt.get_text("x5c") else {
        return Ok(None);
    };
    let Some(items) = v.as_array().filter(|a| !a.is_empty()) else {
        return invalid("\"x5c\" must be a non-empty array");
    };
    items
        .iter()
        .map(|c| {
            c.as_bytes()
                .map(<[u8]>::to_vec)
                .map_or_else(|| invalid("\"x5c\" entries must be byte strings"), Ok)
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

pub fn assert_only_keys(stmt: &CborValue, allowed: &[&str]) -> Result<()> {
    for (k, _) in stmt.as_map().unwrap_or_default() {
        if !k.as_text().is_some_and(|k| allowed.contains(&k)) {
            return invalid("unexpected attStmt field");
        }
    }
    Ok(())
}
