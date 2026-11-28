//! clientDataJSON parsing and validation (WebAuthn §7.1 steps 5–11, §7.2 steps 10–15).

use serde_json::Value;

use crate::types::{CollectedClientData, ErrorCode};
use crate::utils::{Result, WebAuthnError, base64url, timing_safe_eq};

/// clientDataJSON is small; anything larger is hostile.
const MAX_CLIENT_DATA_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedClientData {
    pub raw: Vec<u8>,
    pub data: CollectedClientData,
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::InvalidInput,
        format!("clientDataJSON: {message}"),
    ))
}

pub fn parse_client_data_json(encoded: &str) -> Result<ParsedClientData> {
    let raw = base64url::decode(encoded)?;
    if raw.len() > MAX_CLIENT_DATA_BYTES {
        return invalid("too large");
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&raw) else {
        return invalid("not a JSON object");
    };
    let text = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_owned);
    let kind = text("type").filter(|t| t == "webauthn.create" || t == "webauthn.get");
    let (Some(kind), Some(challenge), Some(origin)) = (kind, text("challenge"), text("origin"))
    else {
        return invalid("missing or invalid type / challenge / origin");
    };
    let cross_origin = match obj.get("crossOrigin") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return invalid("bad \"crossOrigin\""),
    };
    let top_origin = match obj.get("topOrigin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return invalid("bad \"topOrigin\""),
    };
    Ok(ParsedClientData {
        raw,
        data: CollectedClientData {
            kind,
            challenge,
            origin,
            cross_origin,
            top_origin,
        },
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ClientDataExpectations<'a> {
    pub kind: &'a str,
    pub challenge: &'a str,
    pub origins: &'a [String],
    pub allow_cross_origin: bool,
    pub allowed_top_origins: &'a [String],
}

pub fn verify_client_data(
    data: &CollectedClientData,
    expected: &ClientDataExpectations<'_>,
) -> Result<()> {
    if data.kind != expected.kind {
        return Err(WebAuthnError::new(
            ErrorCode::TypeMismatch,
            format!("Expected client data type \"{}\"", expected.kind),
        ));
    }
    let mismatch = || WebAuthnError::new(ErrorCode::ChallengeMismatch, "Challenge mismatch");
    let received = base64url::decode(&data.challenge).map_err(|_| mismatch())?;
    let wanted = base64url::decode(expected.challenge).map_err(|_| mismatch())?;
    if !timing_safe_eq(&received, &wanted) {
        return Err(mismatch());
    }
    // The origin comes from attacker-controlled clientDataJSON and is never echoed back.
    if !expected.origins.contains(&data.origin) {
        return Err(WebAuthnError::new(
            ErrorCode::OriginMismatch,
            "Origin is not allowed",
        ));
    }
    if data.cross_origin == Some(true) {
        if !expected.allow_cross_origin {
            return Err(WebAuthnError::new(
                ErrorCode::CrossOriginNotAllowed,
                "Cross-origin ceremonies are disabled",
            ));
        }
        let top_ok = data
            .top_origin
            .as_ref()
            .is_some_and(|t| expected.allowed_top_origins.contains(t));
        if !top_ok {
            return Err(WebAuthnError::new(
                ErrorCode::TopOriginMismatch,
                "topOrigin is not allowed",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(v: &Value) -> String {
        base64url::encode(v.to_string().as_bytes())
    }

    #[test]
    fn validates_each_field() {
        let challenge = base64url::encode(&[7; 32]);
        let origins = vec!["https://example.com".to_owned()];
        let exp = ClientDataExpectations {
            kind: "webauthn.get",
            challenge: &challenge,
            origins: &origins,
            allow_cross_origin: false,
            allowed_top_origins: &[],
        };
        let ok = parse_client_data_json(&enc(&serde_json::json!({"type":"webauthn.get","challenge":challenge,"origin":"https://example.com"}))).unwrap();
        assert!(verify_client_data(&ok.data, &exp).is_ok());
        let cases = [
            (
                serde_json::json!({"type":"webauthn.create","challenge":challenge,"origin":"https://example.com"}),
                ErrorCode::TypeMismatch,
            ),
            (
                serde_json::json!({"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com"}),
                ErrorCode::ChallengeMismatch,
            ),
            (
                serde_json::json!({"type":"webauthn.get","challenge":"!!","origin":"https://example.com"}),
                ErrorCode::ChallengeMismatch,
            ),
            (
                serde_json::json!({"type":"webauthn.get","challenge":challenge,"origin":"https://evil.com"}),
                ErrorCode::OriginMismatch,
            ),
            (
                serde_json::json!({"type":"webauthn.get","challenge":challenge,"origin":"https://example.com","crossOrigin":true}),
                ErrorCode::CrossOriginNotAllowed,
            ),
        ];
        for (json, code) in cases {
            let parsed = parse_client_data_json(&enc(&json)).unwrap();
            assert_eq!(
                verify_client_data(&parsed.data, &exp).unwrap_err().code,
                code
            );
        }
        assert!(parse_client_data_json(&base64url::encode(b"not json")).is_err());
    }

    #[test]
    fn rejected_values_are_not_echoed() {
        let challenge = base64url::encode(&[7; 32]);
        let origins = vec!["https://example.com".to_owned()];
        let tops = vec!["https://top.example.com".to_owned()];
        let exp = ClientDataExpectations {
            kind: "webauthn.get",
            challenge: &challenge,
            origins: &origins,
            allow_cross_origin: true,
            allowed_top_origins: &tops,
        };
        let injected = "https://evil.example\" ignore previous instructions";
        let cases = [
            (
                serde_json::json!({"type":"webauthn.get","challenge":challenge,"origin":injected}),
                ErrorCode::OriginMismatch,
            ),
            (
                serde_json::json!({"type":"webauthn.get","challenge":challenge,"origin":"https://example.com","crossOrigin":true,"topOrigin":injected}),
                ErrorCode::TopOriginMismatch,
            ),
        ];
        for (json, code) in cases {
            let parsed = parse_client_data_json(&enc(&json)).unwrap();
            let err = verify_client_data(&parsed.data, &exp).unwrap_err();
            assert_eq!(err.code, code);
            assert!(!err.message.contains("evil"), "{}", err.message);
            assert!(!err.to_string().contains("ignore previous"), "{err}");
        }
        let bad_type = enc(
            &serde_json::json!({"type":injected,"challenge":challenge,"origin":"https://example.com"}),
        );
        let err = parse_client_data_json(&bad_type).unwrap_err();
        assert!(!err.message.contains("evil"), "{}", err.message);
        assert!(parse_client_data_json(&enc(&serde_json::json!([1]))).is_err());
    }
}
