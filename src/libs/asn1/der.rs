//! Strict ASN.1 DER reader – just enough for X.509 attestation certificates.

use crate::types::ErrorCode;
use crate::utils::{Result, WebAuthnError, utc_to_epoch_ms};

pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

pub fn fail<T>(message: &str) -> Result<T> {
    Err(WebAuthnError::new(
        ErrorCode::Asn1Error,
        format!("DER: {message}"),
    ))
}

/// One TLV: borrowed header+content (`whole`) and content.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub whole: &'a [u8],
    pub content: &'a [u8],
}

/// Read one TLV from the front of `input`; returns it and the rest.
pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| err("unexpected end of input"))?;
    if tag & 0x1f == 0x1f {
        return fail("high-tag-number form not supported");
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(|| err("missing length"))?;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 {
            return fail("indefinite length not allowed");
        }
        if count > 4 {
            return fail("length too large");
        }
        let (len_bytes, tail) = rest
            .split_at_checked(count)
            .ok_or_else(|| err("truncated length"))?;
        if len_bytes.first() == Some(&0) {
            return fail("non-minimal length");
        }
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        if len < 0x80 {
            return fail("non-minimal length");
        }
        rest = tail;
        len
    };
    let header_len = input.len() - rest.len();
    let (content, tail) = rest
        .split_at_checked(len)
        .ok_or_else(|| err("content exceeds input"))?;
    let whole = input
        .get(..header_len + len)
        .ok_or_else(|| err("content exceeds input"))?;
    Ok((
        Tlv {
            tag,
            whole,
            content,
        },
        tail,
    ))
}

fn err(message: &str) -> WebAuthnError {
    WebAuthnError::new(ErrorCode::Asn1Error, format!("DER: {message}"))
}

/// Read exactly one TLV; trailing bytes are an error.
pub fn read_single(input: &[u8]) -> Result<Tlv<'_>> {
    let (tlv, rest) = read_tlv(input)?;
    if !rest.is_empty() {
        return fail("trailing data");
    }
    Ok(tlv)
}

/// All children of a constructed TLV.
pub fn children<'a>(tlv: &Tlv<'a>) -> Result<Vec<Tlv<'a>>> {
    let mut out = Vec::new();
    let mut rest = tlv.content;
    while !rest.is_empty() {
        let (child, tail) = read_tlv(rest)?;
        out.push(child);
        rest = tail;
    }
    Ok(out)
}

pub fn expect<'a>(tlv: Option<&Tlv<'a>>, tag: u8, what: &str) -> Result<Tlv<'a>> {
    match tlv {
        Some(t) if t.tag == tag => Ok(*t),
        _ => fail(&format!("expected {what}")),
    }
}

pub fn decode_oid(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return fail("empty OID");
    }
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    let mut fresh = true;
    for (i, &b) in bytes.iter().enumerate() {
        if fresh && b == 0x80 {
            return fail("non-minimal OID");
        }
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u64::from(b & 0x7f)))
            .ok_or_else(|| err("OID arc too large"))?;
        fresh = false;
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = if value < 80 { value / 40 } else { 2 };
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
            fresh = true;
        } else if i == bytes.len() - 1 {
            return fail("truncated OID");
        }
    }
    Ok(parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// BIT STRING content without the "unused bits" byte (must be zero).
pub fn bit_string(tlv: &Tlv<'_>) -> Result<Vec<u8>> {
    match tlv.content.split_first() {
        Some((0, rest)) => Ok(rest.to_vec()),
        _ => fail("BIT STRING with unused bits not supported"),
    }
}

pub fn decode_string(tlv: &Tlv<'_>) -> Result<String> {
    match tlv.tag {
        tag::UTF8_STRING => std::str::from_utf8(tlv.content)
            .map(str::to_owned)
            .or_else(|_| fail("bad UTF8String")),
        tag::PRINTABLE_STRING | tag::IA5_STRING | tag::TELETEX_STRING => {
            Ok(tlv.content.iter().map(|&b| char::from(b)).collect())
        }
        _ => fail("unsupported string type"),
    }
}

fn digits(s: &[u8]) -> Option<i64> {
    s.iter().try_fold(0i64, |acc, &b| {
        b.is_ascii_digit().then(|| acc * 10 + i64::from(b - b'0'))
    })
}

/// UTCTime / GeneralizedTime (Zulu, seconds precision) → epoch milliseconds.
pub fn decode_time(tlv: &Tlv<'_>) -> Result<i64> {
    let c = tlv.content;
    let (year, rest) = match (tlv.tag, c.len()) {
        (tag::UTC_TIME, 13) => {
            let yy = digits(c.get(0..2).unwrap_or_default()).ok_or_else(|| err("bad UTCTime"))?;
            (
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                c.get(2..).unwrap_or_default(),
            )
        }
        (tag::GENERALIZED_TIME, 15) => (
            digits(c.get(0..4).unwrap_or_default()).ok_or_else(|| err("bad GeneralizedTime"))?,
            c.get(4..).unwrap_or_default(),
        ),
        _ => return fail("unsupported time encoding"),
    };
    if rest.last() != Some(&b'Z') {
        return fail("time must be UTC (Z)");
    }
    let field =
        |i: usize| digits(rest.get(i..i + 2).unwrap_or_default()).ok_or_else(|| err("bad time"));
    utc_to_epoch_ms(year, field(0)?, field(2)?, field(4)?, field(6)?, field(8)?)
        .ok_or_else(|| err("time out of range"))
}
