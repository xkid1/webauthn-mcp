//! Hardened CBOR decoder for the WebAuthn subset.
//!
//! - every length is checked against remaining input before allocating
//! - nesting depth and total item count are bounded
//! - indefinite lengths, tags, reserved encodings and half floats are rejected
//! - duplicate map keys and non-integer/text keys are rejected
//! - [`decode`] rejects trailing bytes

use crate::types::{CborValue, ErrorCode};
use crate::utils::{Result, WebAuthnError};

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 4096;

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn fail<T>(&self, message: &str) -> Result<T> {
        Err(WebAuthnError::new(
            ErrorCode::CborError,
            format!("CBOR: {message} at offset {}", self.offset),
        ))
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.remaining() {
            return self.fail("unexpected end of input");
        }
        let end = self.offset + len;
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return self.fail("unexpected end of input");
        };
        self.offset = end;
        Ok(slice)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?.first().copied().unwrap_or(0))
    }

    fn argument(&mut self, info: u8) -> Result<u64> {
        match info {
            0..=23 => Ok(u64::from(info)),
            24 => Ok(u64::from(self.byte()?)),
            25 => Ok(self
                .take(2)?
                .iter()
                .fold(0, |acc, &b| (acc << 8) | u64::from(b))),
            26 => Ok(self
                .take(4)?
                .iter()
                .fold(0, |acc, &b| (acc << 8) | u64::from(b))),
            27 => Ok(self
                .take(8)?
                .iter()
                .fold(0, |acc, &b| (acc << 8) | u64::from(b))),
            31 => self.fail("indefinite-length items are not allowed"),
            _ => self.fail("reserved additional information"),
        }
    }

    fn length(&mut self, info: u8) -> Result<usize> {
        let value = self.argument(info)?;
        match usize::try_from(value) {
            Ok(len) if len <= self.remaining() => Ok(len),
            _ => self.fail("length exceeds input"),
        }
    }

    fn value(&mut self, depth: usize) -> Result<CborValue> {
        if depth > MAX_DEPTH {
            return self.fail("maximum nesting depth exceeded");
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return self.fail("maximum item count exceeded");
        }
        let initial = self.byte()?;
        let info = initial & 0x1f;
        match initial >> 5 {
            0 => Ok(CborValue::Integer(i128::from(self.argument(info)?))),
            1 => Ok(CborValue::Integer(-1 - i128::from(self.argument(info)?))),
            2 => {
                let len = self.length(info)?;
                Ok(CborValue::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = self.length(info)?;
                let raw = self.take(len)?;
                match std::str::from_utf8(raw) {
                    Ok(s) => Ok(CborValue::Text(s.to_owned())),
                    Err(_) => self.fail("invalid UTF-8 in text string"),
                }
            }
            4 => {
                let count = self.length(info)?;
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    out.push(self.value(depth + 1)?);
                }
                Ok(CborValue::Array(out))
            }
            5 => {
                let count = self.length(info)?;
                if count.saturating_mul(2) > self.remaining() {
                    return self.fail("map longer than input");
                }
                let mut out: Vec<(CborValue, CborValue)> = Vec::with_capacity(count);
                for _ in 0..count {
                    let key = self.value(depth + 1)?;
                    if !matches!(key, CborValue::Integer(_) | CborValue::Text(_)) {
                        return self.fail("only integer and text map keys are supported");
                    }
                    if out.iter().any(|(k, _)| *k == key) {
                        return self.fail("duplicate map key");
                    }
                    let value = self.value(depth + 1)?;
                    out.push((key, value));
                }
                Ok(CborValue::Map(out))
            }
            6 => self.fail("tags are not supported"),
            _ => self.simple(info),
        }
    }

    fn simple(&mut self, info: u8) -> Result<CborValue> {
        match info {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            23 => Ok(CborValue::Undefined),
            26 => {
                let b = self.take(4)?;
                let arr: [u8; 4] = b
                    .try_into()
                    .map_err(|_| WebAuthnError::new(ErrorCode::CborError, "CBOR: bad f32"))?;
                Ok(CborValue::Float(f64::from(f32::from_be_bytes(arr))))
            }
            27 => {
                let b = self.take(8)?;
                let arr: [u8; 8] = b
                    .try_into()
                    .map_err(|_| WebAuthnError::new(ErrorCode::CborError, "CBOR: bad f64"))?;
                Ok(CborValue::Float(f64::from_be_bytes(arr)))
            }
            _ => self.fail("unsupported simple value"),
        }
    }
}

/// Decode the first item; returns the value and the number of bytes consumed.
pub fn decode_first(bytes: &[u8]) -> Result<(CborValue, usize)> {
    let mut reader = Reader {
        bytes,
        offset: 0,
        items: 0,
    };
    let value = reader.value(0)?;
    Ok((value, reader.offset))
}

/// Decode exactly one item; trailing bytes are an error.
pub fn decode(bytes: &[u8]) -> Result<CborValue> {
    let (value, len) = decode_first(bytes)?;
    if len != bytes.len() {
        return Err(WebAuthnError::new(
            ErrorCode::CborError,
            "CBOR: unexpected trailing bytes",
        ));
    }
    Ok(value)
}
