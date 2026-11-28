//! CTAP2-canonical CBOR encoder (definite lengths, shortest integers, sorted map keys).
//! Used for tooling and the test software authenticator.

use crate::types::CborValue;

/// Additional-information values for 1-, 2-, 4- and 8-byte arguments.
const AI_U8: u8 = 0x18;
const AI_U16: u8 = 0x19;
const AI_U32: u8 = 0x1a;
const AI_U64: u8 = 0x1b;

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => out.push(m | u8::try_from(value).unwrap_or(0)),
        24..=0xff => out.extend_from_slice(&[m | AI_U8, bytes[7]]),
        0x100..=0xffff => out.extend_from_slice(&[m | AI_U16, bytes[6], bytes[7]]),
        0x1_0000..=0xffff_ffff => {
            out.push(m | AI_U32);
            out.extend_from_slice(bytes.get(4..).unwrap_or_default());
        }
        _ => {
            out.push(m | AI_U64);
            out.extend_from_slice(&bytes);
        }
    }
}

fn write(out: &mut Vec<u8>, value: &CborValue) {
    match value {
        CborValue::Integer(i) if *i >= 0 => head(out, 0, u64::try_from(*i).unwrap_or(u64::MAX)),
        CborValue::Integer(i) => head(out, 1, u64::try_from(-1 - *i).unwrap_or(u64::MAX)),
        CborValue::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            head(out, 4, items.len() as u64);
            for item in items {
                write(out, item);
            }
        }
        CborValue::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (encode(k), encode(v)))
                .collect();
            encoded.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
            head(out, 5, encoded.len() as u64);
            for (k, v) in encoded {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Undefined => out.push(0xf7),
        CborValue::Float(f) => {
            out.push(0xfb);
            out.extend_from_slice(&f.to_be_bytes());
        }
    }
}

pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value);
    out
}
