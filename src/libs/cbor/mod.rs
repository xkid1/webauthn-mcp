//! CBOR (RFC 8949) codec.

mod decoder;
mod encoder;

pub use decoder::{decode, decode_first};
pub use encoder::encode;

/// Convert CBOR to JSON for human inspection (bytes → base64url, unsupported → null).
pub fn to_json(value: &crate::types::CborValue) -> serde_json::Value {
    use crate::types::CborValue as C;
    use serde_json::Value as J;
    match value {
        C::Integer(i) => i64::try_from(*i).map_or_else(|_| J::String(i.to_string()), J::from),
        C::Bytes(b) => J::String(crate::utils::base64url::encode(b)),
        C::Text(s) => J::String(s.clone()),
        C::Array(a) => J::Array(a.iter().map(to_json).collect()),
        C::Map(m) => J::Object(
            m.iter()
                .map(|(k, v)| {
                    let key = match k {
                        C::Text(s) => s.clone(),
                        C::Integer(i) => i.to_string(),
                        _ => String::from("?"),
                    };
                    (key, to_json(v))
                })
                .collect(),
        ),
        C::Bool(b) => J::Bool(*b),
        C::Float(f) => serde_json::Number::from_f64(*f).map_or(J::Null, J::Number),
        C::Null | C::Undefined => J::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CborValue as C;

    #[test]
    fn round_trip_and_canonical_order() {
        let value = C::Map(vec![
            (C::Text("bb".into()), C::Integer(1)),
            (C::Text("a".into()), C::Bytes(vec![1, 2, 3])),
            (C::Integer(-1), C::Integer(-300)),
            (
                C::Integer(10),
                C::Array(vec![C::Bool(true), C::Null, C::Integer(1 << 40)]),
            ),
        ]);
        let decoded = decode(&encode(&value)).unwrap();
        let keys: Vec<_> = decoded
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect();
        assert_eq!(
            keys,
            vec![
                C::Integer(10),
                C::Integer(-1),
                C::Text("a".into()),
                C::Text("bb".into())
            ]
        );
        assert_eq!(decoded.get_int(-1), Some(&C::Integer(-300)));
    }

    #[test]
    fn rejects_hostile_input() {
        assert!(decode(&[0x9f, 0xff]).is_err()); // indefinite
        assert!(decode(&[0xc0, 0x00]).is_err()); // tag
        assert!(decode(&[0xa2, 0x01, 0x00, 0x01, 0x00]).is_err()); // duplicate key
        assert!(decode(&[0x00, 0x00]).is_err()); // trailing
        assert_eq!(decode_first(&[0x00, 0x00]).unwrap().1, 1);
        assert!(decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err()); // 4 GiB bstr
        assert!(decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        let mut deep = vec![0x81u8; 40];
        deep.push(0);
        assert!(decode(&deep).is_err());
        assert!(decode(&[0x62, 0xc3, 0x28]).is_err()); // bad utf-8
    }
}
