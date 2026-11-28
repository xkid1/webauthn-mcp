/// CBOR data model (RFC 8949) restricted to what WebAuthn uses.
/// Maps keep insertion order; lookups are linear (maps are tiny).
#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    /// Major types 0 and 1. `i128` covers the full −2⁶⁴ … 2⁶⁴−1 range.
    Integer(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
    Undefined,
    Float(f64),
}

impl CborValue {
    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_integer(&self) -> Option<i128> {
        match self {
            Self::Integer(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Look up an integer-keyed map entry (COSE labels).
    pub fn get_int(&self, key: i128) -> Option<&CborValue> {
        self.as_map()?
            .iter()
            .find(|(k, _)| matches!(k, Self::Integer(i) if *i == key))
            .map(|(_, v)| v)
    }

    /// Look up a text-keyed map entry (attestation objects).
    pub fn get_text(&self, key: &str) -> Option<&CborValue> {
        self.as_map()?
            .iter()
            .find(|(k, _)| matches!(k, Self::Text(s) if s == key))
            .map(|(_, v)| v)
    }
}
