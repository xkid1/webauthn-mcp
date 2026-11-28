//! COSE keys and algorithms (RFC 9052 / 9053).

mod algorithms;
mod key;

pub use algorithms::{CoseAlgorithm, crv, kty, label};
pub use key::{CosePublicKey, MAX_COSE_KEY_BYTES, parse_cose_key, parse_cose_key_value};
