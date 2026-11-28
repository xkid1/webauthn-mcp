use std::fmt;

use crate::types::ErrorCode;

/// The single error type of this crate. Messages are developer-facing and never
/// contain secret material (challenges, keys, signatures, user handles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnError {
    pub code: ErrorCode,
    pub message: String,
}

impl WebAuthnError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WebAuthnError {}

pub type Result<T, E = WebAuthnError> = std::result::Result<T, E>;

/// `ensure!(cond, Code, "message")` – early-return a `WebAuthnError` unless `cond` holds.
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $code:ident, $($msg:tt)+) => {
        if !($cond) {
            return Err($crate::utils::WebAuthnError::new(
                $crate::types::ErrorCode::$code,
                format!($($msg)+),
            ));
        }
    };
}

/// `fail!(Code, "message")` – construct an `Err(WebAuthnError)`.
#[macro_export]
macro_rules! fail {
    ($code:ident, $($msg:tt)+) => {
        Err($crate::utils::WebAuthnError::new($crate::types::ErrorCode::$code, format!($($msg)+)))
    };
}
