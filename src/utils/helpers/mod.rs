pub mod base64url;
pub mod bytes;
pub mod crypto;
pub mod errors;
pub mod guards;
pub mod time;
pub mod user_handle;

pub use base64url::validate_base64url_bytes;
pub use bytes::{format_uuid, from_hex, timing_safe_eq, to_fingerprint, to_hex};
pub use crypto::{random_bytes, sha256};
pub use errors::{Result, WebAuthnError};
pub use guards::{
    is_android_origin, is_dns_label, is_host_within_rp_id, is_valid_origin, is_valid_rp_id,
    origin_host,
};
pub use time::{now_ms, utc_to_epoch_ms};
pub use user_handle::{MAX_USER_HANDLE_BYTES, user_handles_equal, validate_user_handle};
