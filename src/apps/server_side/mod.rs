//! Relying-party side: configuration, options generation, §7.1 / §7.2 verification, stores.

pub mod authentication;
pub mod ceremony_store;
pub mod config;
pub mod credential_store;
pub mod enrollment_grant;
pub mod inspect;
pub mod registration;
pub mod relying_party;
pub mod response;
mod security_log;
#[cfg(test)]
mod test_support;

pub use authentication::{
    AuthenticationCheck, generate_authentication_options, verify_authentication_response,
};
pub use ceremony_store::{CeremonyKind, CeremonyStore, PendingCeremony};
pub use config::{
    DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, ResolvedConfig, load_config, resolve,
};
pub use credential_store::{
    CredentialRecord, CredentialStore, MAX_CREDENTIALS, MAX_REVOKED, MAX_TOMBSTONED_USERS,
};
pub use enrollment_grant::{
    ENROLLMENT_GRANT_BYTES, ENROLLMENT_GRANT_TTL_MS, EnrollmentGrantStore,
    MAX_PENDING_ENROLLMENT_GRANTS, RedeemedGrant,
};
pub use registration::{
    MAX_DISPLAY_NAME_CHARS, MAX_USER_NAME_CHARS, generate_registration_options,
    verify_registration_response,
};
pub use relying_party::{
    ChallengeSource, FinishedAuthentication, FinishedRegistration, MAX_EXPLICIT_CHALLENGE_BYTES,
    MIN_EXPLICIT_CHALLENGE_BYTES, RelyingParty, StartedAuthentication, StartedRegistration,
};
