//! Credential revocation and the on-disk credentials file, driven through `RelyingParty`
//! with a real (temporary) file.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use std::path::{Path, PathBuf};

use common::{Alg, Overrides, SoftAuthenticator, config, user, user_with};
use serde_json::{Value, json};
use webauthn_mcp::ErrorCode;
use webauthn_mcp::apps::server_side::{
    ChallengeSource, MAX_CREDENTIALS, MAX_REVOKED, MAX_TOMBSTONED_USERS, RelyingParty,
};
use webauthn_mcp::types::{AuthenticationOptionsInput, StoredCredential};
use webauthn_mcp::utils::{WebAuthnError, base64url, random_bytes};

/// A unique temporary directory removed on drop, even when the test fails.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "webauthn-mcp-store-test-{}",
            base64url::encode(&random_bytes(8).unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("credentials.json")
    }

    /// A credentials path inside a sub-directory that [`Self::remove_data_dir`] can delete.
    fn nested_file(&self) -> PathBuf {
        self.0.join("data").join("credentials.json")
    }

    fn create_data_dir(&self) {
        std::fs::create_dir_all(self.0.join("data")).unwrap();
    }

    /// Make every write to [`Self::nested_file`] fail (its directory is gone).
    fn remove_data_dir(&self) {
        std::fs::remove_dir_all(self.0.join("data")).unwrap();
    }

    /// Names of every file under the temp dir (recursively), relative to it.
    fn all_files(&self) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else {
                    out.push(path.strip_prefix(root).unwrap().display().to_string());
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &self.0, &mut out);
        out.sort();
        out
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn relying_party(path: &Path) -> RelyingParty {
    let mut cfg = config();
    cfg.credentials_file = Some(path.to_path_buf());
    RelyingParty::new(cfg).unwrap()
}

fn register(rp: &mut RelyingParty) -> SoftAuthenticator {
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register_again(rp, &mut auth);
    auth
}

fn register_again(rp: &mut RelyingParty, auth: &mut SoftAuthenticator) {
    let started = rp.start_registration(user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    rp.finish_registration(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        true,
    )
    .unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[cfg(unix)]
fn assert_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn deleted_credential_is_still_revoked_after_reopening_the_file() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let auth = register(&mut rp);
    assert!(rp.credentials_mut().delete(&auth.id()).unwrap());

    let reopened = relying_party(&dir.file());

    assert!(reopened.credentials().is_revoked(&auth.id()));
    assert!(reopened.credentials().get(&auth.id()).is_none());
}

#[test]
fn revoked_id_cannot_be_registered_again_after_reopening_the_file() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let mut auth = register(&mut rp);
    rp.credentials_mut().delete(&auth.id()).unwrap();
    let mut reopened = relying_party(&dir.file());

    let started = reopened.start_registration(user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    let err = reopened
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[test]
fn revoked_id_cannot_sign_in_after_reopening_the_file() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let mut auth = register(&mut rp);
    rp.credentials_mut().delete(&auth.id()).unwrap();
    let mut reopened = relying_party(&dir.file());

    let started = reopened
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, &Overrides::default());
    let err = reopened
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            None,
            None,
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::CredentialNotFound);
}

#[test]
fn deleting_an_unknown_id_does_not_add_a_revocation() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    register(&mut rp);

    let removed = rp.credentials_mut().delete("AQIDBA").unwrap();

    assert!(!removed);
    assert!(!rp.credentials().is_revoked("AQIDBA"));
    assert_eq!(rp.credentials().revoked_count(), 0);
}

#[test]
fn file_is_written_as_version_2_with_the_revoked_ids() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let (kept, gone) = (register(&mut rp), register(&mut rp));
    rp.credentials_mut().delete(&gone.id()).unwrap();

    let file = read_json(&dir.file());

    assert_eq!(file["version"], 2);
    assert_eq!(file["revokedCredentialIds"], json!([gone.id()]));
    let stored_ids: Vec<&str> = file["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["credential"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(stored_ids, [kept.id()]);
}

#[test]
fn version_1_file_loads_and_is_rewritten_as_version_2_on_the_next_write() {
    let dir = TempDir::new();
    // Build the record from a real registration, then hand-write the v1 envelope around it
    // (no `revokedCredentialIds`).
    let mut rp = relying_party(&dir.file());
    let auth = register(&mut rp);
    let record = read_json(&dir.file())["credentials"][0].clone();
    drop(rp);
    let v1 = json!({ "version": 1, "credentials": [record] });
    std::fs::write(dir.file(), v1.to_string()).unwrap();

    let mut rp = relying_party(&dir.file());

    assert!(rp.credentials().get(&auth.id()).is_some());
    assert_eq!(rp.credentials().revoked_count(), 0);
    assert_eq!(
        read_json(&dir.file())["version"],
        1,
        "loading alone does not rewrite"
    );
    assert!(rp.credentials_mut().delete(&auth.id()).unwrap());
    let file = read_json(&dir.file());
    assert_eq!(file["version"], 2);
    assert_eq!(file["revokedCredentialIds"], json!([auth.id()]));
    assert_eq!(file["credentials"], json!([]));
}

#[cfg(unix)]
#[test]
fn credentials_file_is_private_after_a_delete() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let auth = register(&mut rp);
    rp.credentials_mut().delete(&auth.id()).unwrap();

    assert_private(&dir.file());
}

#[cfg(unix)]
#[test]
fn rewritten_version_1_file_is_private() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let auth = register(&mut rp);
    let record = read_json(&dir.file())["credentials"][0].clone();
    drop(rp);
    std::fs::write(
        dir.file(),
        json!({ "version": 1, "credentials": [record] }).to_string(),
    )
    .unwrap();
    let mut rp = relying_party(&dir.file());

    rp.credentials_mut().delete(&auth.id()).unwrap();

    assert_private(&dir.file());
}

// ---------------------------------------------------------------------------
// Shared flows for the sections below
// ---------------------------------------------------------------------------

fn handle(byte: u8) -> String {
    base64url::encode(&[byte; 16])
}

fn caller_credentials_rp(path: &Path) -> RelyingParty {
    let mut cfg = config();
    cfg.credentials_file = Some(path.to_path_buf());
    cfg.allow_caller_credentials = true;
    RelyingParty::new(cfg).unwrap()
}

fn try_register_for(
    rp: &mut RelyingParty,
    auth: &mut SoftAuthenticator,
    owner: &str,
    grant: Option<&str>,
) -> Result<(), WebAuthnError> {
    let started = rp.start_registration(user_with(owner, grant))?;
    let response = auth.register(&started.options, &Overrides::default());
    rp.finish_registration(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        true,
    )
    .map(|_| ())
}

/// A new first credential for `owner`.
fn register_for(rp: &mut RelyingParty, owner: &str) -> SoftAuthenticator {
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    try_register_for(rp, &mut auth, owner, None).unwrap();
    auth
}

fn sign_in_result(
    rp: &mut RelyingParty,
    auth: &mut SoftAuthenticator,
) -> Result<webauthn_mcp::apps::server_side::FinishedAuthentication, WebAuthnError> {
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = auth.authenticate(&started.options, &Overrides::default());
    rp.finish_authentication(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        None,
        None,
    )
}

/// Add a second passkey for `owner` through the grant flow.
fn add_passkey(
    rp: &mut RelyingParty,
    owner: &str,
    existing: &mut SoftAuthenticator,
) -> SoftAuthenticator {
    let grant = sign_in_result(rp, existing)
        .unwrap()
        .enrollment_grant
        .unwrap();
    let mut added = SoftAuthenticator::new(Alg::Es256);
    try_register_for(rp, &mut added, owner, Some(&grant)).unwrap();
    added
}

fn open_error(path: &Path) -> WebAuthnError {
    RelyingParty::new({
        let mut cfg = config();
        cfg.credentials_file = Some(path.to_path_buf());
        cfg
    })
    .map(|_| ())
    .unwrap_err()
}

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

#[test]
fn deleting_the_last_credential_tombstones_the_user_and_the_tombstone_is_on_disk() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let owner = handle(1);
    let auth = register_for(&mut rp, &owner);

    rp.credentials_mut().delete(&auth.id()).unwrap();

    assert!(rp.credentials().is_tombstoned(&owner));
    assert_eq!(read_json(&dir.file())["tombstonedUserIds"], json!([owner]));
}

#[test]
fn tombstone_survives_reopening_the_file() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let owner = handle(1);
    let auth = register_for(&mut rp, &owner);
    rp.credentials_mut().delete(&auth.id()).unwrap();

    let reopened = relying_party(&dir.file());

    assert!(reopened.credentials().is_tombstoned(&owner));
    assert_eq!(reopened.credentials().tombstoned_count(), 1);
}

#[test]
fn deleting_one_of_two_credentials_does_not_tombstone_the_user() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let owner = handle(1);
    let mut first = register_for(&mut rp, &owner);
    let second = add_passkey(&mut rp, &owner, &mut first);

    rp.credentials_mut().delete(&first.id()).unwrap();
    assert!(!rp.credentials().is_tombstoned(&owner));
    rp.credentials_mut().delete(&second.id()).unwrap();

    assert!(rp.credentials().is_tombstoned(&owner));
    assert_eq!(read_json(&dir.file())["tombstonedUserIds"], json!([owner]));
}

#[test]
fn caller_credential_for_a_tombstoned_owner_is_user_handle_mismatch_also_after_reopening() {
    let dir = TempDir::new();
    let mut rp = caller_credentials_rp(&dir.file());
    let owner = handle(1);
    let original = register_for(&mut rp, &owner);
    rp.credentials_mut().delete(&original.id()).unwrap();
    let mut reopened = caller_credentials_rp(&dir.file());
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    let started = reopened
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = attacker.authenticate(&started.options, &Overrides::default());
    let credential = StoredCredential {
        id: attacker.id(),
        public_key: base64url::encode(&attacker.cose_public_key),
        counter: 0,
        transports: vec![],
    };

    let err = reopened
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            Some(credential),
            Some(owner),
            None,
        )
        .map(|_| ())
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::UserHandleMismatch);
}

#[test]
fn tombstoned_user_cannot_enroll_until_the_tombstone_is_cleared_and_clearing_persists() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let owner = handle(1);
    let original = register_for(&mut rp, &owner);
    rp.credentials_mut().delete(&original.id()).unwrap();
    let mut reopened = relying_party(&dir.file());

    let refused = try_register_for(
        &mut reopened,
        &mut SoftAuthenticator::new(Alg::Es256),
        &owner,
        None,
    )
    .unwrap_err();
    let cleared = reopened.credentials_mut().clear_tombstone(&owner).unwrap();
    let cleared_again = reopened.credentials_mut().clear_tombstone(&owner).unwrap();

    assert_eq!(refused.code, ErrorCode::EnrollmentNotAuthorized);
    assert!(cleared);
    assert!(!cleared_again, "nothing left to clear");
    assert_eq!(read_json(&dir.file())["tombstonedUserIds"], json!([]));
    let mut fresh = SoftAuthenticator::new(Alg::Es256);
    try_register_for(&mut reopened, &mut fresh, &owner, None).unwrap();
    assert_eq!(reopened.credentials().list(Some(&owner)).len(), 1);
    assert!(
        reopened.credentials().is_revoked(&original.id()),
        "clearing a tombstone does not un-revoke the deleted credential"
    );
}

#[test]
fn deleting_an_unknown_id_does_not_tombstone_anyone() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    register_for(&mut rp, &handle(1));

    rp.credentials_mut().delete("AQIDBA").unwrap();

    assert_eq!(rp.credentials().tombstoned_count(), 0);
}

// ---------------------------------------------------------------------------
// Durability: a failed write changes nothing and a retry works
// ---------------------------------------------------------------------------

#[test]
fn failed_write_on_delete_is_storage_error_leaves_memory_unchanged_and_the_retry_works() {
    let dir = TempDir::new();
    dir.create_data_dir();
    let mut rp = relying_party(&dir.nested_file());
    let owner = handle(1);
    let auth = register_for(&mut rp, &owner);
    dir.remove_data_dir();

    let err = rp.credentials_mut().delete(&auth.id()).unwrap_err();

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(rp.credentials().get(&auth.id()).is_some());
    assert!(!rp.credentials().is_revoked(&auth.id()));
    assert!(!rp.credentials().is_tombstoned(&owner));
    dir.create_data_dir();
    assert!(
        rp.credentials_mut().delete(&auth.id()).unwrap(),
        "the retry still deletes"
    );
    let reopened = relying_party(&dir.nested_file());
    assert!(reopened.credentials().get(&auth.id()).is_none());
    assert!(reopened.credentials().is_revoked(&auth.id()));
    assert!(reopened.credentials().is_tombstoned(&owner));
}

#[test]
fn failed_write_on_record_use_is_storage_error_and_the_stored_counter_is_unchanged() {
    let dir = TempDir::new();
    dir.create_data_dir();
    let mut rp = relying_party(&dir.nested_file());
    let auth = register_for(&mut rp, &handle(1));
    dir.remove_data_dir();

    let err = rp
        .credentials_mut()
        .record_use(&auth.id(), 9, true, 1234)
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::StorageError);
    let record = rp.credentials().get(&auth.id()).unwrap();
    assert_eq!(record.credential.counter, 0);
    assert_eq!(record.last_used_at_ms, None);
}

#[test]
fn sign_in_whose_counter_cannot_be_persisted_fails_and_the_credential_still_signs_in_after_the_retry()
 {
    let dir = TempDir::new();
    dir.create_data_dir();
    let mut rp = relying_party(&dir.nested_file());
    let mut auth = register_for(&mut rp, &handle(1));
    dir.remove_data_dir();

    let err = sign_in_result(&mut rp, &mut auth).map(|_| ()).unwrap_err();
    dir.create_data_dir();
    let retried = sign_in_result(&mut rp, &mut auth);

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(retried.is_ok(), "{retried:?}");
    assert_eq!(
        rp.credentials().get(&auth.id()).unwrap().credential.counter,
        auth.sign_count
    );
}

#[test]
fn failed_write_on_insert_stores_nothing_and_a_new_registration_works_after_the_retry() {
    let dir = TempDir::new();
    dir.create_data_dir();
    let mut rp = relying_party(&dir.nested_file());
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    dir.remove_data_dir();

    let err = try_register_for(&mut rp, &mut auth, &owner, None).unwrap_err();

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(
        rp.credentials().list(None).is_empty(),
        "a failed write stores nothing"
    );
    dir.create_data_dir();
    try_register_for(&mut rp, &mut auth, &owner, None).unwrap();
    assert_eq!(
        relying_party(&dir.nested_file())
            .credentials()
            .list(None)
            .len(),
        1
    );
}

#[test]
fn failed_write_on_clear_tombstone_keeps_the_tombstone() {
    let dir = TempDir::new();
    dir.create_data_dir();
    let mut rp = relying_party(&dir.nested_file());
    let owner = handle(1);
    let auth = register_for(&mut rp, &owner);
    rp.credentials_mut().delete(&auth.id()).unwrap();
    dir.remove_data_dir();

    let err = rp.credentials_mut().clear_tombstone(&owner).unwrap_err();

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(rp.credentials().is_tombstoned(&owner));
}

#[cfg(unix)]
#[test]
fn failed_rename_removes_its_temporary_file_and_leaves_no_tmp_behind() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let auth = register_for(&mut rp, &handle(1));
    // A directory in place of the file: the temporary file is written, the rename fails.
    std::fs::remove_file(dir.file()).unwrap();
    std::fs::create_dir(dir.file()).unwrap();

    let err = rp.credentials_mut().delete(&auth.id()).unwrap_err();

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(rp.credentials().get(&auth.id()).is_some());
    let leftovers: Vec<String> = dir
        .all_files()
        .into_iter()
        .filter(|name| Path::new(name).extension().is_some_and(|e| e == "tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
}

#[test]
fn successful_writes_leave_no_tmp_files_and_only_the_credentials_file() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    let mut first = register_for(&mut rp, &handle(1));
    let second = add_passkey(&mut rp, &handle(1), &mut first);
    rp.credentials_mut().delete(&second.id()).unwrap();

    assert_eq!(dir.all_files(), ["credentials.json"]);
}

// ---------------------------------------------------------------------------
// Loading a credentials file
// ---------------------------------------------------------------------------

/// A real stored record (as written by the store) for each of `owners`, in order.
fn records_for(owners: &[String]) -> Vec<Value> {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    for owner in owners {
        register_for(&mut rp, owner);
    }
    read_json(&dir.file())["credentials"]
        .as_array()
        .unwrap()
        .clone()
}

fn record_id(record: &Value) -> String {
    record["credential"]["id"].as_str().unwrap().to_owned()
}

fn write_file(dir: &TempDir, value: &Value) {
    std::fs::write(dir.file(), value.to_string()).unwrap();
}

#[test]
fn unsupported_or_malformed_versions_are_refused_whatever_else_the_file_holds() {
    for version in [
        json!(0),
        json!(3),
        json!(300),
        json!("2"),
        json!(null),
        json!(2.5),
        json!(-1),
    ] {
        let dir = TempDir::new();
        write_file(&dir, &json!({ "version": version, "credentials": [] }));

        let err = open_error(&dir.file());

        assert_eq!(err.code, ErrorCode::StorageError, "{version}");
        assert!(
            err.message.contains("Unsupported credentials file version"),
            "{version}: {}",
            err.message
        );
    }
}

#[test]
fn file_without_a_version_is_an_unsupported_version() {
    let dir = TempDir::new();
    write_file(&dir, &json!({ "credentials": [] }));

    let err = open_error(&dir.file());

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(err.message.contains("Unsupported credentials file version"));
}

#[test]
fn version_is_checked_before_the_rest_of_the_layout() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({ "version": 300, "credentials": "not a list", "extra": 1 }),
    );

    let err = open_error(&dir.file());

    assert!(err.message.contains("Unsupported credentials file version"));
}

#[test]
fn unknown_top_level_key_is_refused_without_echoing_file_contents() {
    for version in [1, 2] {
        let dir = TempDir::new();
        write_file(
            &dir,
            &json!({ "version": version, "credentials": [], "secretMarkerKey": "secret-marker-value" }),
        );

        let err = open_error(&dir.file());

        assert_eq!(err.code, ErrorCode::StorageError, "v{version}");
        assert!(
            !err.message.contains("secretMarker") && !err.message.contains("secret-marker"),
            "the error echoes file contents: {}",
            err.message
        );
    }
}

#[test]
fn malformed_json_is_a_storage_error_with_a_position_only() {
    let dir = TempDir::new();
    std::fs::write(dir.file(), "{ \"version\": 2, \"credentials\": [ marker").unwrap();

    let err = open_error(&dir.file());

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(!err.message.contains("marker"), "{}", err.message);
}

#[test]
fn version_2_file_with_tombstoned_user_ids_loads_them() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": [],
            "revokedCredentialIds": [],
            "tombstonedUserIds": [handle(1), handle(2)]
        }),
    );

    let rp = relying_party(&dir.file());

    assert!(rp.credentials().is_tombstoned(&handle(1)));
    assert!(rp.credentials().is_tombstoned(&handle(2)));
    assert!(!rp.credentials().is_tombstoned(&handle(3)));
    assert_eq!(rp.credentials().tombstoned_count(), 2);
}

#[test]
fn version_2_file_without_the_optional_lists_loads() {
    let dir = TempDir::new();
    let records = records_for(&[handle(1)]);
    write_file(&dir, &json!({ "version": 2, "credentials": records }));

    let rp = relying_party(&dir.file());

    assert_eq!(rp.credentials().list(None).len(), 1);
    assert_eq!(rp.credentials().revoked_count(), 0);
    assert_eq!(rp.credentials().tombstoned_count(), 0);
}

#[test]
fn stored_and_revoked_credential_is_dropped_the_revocation_kept_and_the_owner_tombstoned() {
    let dir = TempDir::new();
    let owner = handle(1);
    let records = records_for(std::slice::from_ref(&owner));
    let id = record_id(&records[0]);
    write_file(
        &dir,
        &json!({ "version": 2, "credentials": records, "revokedCredentialIds": [id] }),
    );

    let rp = relying_party(&dir.file());

    assert!(rp.credentials().get(&id).is_none());
    assert!(rp.credentials().is_revoked(&id));
    assert!(rp.credentials().is_tombstoned(&owner));
}

#[test]
fn reconciliation_does_not_tombstone_an_owner_who_keeps_another_credential() {
    let dir = TempDir::new();
    let owner = handle(1);
    // Two records for the SAME owner: register `owner` twice through the store directly.
    let mut rp = relying_party(&dir.file());
    let mut first = register_for(&mut rp, &owner);
    add_passkey(&mut rp, &owner, &mut first);
    let records = read_json(&dir.file())["credentials"].clone();
    let revoked = record_id(&records[0]);
    let kept = record_id(&records[1]);
    drop(rp);
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": records,
            "revokedCredentialIds": [revoked],
            "tombstonedUserIds": [owner]
        }),
    );

    let rp = relying_party(&dir.file());

    assert!(rp.credentials().get(&revoked).is_none());
    assert!(rp.credentials().get(&kept).is_some());
    assert!(
        !rp.credentials().is_tombstoned(&owner),
        "a tombstone for a user with stored credentials is dropped"
    );
}

#[test]
fn reconciliation_is_written_back_on_the_next_change() {
    let dir = TempDir::new();
    let owner = handle(1);
    let records = records_for(std::slice::from_ref(&owner));
    let id = record_id(&records[0]);
    write_file(
        &dir,
        &json!({ "version": 2, "credentials": records, "revokedCredentialIds": [id] }),
    );
    let mut rp = relying_party(&dir.file());

    rp.credentials_mut().clear_tombstone(&owner).unwrap();

    let file = read_json(&dir.file());
    assert_eq!(file["credentials"], json!([]));
    assert_eq!(file["revokedCredentialIds"], json!([id]));
    assert_eq!(file["tombstonedUserIds"], json!([]));
}

#[test]
fn duplicate_credential_ids_are_refused() {
    let dir = TempDir::new();
    let records = records_for(&[handle(1)]);
    write_file(
        &dir,
        &json!({ "version": 2, "credentials": [records[0].clone(), records[0].clone()] }),
    );

    let err = open_error(&dir.file());

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(err.message.contains("duplicate"), "{}", err.message);
}

#[test]
fn a_file_with_more_than_the_maximum_number_of_credentials_is_refused() {
    let dir = TempDir::new();
    let records = records_for(&[handle(1)]);
    let too_many = vec![records[0].clone(); MAX_CREDENTIALS + 1];
    write_file(&dir, &json!({ "version": 2, "credentials": too_many }));

    let err = open_error(&dir.file());

    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(err.message.contains("more than"), "{}", err.message);
}

/// `n` distinct, valid base64url ids (`index` as 4 big-endian bytes).
fn distinct_ids(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| base64url::encode(&u32::try_from(i).unwrap().to_be_bytes()))
        .collect()
}

#[test]
fn revocation_list_in_a_file_is_deduplicated_keeping_the_newest_position() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": [],
            "revokedCredentialIds": ["AQID", "BAUG", "AQID"]
        }),
    );

    let rp = relying_party(&dir.file());

    assert_eq!(rp.credentials().revoked_count(), 2);
    assert!(rp.credentials().is_revoked("AQID"));
    assert!(rp.credentials().is_revoked("BAUG"));
}

/// Open a relying party on `path` and return the error it fails with.
fn opened_error_leaves_file_untouched(dir: &TempDir) -> WebAuthnError {
    let before = std::fs::read(dir.file()).unwrap();
    let err = open_error(&dir.file());
    assert_eq!(
        std::fs::read(dir.file()).unwrap(),
        before,
        "refusing a file must not rewrite it"
    );
    assert_eq!(
        dir.all_files(),
        ["credentials.json"],
        "nothing else is written"
    );
    err
}

#[test]
fn file_with_a_revocation_list_over_the_cap_is_refused_and_not_rewritten() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": [],
            "revokedCredentialIds": distinct_ids(MAX_REVOKED + 1)
        }),
    );

    let err = opened_error_leaves_file_untouched(&dir);

    assert_eq!(err.code, ErrorCode::StoreLimitReached);
}

#[test]
fn file_with_a_tombstone_list_over_the_cap_is_refused_and_not_rewritten() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": [],
            "tombstonedUserIds": distinct_ids(MAX_TOMBSTONED_USERS + 1)
        }),
    );

    let err = opened_error_leaves_file_untouched(&dir);

    assert_eq!(err.code, ErrorCode::StoreLimitReached);
}

#[test]
fn file_with_lists_exactly_at_the_caps_loads() {
    let dir = TempDir::new();
    write_file(
        &dir,
        &json!({
            "version": 2,
            "credentials": [],
            "revokedCredentialIds": distinct_ids(MAX_REVOKED),
            "tombstonedUserIds": distinct_ids(MAX_TOMBSTONED_USERS)
        }),
    );

    let rp = relying_party(&dir.file());

    assert_eq!(rp.credentials().revoked_count(), MAX_REVOKED);
    assert_eq!(rp.credentials().tombstoned_count(), MAX_TOMBSTONED_USERS);
}

#[test]
fn duplicates_that_push_a_list_over_the_cap_are_deduplicated_before_the_cap_applies() {
    let dir = TempDir::new();
    let mut ids = distinct_ids(MAX_REVOKED);
    ids.push(ids[0].clone());
    write_file(
        &dir,
        &json!({ "version": 2, "credentials": [], "revokedCredentialIds": ids }),
    );

    let rp = relying_party(&dir.file());

    assert_eq!(rp.credentials().revoked_count(), MAX_REVOKED);
}

#[test]
fn delete_with_a_full_revocation_list_is_refused_and_clear_revocation_lets_it_succeed() {
    let dir = TempDir::new();
    let fillers = distinct_ids(MAX_REVOKED);
    write_file(
        &dir,
        &json!({ "version": 2, "credentials": [], "revokedCredentialIds": fillers }),
    );
    let mut rp = relying_party(&dir.file());
    let owner = handle(1);
    let auth = register_for(&mut rp, &owner);
    let file_before = std::fs::read(dir.file()).unwrap();

    let err = rp.credentials_mut().delete(&auth.id()).unwrap_err();

    assert_eq!(err.code, ErrorCode::StoreLimitReached);
    assert!(rp.credentials().get(&auth.id()).is_some());
    assert!(!rp.credentials().is_revoked(&auth.id()));
    assert!(!rp.credentials().is_tombstoned(&owner));
    assert_eq!(rp.credentials().revoked_count(), MAX_REVOKED);
    assert_eq!(std::fs::read(dir.file()).unwrap(), file_before);

    assert!(rp.credentials_mut().clear_revocation(&fillers[0]).unwrap());
    assert!(
        !rp.credentials_mut().clear_revocation(&fillers[0]).unwrap(),
        "already pruned"
    );
    assert!(rp.credentials_mut().delete(&auth.id()).unwrap());

    let reopened = relying_party(&dir.file());
    assert!(reopened.credentials().is_revoked(&auth.id()));
    assert!(!reopened.credentials().is_revoked(&fillers[0]));
    assert!(reopened.credentials().is_tombstoned(&owner));
    assert_eq!(reopened.credentials().revoked_count(), MAX_REVOKED);
}

#[test]
fn clear_revocation_of_an_unlisted_id_changes_nothing() {
    let dir = TempDir::new();
    let mut rp = relying_party(&dir.file());
    register_for(&mut rp, &handle(1));

    assert!(!rp.credentials_mut().clear_revocation("AQIDBA").unwrap());
}

// ---------------------------------------------------------------------------
// Tombstone list saturation (a victim must stay protected)
// ---------------------------------------------------------------------------

/// A file holding `victim` as the OLDEST tombstone, padded with fillers up to the cap.
/// Returns the filler ids.
fn saturate_tombstones(dir: &TempDir, victim: &str) -> Vec<String> {
    let mut file = read_json(&dir.file());
    let mut list: Vec<Value> = file["tombstonedUserIds"].as_array().unwrap().clone();
    assert_eq!(list, [json!(victim)], "the victim is tombstoned first");
    let fillers = distinct_ids(MAX_TOMBSTONED_USERS - 1);
    list.extend(fillers.iter().map(|f| json!(f)));
    file["tombstonedUserIds"] = json!(list);
    write_file(dir, &file);
    fillers
}

#[test]
fn full_tombstone_list_refuses_a_delete_that_needs_a_tombstone_and_keeps_the_victim_protected() {
    let dir = TempDir::new();
    let (victim, other) = (handle(1), handle(2));
    let mut rp = caller_credentials_rp(&dir.file());
    let victim_auth = register_for(&mut rp, &victim);
    rp.credentials_mut().delete(&victim_auth.id()).unwrap();
    let other_auth = register_for(&mut rp, &other);
    drop(rp);
    let fillers = saturate_tombstones(&dir, &victim);
    let mut rp = caller_credentials_rp(&dir.file());
    let file_before = std::fs::read(dir.file()).unwrap();

    let refused = rp.credentials_mut().delete(&other_auth.id()).unwrap_err();

    assert_eq!(refused.code, ErrorCode::StoreLimitReached);
    assert!(rp.credentials().get(&other_auth.id()).is_some());
    assert!(!rp.credentials().is_revoked(&other_auth.id()));
    assert_eq!(std::fs::read(dir.file()).unwrap(), file_before);
    // The victim was not evicted to make room: still refused for enrollment ...
    assert!(rp.credentials().is_tombstoned(&victim));
    let enroll = try_register_for(
        &mut rp,
        &mut SoftAuthenticator::new(Alg::Es256),
        &victim,
        None,
    )
    .unwrap_err();
    assert_eq!(enroll.code, ErrorCode::EnrollmentNotAuthorized);
    // ... and for a caller-supplied credential claim.
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    let started = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let response = attacker.authenticate(&started.options, &Overrides::default());
    let credential = StoredCredential {
        id: attacker.id(),
        public_key: base64url::encode(&attacker.cose_public_key),
        counter: 0,
        transports: vec![],
    };
    let claim = rp
        .finish_authentication(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            Some(credential),
            Some(victim.clone()),
            None,
        )
        .map(|_| ())
        .unwrap_err();
    assert_eq!(claim.code, ErrorCode::UserHandleMismatch);

    // Pruning room for someone else lets the delete succeed again; the victim stays.
    assert!(rp.credentials_mut().clear_tombstone(&fillers[0]).unwrap());
    assert!(rp.credentials_mut().delete(&other_auth.id()).unwrap());
    assert!(rp.credentials().is_tombstoned(&victim));
    assert!(rp.credentials().is_tombstoned(&other));
    assert_eq!(rp.credentials().tombstoned_count(), MAX_TOMBSTONED_USERS);
}

#[test]
fn full_tombstone_list_still_allows_deleting_a_credential_that_needs_no_new_tombstone() {
    let dir = TempDir::new();
    let (victim, other) = (handle(1), handle(2));
    let mut rp = relying_party(&dir.file());
    let victim_auth = register_for(&mut rp, &victim);
    rp.credentials_mut().delete(&victim_auth.id()).unwrap();
    let mut first = register_for(&mut rp, &other);
    let second = add_passkey(&mut rp, &other, &mut first);
    drop(rp);
    saturate_tombstones(&dir, &victim);
    let mut rp = relying_party(&dir.file());

    let removed = rp.credentials_mut().delete(&second.id()).unwrap();

    assert!(
        removed,
        "the user keeps another credential, so no tombstone is needed"
    );
    assert!(rp.credentials().get(&first.id()).is_some());
    assert_eq!(rp.credentials().tombstoned_count(), MAX_TOMBSTONED_USERS);
}
