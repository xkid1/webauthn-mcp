//! The credentials file: persistence across restarts, file safety and what happens when the
//! file is bad. These tests need host files, so they are skipped (with a note) when the server
//! runs from `WEBAUTHN_MCP_CMD` unless `WEBAUTHN_MCP_E2E_HOST_FILES=1`.

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::process::{Client, ServerOptions, TempDir, host_files_available, run_cli};
use crate::flows::{
    authenticator, config, delete, first_passkey, grant_from_sign_in, list, register, sign_in,
};

const TEN_THOUSAND_AND_ONE: usize = 10_001;

fn options_for(dir: &TempDir) -> ServerOptions {
    ServerOptions::new().env(
        "WEBAUTHN_CREDENTIALS_FILE",
        &dir.path_str("credentials.json"),
    )
}

fn read_file(dir: &TempDir) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("credentials.json")).unwrap()).unwrap()
}

fn ids(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| webauthn_mcp::utils::base64url::encode(&u32::try_from(i).unwrap().to_be_bytes()))
        .collect()
}

macro_rules! needs_host_files {
    ($name:literal) => {
        if !host_files_available($name) {
            return;
        }
    };
}

#[test]
fn a_passkey_registered_before_a_restart_signs_in_after_it() {
    needs_host_files!("a_passkey_registered_before_a_restart_signs_in_after_it");
    let dir = TempDir::new("persist");
    let mut auth = authenticator();
    let mut first = Client::spawn(&options_for(&dir));
    let owner = first_passkey(&mut first, &mut auth);
    assert_eq!(sign_in(&mut first, &mut auth).ok()["newCounter"], 1);
    let old_grant = grant_from_sign_in(&mut first, &mut auth);
    assert!(first.finish(Duration::from_secs(2)).status.success());

    let mut second = Client::spawn(&options_for(&dir));
    let listed = list(&mut second, Some(&owner));
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["persistent"], true);
    assert_eq!(config(&mut second)["persistentCredentialStore"], true);
    let signed_in = sign_in(&mut second, &mut auth).ok();

    assert_eq!(signed_in["userId"], owner);
    assert_eq!(
        signed_in["newCounter"], 3,
        "the counter survived (1, then the grant sign-in, then this)"
    );
    let stale = register(
        &mut second,
        &mut authenticator(),
        Some(&owner),
        Some(&old_grant),
    );
    stale.expect_error("ENROLLMENT_NOT_AUTHORIZED");
    second.finish(Duration::from_secs(2));
}

#[test]
fn a_replayed_old_assertion_counter_is_refused_after_a_restart() {
    needs_host_files!("a_replayed_old_assertion_counter_is_refused_after_a_restart");
    let dir = TempDir::new("persist-counter");
    let mut auth = authenticator();
    let mut first = Client::spawn(&options_for(&dir));
    first_passkey(&mut first, &mut auth);
    sign_in(&mut first, &mut auth).ok();
    sign_in(&mut first, &mut auth).ok();
    first.finish(Duration::from_secs(2));

    let mut second = Client::spawn(&options_for(&dir));
    auth.sign_count = 0; // an authenticator that went back in time (a clone)
    let reply = sign_in(&mut second, &mut auth);

    reply.expect_error("COUNTER_REGRESSION");
    second.finish(Duration::from_secs(2));
}

#[test]
fn deletions_revocations_and_tombstones_survive_a_restart() {
    needs_host_files!("deletions_revocations_and_tombstones_survive_a_restart");
    let dir = TempDir::new("persist-delete");
    let mut auth = authenticator();
    let mut first = Client::spawn(&options_for(&dir));
    let owner = first_passkey(&mut first, &mut auth);
    delete(&mut first, &auth).ok();
    first.finish(Duration::from_secs(2));

    let file = read_file(&dir);
    assert_eq!(file["version"], 2);
    assert_eq!(file["revokedCredentialIds"], json!([auth.id()]));
    assert_eq!(file["tombstonedUserIds"], json!([owner]));
    assert_eq!(file["credentials"], json!([]));

    let mut second = Client::spawn(&options_for(&dir));
    assert_eq!(config(&mut second)["revokedCredentials"], 1);
    sign_in(&mut second, &mut auth).expect_error("CREDENTIAL_NOT_FOUND");
    register(&mut second, &mut authenticator(), Some(&owner), None)
        .expect_error("ENROLLMENT_NOT_AUTHORIZED");
    register(&mut second, &mut auth, None, None).expect_error("INVALID_INPUT");
    second.finish(Duration::from_secs(2));
}

#[cfg(unix)]
#[test]
fn credentials_file_is_private_and_no_temporary_files_remain() {
    use std::os::unix::fs::PermissionsExt;
    needs_host_files!("credentials_file_is_private_and_no_temporary_files_remain");
    let dir = TempDir::new("persist-mode");
    let mut client = Client::spawn(&options_for(&dir));
    let mut auth = authenticator();
    first_passkey(&mut client, &mut auth);
    sign_in(&mut client, &mut auth).ok();
    delete(&mut client, &auth).ok();
    client.finish(Duration::from_secs(2));

    let mode = std::fs::metadata(dir.join("credentials.json"))
        .unwrap()
        .permissions()
        .mode();

    assert_eq!(mode & 0o777, 0o600);
    let names: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["credentials.json"]);
}

#[test]
fn credentials_file_set_in_the_config_file_works_like_the_environment_variable() {
    needs_host_files!(
        "credentials_file_set_in_the_config_file_works_like_the_environment_variable"
    );
    let dir = TempDir::new("persist-cfg");
    std::fs::write(
        dir.join("config.json"),
        json!({
            "rpId": "example.com", "rpName": "Example", "origins": ["https://example.com"],
            "credentialsFile": dir.path_str("from-config.json")
        })
        .to_string(),
    )
    .unwrap();
    let options = ServerOptions::bare()
        .arg("--config")
        .arg(&dir.path_str("config.json"));
    let mut client = Client::spawn(&options);

    first_passkey(&mut client, &mut authenticator());
    client.finish(Duration::from_secs(2));

    assert!(dir.join("from-config.json").exists());
}

#[test]
fn a_missing_credentials_file_starts_empty_and_is_created_on_the_first_change() {
    needs_host_files!("a_missing_credentials_file_starts_empty_and_is_created_on_the_first_change");
    let dir = TempDir::new("persist-new");
    let mut client = Client::spawn(&options_for(&dir));
    assert_eq!(list(&mut client, None)["count"], 0);
    assert!(
        !dir.join("credentials.json").exists(),
        "reading creates nothing"
    );

    first_passkey(&mut client, &mut authenticator());

    assert!(dir.join("credentials.json").exists());
    client.finish(Duration::from_secs(2));
    let names: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["credentials.json"], "no temporary file is left");
}

#[test]
fn bad_credentials_files_stop_startup_with_exit_78_a_clear_message_and_a_clean_stdout() {
    needs_host_files!("bad_credentials_files_stop_startup_with_exit_78");
    let cases: Vec<(&str, String, &str)> = vec![
        ("not json", "{ definitely not json".to_owned(), "Corrupt credentials file"),
        ("unsupported version", json!({ "version": 300, "credentials": [] }).to_string(), "Unsupported credentials file version"),
        ("unknown key", json!({ "version": 2, "credentials": [], "extra": 1 }).to_string(), "Corrupt credentials file"),
        (
            "revocation list over the cap",
            json!({ "version": 2, "credentials": [], "revokedCredentialIds": ids(TEN_THOUSAND_AND_ONE) }).to_string(),
            "revoked",
        ),
        (
            "tombstone list over the cap",
            json!({ "version": 2, "credentials": [], "tombstonedUserIds": ids(TEN_THOUSAND_AND_ONE) }).to_string(),
            "tombstone",
        ),
    ];

    for (label, body, fragment) in cases {
        let dir = TempDir::new("persist-bad");
        std::fs::write(dir.join("credentials.json"), &body).unwrap();

        let run = run_cli(&options_for(&dir));

        assert_eq!(run.code, Some(78), "{label}: {run:?}");
        assert_eq!(run.stdout, "", "{label}: stdout noise");
        assert!(
            run.stderr.contains(fragment),
            "{label}: the message does not say what is wrong ({fragment}): {}",
            run.stderr
        );
        assert!(!run.stderr.contains("panicked"), "{label}: {}", run.stderr);
        assert_eq!(
            std::fs::read_to_string(dir.join("credentials.json")).unwrap(),
            body,
            "{label}: the bad file must be left untouched"
        );
    }
}

#[test]
fn credentials_path_in_a_missing_directory_stops_startup_with_exit_78_and_creates_nothing() {
    needs_host_files!("credentials_path_in_a_missing_directory_stops_startup");
    let dir = TempDir::new("persist-nodir");
    let path = dir.path_str("missing-dir/credentials.json");

    let run = run_cli(&ServerOptions::new().env("WEBAUTHN_CREDENTIALS_FILE", &path));

    assert_eq!(run.code, Some(78), "{run:?}");
    assert_eq!(run.stdout, "", "stdout noise");
    assert!(run.stderr.contains("STORAGE_ERROR"), "{}", run.stderr);
    assert!(
        run.stderr.contains("directory is not writable"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("panicked"), "{}", run.stderr);
    assert!(!dir.join("missing-dir").exists(), "nothing may be created");
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn check_config_with_an_unwritable_credentials_path_exits_78_too() {
    needs_host_files!("check_config_with_an_unwritable_credentials_path_exits_78_too");
    let dir = TempDir::new("persist-check");
    let path = dir.path_str("missing-dir/credentials.json");

    let run = run_cli(
        &ServerOptions::new()
            .env("WEBAUTHN_CREDENTIALS_FILE", &path)
            .arg("--check-config"),
    );

    assert_eq!(run.code, Some(78), "{run:?}");
    assert_eq!(run.stdout, "");
    assert!(run.stderr.contains("not writable"), "{}", run.stderr);
}

#[test]
fn check_config_with_a_writable_directory_exits_zero_and_writes_nothing() {
    needs_host_files!("check_config_with_a_writable_directory_exits_zero_and_writes_nothing");
    let dir = TempDir::new("persist-check-ok");

    let run = run_cli(&options_for(&dir).arg("--check-config"));

    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        0,
        "no probe file left"
    );
}
