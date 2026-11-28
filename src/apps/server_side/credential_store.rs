//! Registered-credential store: in memory, optionally persisted to a JSON file.
//!
//! Deleting a credential records its ID in a bounded revocation list, so the relying party can
//! refuse that ID on every authentication path and refuse to register it again. Deleting a
//! user's last credential also records the user handle in a bounded tombstone list, so the
//! user still counts as "has credentials" for the caller-credential and enrollment policies
//! (see [`MAX_TOMBSTONED_USERS`]).
//!
//! # Store limits fail closed
//!
//! Both lists are bounded, and neither ever evicts an entry: evicting a tombstone would turn
//! a deleted user back into a "new" user anyone can enroll for, and evicting a revocation would
//! make a deleted credential ID usable again. When a `delete` would need a slot in a full list,
//! it is refused with `STORE_LIMIT_REACHED` and nothing changes; an operator prunes the list
//! with [`CredentialStore::clear_tombstone`] / [`CredentialStore::clear_revocation`] (library
//! only, never MCP tools). A file whose lists exceed the bounds is refused on load.
//!
//! Security events (deletions, tombstones, operator prunes, limit refusals) are logged to
//! stderr with fingerprinted identifiers only.
//!
//! # Durability
//!
//! Every change builds the complete new state, writes it to disk and only then replaces the
//! in-memory state. When the write fails, memory is left exactly as it was and the call
//! returns `STORAGE_ERROR`, so memory and file never diverge and the call can be retried
//! (a retried `delete` still deletes and revokes).
//!
//! The file is replaced atomically: the new content goes to a fresh, randomly named file in
//! the same directory (`<file>.<random>.tmp`), created exclusively (`O_EXCL`: an existing path
//! or symlink is never reused or followed) with mode 0600 on Unix, written and `fsync`ed, then
//! renamed over the target; on Unix the directory is `fsync`ed afterwards. A failed write
//! removes its temporary file, and [`CredentialStore::open`] removes temporary files that a
//! crash left behind (only names matching that exact pattern). One process per file: the
//! store does not lock it.
//!
//! **Windows:** the 0600 mode is Unix only. On Windows the file inherits the ACL of its
//! directory, so keep the credentials file in a directory only the server's account can read.
//!
//! # File format
//!
//! Version 2 (`revokedCredentialIds` and `tombstonedUserIds` oldest first, both optional when
//! reading):
//!
//! ```json
//! {
//!   "version": 2,
//!   "credentials": [ … ],
//!   "revokedCredentialIds": ["AQID", "BAUG"],
//!   "tombstonedUserIds": ["YWxpY2U"]
//! }
//! ```
//!
//! Version 1 files (`version` and `credentials` only) still load and are rewritten as
//! version 2 on the next change. Version 2 is written even when both lists are empty, so a
//! build that predates the revocation list refuses the file instead of silently dropping
//! revocations on its next write. (A 0.1.x build reads version 2 but does not know
//! `tombstonedUserIds`, and would drop it on its next write.)
//!
//! Loading is strict:
//! - `version` is read first; anything but the integers 1 and 2 (a missing version, `300`, a
//!   string, …) is "Unsupported credentials file version", whatever the rest looks like.
//! - Unknown top-level keys are rejected, so nothing in the file is silently dropped when the
//!   store rewrites it.
//! - Errors report a position only, never file contents (they may hold user names).
//! - More than [`MAX_CREDENTIALS`] credentials, or a duplicate credential ID, is refused.
//! - The revocation and tombstone lists are deduplicated (keeping the newest position). If
//!   either then exceeds [`MAX_REVOKED`] / [`MAX_TOMBSTONED_USERS`], the file is refused
//!   (`STORE_LIMIT_REACHED`) rather than trimmed: trimming would silently forget deletions.
//! - A credential that is both stored and revoked (a hand-edited or partially restored file)
//!   is treated as deleted: the record is dropped, the revocation kept, and its user is
//!   tombstoned if that leaves them without credentials. A tombstone for a user who has stored
//!   credentials is dropped. The file itself is rewritten on the next change.

use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::security_log::{SecurityEvent, log_event};
use crate::types::map_only::map_only_struct;
use crate::types::{Base64Url, ErrorCode, RegisteredCredential, StoredCredential};
use crate::utils::{Result, WebAuthnError, random_bytes, timing_safe_eq, to_hex};

/// Most credentials held by one store (also the most accepted when loading a file).
pub const MAX_CREDENTIALS: usize = 100_000;

/// Most deleted credential IDs remembered.
///
/// The list is bounded so a caller that can delete credentials cannot grow the file and the
/// per-authentication lookup without limit. It never evicts (an evicted ID could be registered
/// again, or used as a caller-supplied credential): when it is full, `delete` is refused with
/// `STORE_LIMIT_REACHED` until an operator prunes entries with
/// [`CredentialStore::clear_revocation`]. Trade-off: a saturated list blocks deletions (which
/// is visible and fixable) instead of silently weakening revocation. 10 000 entries cover far
/// more deletions than a typical deployment performs between prunes, at roughly
/// 10 000 × (credential ID length) bytes of file and memory.
pub const MAX_REVOKED: usize = 10_000;

/// Most tombstoned users remembered.
///
/// A tombstone marks a user whose last credential was deleted. It keeps that user from being
/// claimed with an arbitrary key: a caller-supplied credential is refused for them, and a new
/// registration for them is refused too (a grant would need a stored credential to sign in
/// with, which they no longer have), until an operator calls
/// [`CredentialStore::clear_tombstone`].
///
/// The list is bounded like [`MAX_REVOKED`], so deletions cannot grow the file and the
/// per-request lookup without limit, and it never evicts either: an evicted user would count
/// as never seen, so anyone could enroll a key for them without a grant (or, with
/// `allowCallerCredentials` on, claim them with a caller-supplied credential). When it is
/// full, a `delete` that would tombstone another user is refused with `STORE_LIMIT_REACHED`
/// until an operator prunes entries with [`CredentialStore::clear_tombstone`]. 10 000 users
/// is about 10 000 × (user handle length, at most 86 characters) bytes of file and memory.
pub const MAX_TOMBSTONED_USERS: usize = 10_000;

/// Version written by [`CredentialStore`]. Versions 1 and 2 are read.
const FILE_VERSION: u8 = 2;

/// Random bytes in a temporary file name (hex encoded).
const TEMP_NAME_RANDOM_BYTES: usize = 12;

/// A temporary file is only swept once it is at least this old. A live writer creates,
/// `fsync`s and renames its temporary file within milliseconds, so a file this old is a crash
/// leftover; younger files may belong to a store that is writing right now (for example a
/// running server while `--check-config` opens the same file).
const STALE_TEMP_AGE: Duration = Duration::from_secs(60);

/// A one-time `store_near_limit` warning is logged when a list reaches this many tenths of
/// its cap.
const NEAR_LIMIT_TENTHS: usize = 9;

/// Whether the near-limit warning was already logged in this process, per list.
static REVOKED_NEAR_LIMIT_LOGGED: AtomicBool = AtomicBool::new(false);
static TOMBSTONED_NEAR_LIMIT_LOGGED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRecord {
    /// base64url user handle the credential was registered for.
    pub user_id: Base64Url,
    pub user_name: String,
    pub credential: RegisteredCredential,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<i64>,
}

impl CredentialRecord {
    pub fn as_stored(&self) -> StoredCredential {
        StoredCredential {
            id: self.credential.id.clone(),
            public_key: self.credential.public_key.clone(),
            counter: self.credential.counter,
            transports: self.credential.transports.clone(),
        }
    }
}

map_only_struct! {
    /// The first thing read from a file: its version, whatever else it contains.
    #[derive(Debug)]
    struct VersionProbe {
        #[serde(default)]
        version: Option<serde_json::Value>,
    }
}

map_only_struct! {
    /// On-disk layout as read (any supported version). Unknown top-level keys are rejected.
    #[derive(Debug)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct FileFormat {
        /// Already checked by [`VersionProbe`]; declared so the key is not "unknown".
        #[serde(rename = "version")]
        _version: u8,
        credentials: Vec<CredentialRecord>,
        /// Absent in version 1 files.
        #[serde(default)]
        revoked_credential_ids: VecDeque<Base64Url>,
        /// Absent in version 1 files and in files written by 0.1.x.
        #[serde(default)]
        tombstoned_user_ids: VecDeque<Base64Url>,
    }
}

/// On-disk layout as written (borrowed, so persisting does not clone the state again).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileFormatRef<'a> {
    version: u8,
    credentials: &'a [CredentialRecord],
    revoked_credential_ids: &'a VecDeque<Base64Url>,
    tombstoned_user_ids: &'a VecDeque<Base64Url>,
}

/// Everything the store holds; replaced as a whole on each change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StoreState {
    records: Vec<CredentialRecord>,
    /// IDs of deleted credentials, oldest first, at most [`MAX_REVOKED`].
    revoked: VecDeque<Base64Url>,
    /// Users whose last credential was deleted, oldest first, at most
    /// [`MAX_TOMBSTONED_USERS`]. Never holds a user with stored credentials.
    tombstoned: VecDeque<Base64Url>,
}

impl StoreState {
    fn position(&self, credential_id: &str) -> Option<usize> {
        self.records
            .iter()
            .position(|r| r.credential.id == credential_id)
    }

    /// Handles are canonical base64url, so comparing the encoded bytes compares the handles.
    fn has_credentials_for(&self, user_id: &str) -> bool {
        self.records
            .iter()
            .any(|r| timing_safe_eq(r.user_id.as_bytes(), user_id.as_bytes()))
    }

    fn tombstone_position(&self, user_id: &str) -> Option<usize> {
        self.tombstoned
            .iter()
            .position(|u| timing_safe_eq(u.as_bytes(), user_id.as_bytes()))
    }

    /// Normalise a loaded file (see the module docs, "Loading is strict").
    fn from_file(file: FileFormat) -> Result<Self> {
        if file.credentials.len() > MAX_CREDENTIALS {
            return storage(format!(
                "Credentials file holds more than {MAX_CREDENTIALS} credentials"
            ));
        }
        let mut ids = HashSet::new();
        if !file
            .credentials
            .iter()
            .all(|r| ids.insert(r.credential.id.as_str()))
        {
            return storage("Corrupt credentials file (duplicate credential ID)");
        }
        let revoked = newest_unique(file.revoked_credential_ids);
        if revoked.len() > MAX_REVOKED {
            return Err(store_limit(format!(
                "Credentials file lists more than {MAX_REVOKED} revoked credential IDs; \
                 prune revokedCredentialIds before starting"
            )));
        }
        let revoked_ids: HashSet<&str> = revoked.iter().map(String::as_str).collect();
        let (dropped, records): (Vec<_>, Vec<_>) = file
            .credentials
            .into_iter()
            .partition(|r| revoked_ids.contains(r.credential.id.as_str()));
        let owners: HashSet<&str> = records.iter().map(|r| r.user_id.as_str()).collect();
        let mut tombstoned = file.tombstoned_user_ids;
        tombstoned.extend(
            dropped
                .into_iter()
                .map(|r| r.user_id)
                .filter(|u| !owners.contains(u.as_str())),
        );
        tombstoned.retain(|u| !owners.contains(u.as_str()));
        let tombstoned = newest_unique(tombstoned);
        if tombstoned.len() > MAX_TOMBSTONED_USERS {
            return Err(store_limit(format!(
                "Credentials file lists more than {MAX_TOMBSTONED_USERS} tombstoned users; \
                 prune tombstonedUserIds before starting"
            )));
        }
        Ok(Self {
            records,
            revoked,
            tombstoned,
        })
    }
}

/// Deduplicate `list`, keeping each item's newest (last) position.
fn newest_unique(list: VecDeque<Base64Url>) -> VecDeque<Base64Url> {
    let mut seen = HashSet::new();
    let mut out = VecDeque::new();
    for item in list.into_iter().rev() {
        if seen.insert(item.clone()) {
            out.push_front(item);
        }
    }
    out
}

/// `STORE_LIMIT_REACHED` with `message`.
fn store_limit(message: impl Into<String>) -> WebAuthnError {
    WebAuthnError::new(ErrorCode::StoreLimitReached, message)
}

/// A `delete` refused because the revocation list is full.
pub(super) fn revocation_list_full() -> WebAuthnError {
    store_limit(format!(
        "Cannot delete: the revocation list is full ({MAX_REVOKED} entries). An operator must \
         prune it with CredentialStore::clear_revocation"
    ))
}

/// A `delete` refused because the tombstone list is full.
pub(super) fn tombstone_list_full() -> WebAuthnError {
    store_limit(format!(
        "Cannot delete a user's last credential: the tombstone list is full \
         ({MAX_TOMBSTONED_USERS} entries). An operator must prune it with \
         CredentialStore::clear_tombstone"
    ))
}

#[derive(Debug, Default)]
pub struct CredentialStore {
    state: StoreState,
    path: Option<PathBuf>,
}

fn storage<T>(message: impl Into<String>) -> Result<T> {
    Err(WebAuthnError::new(ErrorCode::StorageError, message))
}

/// Position only: serde messages can quote stored values (user names).
fn corrupt(e: &serde_json::Error) -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::StorageError,
        format!(
            "Corrupt credentials file (line {}, column {})",
            e.line(),
            e.column()
        ),
    )
}

/// Parse a credentials file: version first, then the strict layout, then normalise.
fn parse_file(text: &str) -> Result<StoreState> {
    let probe: VersionProbe = serde_json::from_str(text).map_err(|e| corrupt(&e))?;
    let supported = probe
        .version
        .as_ref()
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|v| (1..=u64::from(FILE_VERSION)).contains(&v));
    if !supported {
        return storage("Unsupported credentials file version");
    }
    let file: FileFormat = serde_json::from_str(text).map_err(|e| corrupt(&e))?;
    StoreState::from_file(file)
}

impl CredentialStore {
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Open (or lazily create) a JSON-file-backed store. A missing file is an empty store;
    /// the file is created on the first change. See the module docs for the load rules.
    ///
    /// Temporary files a crash left next to `path` (`<file>.<24 hex digits>.tmp`, at least
    /// 60 s old) are removed first, best effort. On Windows, `path` must be in a private
    /// directory (see the module docs).
    ///
    /// The directory must be writable: `open` creates and immediately removes a temporary
    /// file there (same exclusive, randomly named file a write uses, so nothing is left behind
    /// and a crash leftover is swept later), and fails with `STORAGE_ERROR` if it cannot.
    /// An unusable path is then reported at startup (and by `--check-config`) instead of on
    /// the first registration. The credentials file itself is not touched; a missing file in a
    /// writable directory opens as an empty store.
    pub fn open(path: &Path) -> Result<Self> {
        sweep_stale_temp_files(path);
        let state = match std::fs::read_to_string(path) {
            Ok(text) => parse_file(&text)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreState::default(),
            Err(e) => return storage(format!("Cannot read credentials file: {e}")),
        };
        probe_writable(path)?;
        warn_if_near_limit(&state);
        Ok(Self {
            state,
            path: Some(path.to_path_buf()),
        })
    }

    /// Persist `next`, then make it the current state. On error nothing changes.
    fn commit(&mut self, next: StoreState) -> Result<()> {
        if let Some(path) = &self.path {
            persist(path, &next)?;
        }
        self.state = next;
        warn_if_near_limit(&self.state);
        Ok(())
    }

    /// Add a newly registered credential. A duplicate or revoked (deleted) ID is
    /// `INVALID_INPUT`. Clears the owner's tombstone, if any.
    ///
    /// This is the raw store operation: it does not apply the relying party's enrollment
    /// policy (`existingUserEnrollment`, grants). `RelyingParty::finish_registration` does.
    pub fn insert(&mut self, record: CredentialRecord) -> Result<()> {
        if self.is_revoked(&record.credential.id) {
            return Err(revoked_registration());
        }
        if self.state.position(&record.credential.id).is_some() {
            return Err(WebAuthnError::new(
                ErrorCode::InvalidInput,
                "Credential ID is already registered",
            ));
        }
        if self.state.records.len() >= MAX_CREDENTIALS {
            return storage("Credential store is full");
        }
        let mut next = self.state.clone();
        if let Some(i) = next.tombstone_position(&record.user_id) {
            next.tombstoned.remove(i);
        }
        next.records.push(record);
        self.commit(next)
    }

    pub fn get(&self, credential_id: &str) -> Option<&CredentialRecord> {
        self.state
            .position(credential_id)
            .and_then(|i| self.state.records.get(i))
    }

    /// Whether `user_id` (a base64url user handle) owns at least one stored credential.
    /// Handles are canonical base64url, so comparing the encoded bytes compares the handles.
    pub fn has_credentials_for(&self, user_id: &str) -> bool {
        self.state.has_credentials_for(user_id)
    }

    /// Whether `user_id` owns stored credentials or is tombstoned (all of its credentials
    /// were deleted). Such a user is never treated as new: see [`MAX_TOMBSTONED_USERS`].
    pub fn has_credential_history(&self, user_id: &str) -> bool {
        self.has_credentials_for(user_id) || self.is_tombstoned(user_id)
    }

    /// Whether `user_id` is on the tombstone list (constant-time comparison).
    pub fn is_tombstoned(&self, user_id: &str) -> bool {
        self.state.tombstone_position(user_id).is_some()
    }

    /// Number of tombstoned users (at most [`MAX_TOMBSTONED_USERS`]).
    pub fn tombstoned_count(&self) -> usize {
        self.state.tombstoned.len()
    }

    /// Operator action: forget that `user_id` ever had credentials, so it can register a
    /// first credential again without an enrollment grant (and, with
    /// `allowCallerCredentials` on, be claimed through a caller-supplied credential).
    ///
    /// Only call this after confirming the person's identity out of band. Deliberately not
    /// exposed as an MCP tool. Returns whether a tombstone was removed.
    pub fn clear_tombstone(&mut self, user_id: &str) -> Result<bool> {
        let Some(i) = self.state.tombstone_position(user_id) else {
            return Ok(false);
        };
        let mut next = self.state.clone();
        next.tombstoned.remove(i);
        self.commit(next)?;
        log_event(SecurityEvent::TombstoneCleared { user_id });
        Ok(true)
    }

    /// Operator action: take `credential_id` off the revocation list, e.g. to make room once
    /// [`MAX_REVOKED`] is reached. The ID can then be registered again and (with
    /// `allowCallerCredentials` on) be accepted as a caller-supplied credential, so only prune
    /// IDs of credentials that are known to be destroyed or that no attacker holds.
    /// Deliberately not exposed as an MCP tool. Returns whether an entry was removed.
    pub fn clear_revocation(&mut self, credential_id: &str) -> Result<bool> {
        let Some(i) = self.state.revoked.iter().position(|id| id == credential_id) else {
            return Ok(false);
        };
        let mut next = self.state.clone();
        next.revoked.remove(i);
        self.commit(next)?;
        log_event(SecurityEvent::RevocationCleared { credential_id });
        Ok(true)
    }

    pub fn list(&self, user_id: Option<&str>) -> Vec<&CredentialRecord> {
        self.state
            .records
            .iter()
            .filter(|r| user_id.is_none_or(|u| r.user_id == u))
            .collect()
    }

    /// Persist the new counter and backup state after a successful assertion.
    pub fn record_use(
        &mut self,
        credential_id: &str,
        counter: u32,
        backed_up: bool,
        now_ms: i64,
    ) -> Result<()> {
        let Some(i) = self.state.position(credential_id) else {
            return Err(WebAuthnError::new(
                ErrorCode::CredentialNotFound,
                "Unknown credential",
            ));
        };
        let mut next = self.state.clone();
        if let Some(r) = next.records.get_mut(i) {
            r.credential.counter = counter;
            r.credential.backed_up = backed_up;
            r.last_used_at_ms = Some(now_ms);
        }
        self.commit(next)
    }

    /// Delete a credential and record its ID as revoked (see [`MAX_REVOKED`]). Deleting a
    /// user's last credential tombstones the user (see [`MAX_TOMBSTONED_USERS`]). Returns
    /// whether a credential was removed; an unknown ID changes nothing.
    ///
    /// Fails closed with `STORE_LIMIT_REACHED` when the revocation list is full, or when the
    /// user would need a tombstone and the tombstone list is full; on that, and on a storage
    /// error, nothing changes and the call can be retried (after an operator prune).
    pub fn delete(&mut self, credential_id: &str) -> Result<bool> {
        let Some(i) = self.state.position(credential_id) else {
            return Ok(false);
        };
        let mut next = self.state.clone();
        let removed = next.records.remove(i);
        // No duplicate check is needed: a revoked ID cannot be inserted again, so it cannot be
        // deleted again while it is still listed.
        if next.revoked.len() >= MAX_REVOKED {
            log_event(SecurityEvent::StoreLimitReached { list: "revoked" });
            return Err(revocation_list_full());
        }
        next.revoked.push_back(credential_id.to_owned());
        let tombstones = !next.has_credentials_for(&removed.user_id)
            && next.tombstone_position(&removed.user_id).is_none();
        if tombstones {
            if next.tombstoned.len() >= MAX_TOMBSTONED_USERS {
                log_event(SecurityEvent::StoreLimitReached { list: "tombstoned" });
                return Err(tombstone_list_full());
            }
            next.tombstoned.push_back(removed.user_id.clone());
        }
        self.commit(next)?;
        log_event(SecurityEvent::CredentialDeleted { credential_id });
        if tombstones {
            log_event(SecurityEvent::UserTombstoned {
                user_id: &removed.user_id,
            });
        }
        Ok(true)
    }

    /// Whether `credential_id` belongs to a deleted credential that is still on the
    /// revocation list. Credential IDs are canonical base64url, so string equality is byte
    /// equality.
    pub fn is_revoked(&self, credential_id: &str) -> bool {
        self.state.revoked.iter().any(|id| id == credential_id)
    }

    /// Number of IDs on the revocation list (at most [`MAX_REVOKED`]).
    pub fn revoked_count(&self) -> usize {
        self.state.revoked.len()
    }

    pub fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Tests: fill the tombstone list to [`MAX_TOMBSTONED_USERS`] with unrelated users,
    /// without paying for 10 000 real deletions.
    #[cfg(test)]
    pub(super) fn saturate_tombstones_for_tests(&mut self) {
        let mut i: u64 = 0;
        while self.state.tombstoned.len() < MAX_TOMBSTONED_USERS {
            i += 1;
            let filler = crate::utils::base64url::encode(&i.to_be_bytes());
            if !self.state.has_credentials_for(&filler) {
                self.state.tombstoned.push_back(filler);
            }
        }
    }
}

/// Re-registering a deleted credential ID is refused like a duplicate registration.
pub(super) fn revoked_registration() -> WebAuthnError {
    WebAuthnError::new(
        ErrorCode::InvalidInput,
        "Credential ID was deleted and cannot be registered again",
    )
}

/// Write `state` to `path` atomically (see the module docs, "Durability").
fn persist(path: &Path, state: &StoreState) -> Result<()> {
    let body = serde_json::to_vec_pretty(&FileFormatRef {
        version: FILE_VERSION,
        credentials: &state.records,
        revoked_credential_ids: &state.revoked,
        tombstoned_user_ids: &state.tombstoned,
    })
    .or_else(|e| storage(format!("Serialize failed: {e}")))?;
    let tmp = temp_path(path)?;
    write_new_private(&tmp, &body).or_else(|e| storage(format!("Write failed: {e}")))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return storage(format!("Rename failed: {e}"));
    }
    // Best effort, and deliberately not an error: the rename is already visible, so the file
    // holds the new state and memory must follow it. Failing here would make memory and file
    // diverge (the bug this module avoids), and some filesystems cannot fsync a directory.
    let _ = sync_parent_dir(path);
    Ok(())
}

/// `<dir>/<file>.<random hex>.tmp`: same directory as `path` (so the rename is atomic), never
/// equal to `path`, unpredictable.
fn temp_path(path: &Path) -> Result<PathBuf> {
    let Some(name) = path.file_name() else {
        return storage("Credentials file path has no file name");
    };
    let mut tmp = name.to_os_string();
    tmp.push(format!(
        ".{}.tmp",
        to_hex(&random_bytes(TEMP_NAME_RANDOM_BYTES)?)
    ));
    Ok(path.with_file_name(tmp))
}

/// Whether `name` is a temporary file name [`temp_path`] produces for `target_name`.
fn is_temp_name(name: &str, target_name: &str) -> bool {
    name.strip_prefix(target_name)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|random| {
            random.len() == 2 * TEMP_NAME_RANDOM_BYTES
                && random
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Whether `len` entries reach [`NEAR_LIMIT_TENTHS`] tenths of `cap`.
fn is_near_limit(len: usize, cap: usize) -> bool {
    len.saturating_mul(10) >= cap.saturating_mul(NEAR_LIMIT_TENTHS)
}

/// Log `store_near_limit` once per process and list, so operators can prune before deletes
/// start failing closed.
fn warn_if_near_limit(state: &StoreState) {
    let lists = [
        (
            state.revoked.len(),
            MAX_REVOKED,
            &REVOKED_NEAR_LIMIT_LOGGED,
            "revoked",
        ),
        (
            state.tombstoned.len(),
            MAX_TOMBSTONED_USERS,
            &TOMBSTONED_NEAR_LIMIT_LOGGED,
            "tombstoned",
        ),
    ];
    for (len, cap, logged, list) in lists {
        if is_near_limit(len, cap) && !logged.swap(true, Ordering::Relaxed) {
            log_event(SecurityEvent::StoreNearLimit { list });
        }
    }
}

/// Check that the store can write next to `path`, by creating and removing an exclusive
/// temporary file. The error names the failure, not the path (the config already shows it).
fn probe_writable(path: &Path) -> Result<()> {
    let probe = temp_path(path)?;
    write_new_private(&probe, b"").or_else(|e| {
        storage(format!(
            "Credentials file directory is not writable (credentialsFile): {e}"
        ))
    })?;
    // The probe is empty and never read; if removal fails, the sweep removes it later.
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Whether the directory entry was last modified at least [`STALE_TEMP_AGE`] ago. Unknown
/// or future modification times are "not stale" (fail safe: keep the file).
fn is_stale(entry: &std::fs::DirEntry) -> bool {
    entry
        .metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age >= STALE_TEMP_AGE)
}

/// Remove temporary files a crash left next to `path`. Best effort: a directory that cannot
/// be read, or a file that cannot be removed, is left alone (it is never read back). Only
/// regular files matching [`is_temp_name`] and older than [`STALE_TEMP_AGE`] are removed.
fn sweep_stale_temp_files(path: &Path) {
    let Some(target_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let is_ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_temp_name(name, target_name));
        if is_ours && entry.file_type().is_ok_and(|t| t.is_file()) && is_stale(&entry) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Create `path` exclusively (0600 on Unix), write `body` and `fsync`. On failure after the
/// file was created, the file is removed; a pre-existing path is never touched.
fn write_new_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let written = file.write_all(body).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // same signature as the Unix version
fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{SoftKey, handle};
    use super::*;

    /// A unique, empty directory in the system temp directory; removed (recursively) on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("webauthn-mcp-store-{}", to_hex(&random_bytes(8).unwrap()));
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("credentials.json")
        }

        /// Names of every entry in the directory.
        fn entries(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn store_with(keys: &[&SoftKey], store: &mut CredentialStore) {
        for key in keys {
            store.insert(key.record(&handle("alice"), 0)).unwrap();
        }
    }

    fn write_json(path: &Path, value: &serde_json::Value) {
        std::fs::write(path, value.to_string()).unwrap();
    }

    fn file_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// Point a file-backed store at a path whose directory does not exist, so writes fail.
    fn break_path(store: &mut CredentialStore, dir: &TempDir) -> PathBuf {
        let good = store.path.clone().unwrap();
        store.path = Some(dir.0.join("missing-dir").join("credentials.json"));
        good
    }

    // --- Revocation ----------------------------------------------------------------------

    #[test]
    fn deleting_revokes_the_id_and_blocks_re_registration() {
        let key = SoftKey::new();
        let mut store = CredentialStore::in_memory();
        store_with(&[&key], &mut store);

        assert!(store.delete(&key.id).unwrap());

        assert!(store.is_revoked(&key.id));
        assert_eq!(store.revoked_count(), 1);
        assert!(store.get(&key.id).is_none());
        let err = store.insert(key.record(&handle("bob"), 0)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err, revoked_registration());
    }

    #[test]
    fn deleting_an_unknown_id_revokes_nothing() {
        let mut store = CredentialStore::in_memory();
        assert!(!store.delete("AQID").unwrap());
        assert!(!store.is_revoked("AQID"));
        assert_eq!(store.revoked_count(), 0);
        assert_eq!(store.tombstoned_count(), 0);
    }

    #[test]
    fn revocation_list_survives_reopening_the_file() {
        let dir = TempDir::new();
        let (kept, deleted) = (SoftKey::new(), SoftKey::new());
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&kept, &deleted], &mut store);
        assert!(store.delete(&deleted.id).unwrap());

        let reopened = CredentialStore::open(&dir.file()).unwrap();

        assert!(reopened.is_revoked(&deleted.id));
        assert!(!reopened.is_revoked(&kept.id));
        assert!(reopened.get(&kept.id).is_some());
        let json = file_json(&dir.file());
        assert_eq!(json["version"], 2);
        assert_eq!(
            json["revokedCredentialIds"],
            serde_json::json!([deleted.id])
        );
        assert_eq!(json["tombstonedUserIds"], serde_json::json!([]));
    }

    #[test]
    fn version_one_file_without_revocations_loads_and_upgrades() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let v1 = serde_json::json!({
            "version": 1,
            "credentials": [key.record(&handle("alice"), 7)],
        });
        write_json(&dir.file(), &v1);

        let mut store = CredentialStore::open(&dir.file()).unwrap();

        assert_eq!(store.get(&key.id).unwrap().credential.counter, 7);
        assert_eq!(store.revoked_count(), 0);
        assert!(store.delete(&key.id).unwrap());
        let reopened = CredentialStore::open(&dir.file()).unwrap();
        assert!(reopened.is_revoked(&key.id));
        assert!(reopened.is_tombstoned(&handle("alice")));
        assert_eq!(file_json(&dir.file())["version"], 2);
    }

    #[test]
    fn has_credentials_for_matches_the_owner_only() {
        let key = SoftKey::new();
        let mut store = CredentialStore::in_memory();
        store_with(&[&key], &mut store);
        assert!(store.has_credentials_for(&handle("alice")));
        assert!(!store.has_credentials_for(&handle("bob")));
    }

    // --- Tombstones ----------------------------------------------------------------------

    #[test]
    fn deleting_the_last_credential_tombstones_the_user() {
        let (first, second) = (SoftKey::new(), SoftKey::new());
        let alice = handle("alice");
        let mut store = CredentialStore::in_memory();
        store_with(&[&first, &second], &mut store);

        assert!(store.delete(&first.id).unwrap());
        assert!(!store.is_tombstoned(&alice), "alice still has a credential");
        assert!(store.delete(&second.id).unwrap());

        assert!(store.is_tombstoned(&alice));
        assert!(!store.has_credentials_for(&alice));
        assert!(store.has_credential_history(&alice));
        assert!(!store.has_credential_history(&handle("bob")));
        assert_eq!(store.tombstoned_count(), 1);
    }

    #[test]
    fn tombstones_persist_and_can_be_cleared_by_an_operator() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let alice = handle("alice");
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        assert!(store.delete(&key.id).unwrap());

        let mut reopened = CredentialStore::open(&dir.file()).unwrap();
        assert!(reopened.is_tombstoned(&alice));
        assert_eq!(
            file_json(&dir.file())["tombstonedUserIds"],
            serde_json::json!([alice])
        );

        assert!(reopened.clear_tombstone(&alice).unwrap());
        assert!(!reopened.clear_tombstone(&alice).unwrap());
        assert!(!reopened.has_credential_history(&alice));
        let again = CredentialStore::open(&dir.file()).unwrap();
        assert!(!again.is_tombstoned(&alice));
        assert!(again.is_revoked(&key.id), "the revocation stays");
    }

    #[test]
    fn inserting_for_a_tombstoned_user_clears_the_tombstone() {
        let (old, new) = (SoftKey::new(), SoftKey::new());
        let alice = handle("alice");
        let mut store = CredentialStore::in_memory();
        store_with(&[&old], &mut store);
        assert!(store.delete(&old.id).unwrap());

        store.insert(new.record(&alice, 0)).unwrap();

        assert!(!store.is_tombstoned(&alice));
        assert!(store.has_credentials_for(&alice));
        assert!(store.delete(&new.id).unwrap());
        assert_eq!(
            store.tombstoned_count(),
            1,
            "re-tombstoned once, not duplicated"
        );
    }

    // --- Durability ----------------------------------------------------------------------

    #[test]
    fn failed_insert_leaves_memory_unchanged() {
        let dir = TempDir::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        break_path(&mut store, &dir);
        let key = SoftKey::new();

        let err = store.insert(key.record(&handle("alice"), 0)).unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
        assert!(store.get(&key.id).is_none());
        assert_eq!(store.list(None).len(), 0);
    }

    #[test]
    fn failed_insert_keeps_a_tombstone() {
        let dir = TempDir::new();
        let (old, new) = (SoftKey::new(), SoftKey::new());
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&old], &mut store);
        assert!(store.delete(&old.id).unwrap());
        break_path(&mut store, &dir);

        assert!(store.insert(new.record(&handle("alice"), 0)).is_err());

        assert!(store.is_tombstoned(&handle("alice")));
        assert!(store.get(&new.id).is_none());
    }

    #[test]
    fn failed_record_use_leaves_memory_unchanged() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        let before = store.state.clone();
        break_path(&mut store, &dir);

        let err = store.record_use(&key.id, 5, true, 42).unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
        assert_eq!(store.state, before);
        let record = store.get(&key.id).unwrap();
        assert_eq!(record.credential.counter, 0);
        assert_eq!(record.last_used_at_ms, None);
    }

    #[test]
    fn failed_delete_leaves_memory_unchanged_and_a_retry_deletes_and_revokes() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        let before = store.state.clone();
        let good = break_path(&mut store, &dir);

        let err = store.delete(&key.id).unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
        assert_eq!(store.state, before);
        assert!(store.get(&key.id).is_some());
        assert!(!store.is_revoked(&key.id));
        assert!(!store.is_tombstoned(&handle("alice")));

        store.path = Some(good);
        assert!(store.delete(&key.id).unwrap(), "the retry still deletes");
        let reopened = CredentialStore::open(&dir.file()).unwrap();
        assert!(reopened.get(&key.id).is_none());
        assert!(reopened.is_revoked(&key.id));
        assert!(reopened.is_tombstoned(&handle("alice")));
    }

    #[test]
    fn failed_clear_tombstone_leaves_memory_unchanged() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        assert!(store.delete(&key.id).unwrap());
        break_path(&mut store, &dir);

        assert!(store.clear_tombstone(&handle("alice")).is_err());

        assert!(store.is_tombstoned(&handle("alice")));
    }

    #[test]
    fn writes_leave_only_the_target_file_with_private_permissions() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        store.record_use(&key.id, 1, false, 1).unwrap();

        assert_eq!(dir.entries(), ["credentials.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.file()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        break_path(&mut store, &dir);
        assert!(store.record_use(&key.id, 2, false, 2).is_err());
        assert_eq!(
            dir.entries(),
            ["credentials.json"],
            "no temp file left behind"
        );
    }

    #[test]
    fn temp_paths_are_unique_siblings_never_equal_to_the_target() {
        let dir = TempDir::new();
        for target in [dir.file(), dir.0.join("store.tmp"), dir.0.join("noext")] {
            let a = temp_path(&target).unwrap();
            let b = temp_path(&target).unwrap();
            assert_ne!(a, b);
            assert_ne!(a, target);
            assert_eq!(a.parent(), target.parent());
            let name = a.file_name().unwrap().to_string_lossy().into_owned();
            let prefix = format!("{}.", target.file_name().unwrap().to_string_lossy());
            assert!(name.starts_with(&prefix), "{name}");
            assert_eq!(a.extension().unwrap(), "tmp", "{name}");
            assert_eq!(name.len(), prefix.len() + 2 * TEMP_NAME_RANDOM_BYTES + 4);
        }
        assert_eq!(
            temp_path(Path::new("/")).unwrap_err().code,
            ErrorCode::StorageError
        );
    }

    #[test]
    fn a_store_whose_file_ends_in_tmp_round_trips() {
        let dir = TempDir::new();
        let path = dir.0.join("credentials.tmp");
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&path).unwrap();
        store_with(&[&key], &mut store);

        assert!(CredentialStore::open(&path).unwrap().get(&key.id).is_some());
        assert_eq!(dir.entries(), ["credentials.tmp"]);
    }

    #[test]
    fn temp_file_creation_never_reuses_an_existing_path() {
        let dir = TempDir::new();
        let existing = dir.0.join("existing");
        std::fs::write(&existing, b"keep me").unwrap();

        let err = write_new_private(&existing, b"new").unwrap_err();

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep me");
        #[cfg(unix)]
        {
            let target = dir.0.join("target");
            let link = dir.0.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(
                write_new_private(&link, b"x").is_err(),
                "symlink not followed"
            );
            assert!(!target.exists());
        }
    }

    // --- Loading -------------------------------------------------------------------------

    #[test]
    fn unsupported_versions_are_reported_whatever_the_shape() {
        let dir = TempDir::new();
        let unsupported = WebAuthnError::new(
            ErrorCode::StorageError,
            "Unsupported credentials file version",
        );
        for body in [
            serde_json::json!({ "version": 3, "credentials": [] }),
            serde_json::json!({ "version": 300, "credentials": [] }),
            serde_json::json!({ "version": 300, "records": { "a": 1 }, "other": true }),
            serde_json::json!({ "version": 0, "credentials": [] }),
            serde_json::json!({ "version": -1 }),
            serde_json::json!({ "version": "2", "credentials": [] }),
            serde_json::json!({ "version": 2.5, "credentials": [] }),
            serde_json::json!({ "credentials": [] }),
            serde_json::json!({}),
        ] {
            write_json(&dir.file(), &body);
            assert_eq!(
                CredentialStore::open(&dir.file()).unwrap_err(),
                unsupported,
                "{body}"
            );
        }
    }

    #[test]
    fn corrupt_files_fail_without_quoting_contents() {
        let dir = TempDir::new();
        for text in [
            r#"{ "version": 1, "credentials": "secret-user-name" }"#,
            r#"{ "version": 2, "credentials": [ { "userName": "secret-user-name" } ] }"#,
            r#"{ "version": 2, "credentials": [], "secret-user-name": 1 }"#,
            r"[2, []]",
            "not json secret-user-name",
        ] {
            std::fs::write(dir.file(), text).unwrap();
            let err = CredentialStore::open(&dir.file()).unwrap_err();
            assert_eq!(err.code, ErrorCode::StorageError, "{text}");
            assert!(
                err.message.starts_with("Corrupt credentials file"),
                "{}",
                err.message
            );
            assert!(!err.message.contains("secret-user-name"), "{}", err.message);
        }
    }

    #[test]
    fn unknown_top_level_keys_are_rejected() {
        let dir = TempDir::new();
        let body = serde_json::json!({ "version": 2, "credentials": [], "futureField": [1] });
        write_json(&dir.file(), &body);

        let err = CredentialStore::open(&dir.file()).unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
        assert!(
            err.message.starts_with("Corrupt credentials file"),
            "{}",
            err.message
        );
    }

    #[test]
    fn stored_and_revoked_credentials_are_reconciled_on_load() {
        let dir = TempDir::new();
        let (kept, revoked, bobs) = (SoftKey::new(), SoftKey::new(), SoftKey::new());
        let (alice, bob) = (handle("alice"), handle("bob"));
        let body = serde_json::json!({
            "version": 2,
            "credentials": [
                kept.record(&alice, 0),
                revoked.record(&alice, 0),
                bobs.record(&bob, 0),
            ],
            "revokedCredentialIds": [revoked.id, bobs.id, revoked.id],
            "tombstonedUserIds": [alice, handle("carol"), handle("carol")],
        });
        write_json(&dir.file(), &body);

        let store = CredentialStore::open(&dir.file()).unwrap();

        assert!(store.get(&kept.id).is_some());
        assert!(store.get(&revoked.id).is_none(), "revocation wins");
        assert!(store.get(&bobs.id).is_none());
        assert_eq!(store.revoked_count(), 2, "deduplicated");
        assert!(store.is_tombstoned(&bob), "bob lost his only credential");
        assert!(!store.is_tombstoned(&alice), "alice still has a credential");
        assert!(store.is_tombstoned(&handle("carol")));
        assert_eq!(store.tombstoned_count(), 2);
    }

    #[test]
    fn duplicate_or_too_many_credentials_are_refused_on_load() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let body = serde_json::json!({
            "version": 2,
            "credentials": [key.record(&handle("alice"), 0), key.record(&handle("bob"), 0)],
        });
        write_json(&dir.file(), &body);
        assert_eq!(
            CredentialStore::open(&dir.file()).unwrap_err(),
            WebAuthnError::new(
                ErrorCode::StorageError,
                "Corrupt credentials file (duplicate credential ID)"
            )
        );

        let too_many = FileFormat {
            _version: 2,
            credentials: vec![key.record(&handle("alice"), 0); MAX_CREDENTIALS + 1],
            revoked_credential_ids: VecDeque::new(),
            tombstoned_user_ids: VecDeque::new(),
        };
        assert_eq!(
            StoreState::from_file(too_many).unwrap_err().code,
            ErrorCode::StorageError
        );
    }

    // --- Store limits (fail closed) ------------------------------------------------------

    fn filler(i: usize) -> String {
        crate::utils::base64url::encode(&i.to_be_bytes())
    }

    #[test]
    fn full_revocation_list_refuses_deletes_until_an_operator_prunes_it() {
        let key = SoftKey::new();
        let mut store = CredentialStore::in_memory();
        store_with(&[&key], &mut store);
        store.state.revoked = (0..MAX_REVOKED).map(filler).collect();
        let before = store.state.clone();

        assert_eq!(store.delete(&key.id).unwrap_err(), revocation_list_full());

        assert_eq!(store.state, before, "nothing evicted, nothing deleted");
        assert!(
            store.is_revoked(&filler(0)),
            "the oldest revocation is kept"
        );
        assert!(!store.clear_revocation("AQID-unknown").unwrap());
        assert!(store.clear_revocation(&filler(0)).unwrap());
        assert!(!store.is_revoked(&filler(0)));
        assert!(
            store.delete(&key.id).unwrap(),
            "works again after the prune"
        );
        assert!(store.is_revoked(&key.id));
        assert_eq!(store.revoked_count(), MAX_REVOKED);
    }

    #[test]
    fn full_tombstone_list_refuses_deleting_a_last_credential_until_pruned() {
        let (first, last) = (SoftKey::new(), SoftKey::new());
        let alice = handle("alice");
        let mut store = CredentialStore::in_memory();
        store_with(&[&first, &last], &mut store);
        store.saturate_tombstones_for_tests();
        let oldest = store.state.tombstoned.front().cloned().unwrap();

        assert!(
            store.delete(&first.id).unwrap(),
            "alice keeps a credential: no tombstone"
        );
        let before = store.state.clone();
        assert_eq!(store.delete(&last.id).unwrap_err(), tombstone_list_full());

        assert_eq!(store.state, before);
        assert!(store.is_tombstoned(&oldest), "nothing evicted");
        assert!(store.has_credentials_for(&alice));
        assert!(store.clear_tombstone(&oldest).unwrap());
        assert!(store.delete(&last.id).unwrap());
        assert!(store.is_tombstoned(&alice));
        assert_eq!(store.tombstoned_count(), MAX_TOMBSTONED_USERS);
    }

    #[test]
    fn prunes_persist() {
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        assert!(store.delete(&key.id).unwrap());

        assert!(store.clear_revocation(&key.id).unwrap());

        let reopened = CredentialStore::open(&dir.file()).unwrap();
        assert!(!reopened.is_revoked(&key.id));
        assert!(
            reopened.is_tombstoned(&handle("alice")),
            "the tombstone is separate"
        );
        break_path(&mut store, &dir);
        assert!(store.clear_tombstone(&handle("alice")).is_err());
        assert!(
            store.is_tombstoned(&handle("alice")),
            "failed prune changes nothing"
        );
    }

    #[test]
    fn oversized_lists_in_a_file_are_refused_not_trimmed() {
        let dir = TempDir::new();
        let over: Vec<String> = (0..=MAX_REVOKED).map(filler).collect();
        for key in ["revokedCredentialIds", "tombstonedUserIds"] {
            let mut body = serde_json::json!({ "version": 2, "credentials": [] });
            body[key] = serde_json::json!(over);
            write_json(&dir.file(), &body);

            let err = CredentialStore::open(&dir.file()).unwrap_err();

            assert_eq!(err.code, ErrorCode::StoreLimitReached, "{key}");
            assert!(err.message.contains(key), "{}", err.message);
        }
        let mut at_cap: Vec<String> = (0..MAX_REVOKED).map(filler).collect();
        at_cap.push(filler(0)); // a duplicate is deduplicated, not counted
        let body = serde_json::json!({
            "version": 2, "credentials": [],
            "revokedCredentialIds": at_cap, "tombstonedUserIds": at_cap,
        });
        write_json(&dir.file(), &body);
        let store = CredentialStore::open(&dir.file()).unwrap();
        assert_eq!(store.revoked_count(), MAX_REVOKED);
        assert_eq!(store.tombstoned_count(), MAX_TOMBSTONED_USERS);
        assert_eq!(
            newest_unique(VecDeque::from(["a".into(), "b".into(), "a".into()])),
            VecDeque::from(["b".to_owned(), "a".to_owned()])
        );
    }

    // --- Stale temp files ----------------------------------------------------------------

    #[test]
    fn open_sweeps_only_its_own_stale_temp_files() {
        let dir = TempDir::new();
        let ours = temp_path(&dir.file()).unwrap();
        let hex = "0123456789abcdef01234567";
        let keep = [
            format!("credentials.json.{}.tmp", &hex[..23]),
            format!("credentials.json.{}.tmp", hex.to_uppercase()),
            format!("credentials.json.{hex}.tmp.bak"),
            format!("other.json.{hex}.tmp"),
            format!("credentials.json{hex}.tmp"),
            "credentials.json.tmp".to_owned(),
        ];
        let fresh = temp_path(&dir.file()).unwrap();
        write_aged(&ours, STALE_TEMP_AGE * 2);
        std::fs::write(&fresh, b"in flight").unwrap();
        for name in &keep {
            write_aged(&dir.0.join(name), STALE_TEMP_AGE * 2);
        }
        let dir_lookalike = dir
            .0
            .join(format!("credentials.json.{}.tmp", "f".repeat(24)));
        std::fs::create_dir(&dir_lookalike).unwrap();

        CredentialStore::open(&dir.file()).unwrap();

        assert!(!ours.exists(), "an old crash leftover is removed");
        assert!(
            fresh.exists(),
            "a young temp file may be a live writer's: kept"
        );
        for name in &keep {
            assert!(dir.0.join(name).exists(), "{name}");
        }
        assert!(dir_lookalike.exists(), "only regular files are removed");
    }

    /// Write `path` and backdate its modification time by `age`.
    fn write_aged(path: &Path, age: Duration) {
        std::fs::write(path, b"x").unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let then = std::time::SystemTime::now().checked_sub(age).unwrap();
        file.set_modified(then).unwrap();
    }

    #[test]
    fn sweep_age_threshold() {
        let dir = TempDir::new();
        let just_young = temp_path(&dir.file()).unwrap();
        let just_old = temp_path(&dir.file()).unwrap();
        write_aged(
            &just_young,
            STALE_TEMP_AGE.checked_sub(Duration::from_secs(10)).unwrap(),
        );
        write_aged(&just_old, STALE_TEMP_AGE + Duration::from_secs(10));

        sweep_stale_temp_files(&dir.file());

        assert!(just_young.exists());
        assert!(!just_old.exists());
    }

    // --- Writability probe ---------------------------------------------------------------

    #[test]
    fn open_of_a_missing_file_in_a_writable_directory_starts_empty_and_leaves_nothing() {
        let dir = TempDir::new();

        let store = CredentialStore::open(&dir.file()).unwrap();

        assert!(store.is_persistent());
        assert_eq!(store.list(None).len(), 0);
        assert_eq!(
            dir.entries(),
            Vec::<String>::new(),
            "probe removed, file not created"
        );
    }

    #[test]
    fn open_fails_when_the_directory_is_missing() {
        let dir = TempDir::new();
        let missing = dir.0.join("missing-dir").join("credentials.json");

        let err = CredentialStore::open(&missing).unwrap_err();

        assert_eq!(err.code, ErrorCode::StorageError);
        assert!(
            err.message
                .starts_with("Credentials file directory is not writable")
        );
        assert!(!err.message.contains("missing-dir"), "{}", err.message);
    }

    #[cfg(unix)]
    #[test]
    fn open_fails_when_the_directory_is_read_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let key = SoftKey::new();
        let mut store = CredentialStore::open(&dir.file()).unwrap();
        store_with(&[&key], &mut store);
        let read_only = std::fs::Permissions::from_mode(0o500);
        std::fs::set_permissions(&dir.0, read_only).unwrap();
        // Root ignores directory permissions; the assertion only holds for other users.
        let enforced = std::fs::write(dir.0.join("root-check"), b"").is_err();

        let result = CredentialStore::open(&dir.file());

        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        if enforced {
            let err = result.unwrap_err();
            assert_eq!(err.code, ErrorCode::StorageError);
            assert!(
                err.message
                    .starts_with("Credentials file directory is not writable")
            );
        }
    }

    #[test]
    fn near_limit_threshold_is_ninety_percent() {
        assert!(!is_near_limit(8_999, MAX_REVOKED));
        assert!(is_near_limit(9_000, MAX_REVOKED));
        assert!(is_near_limit(MAX_TOMBSTONED_USERS, MAX_TOMBSTONED_USERS));
        assert!(
            is_near_limit(0, 0),
            "an empty cap is trivially reached, without panicking"
        );
        assert!(is_near_limit(usize::MAX, usize::MAX));
    }

    #[test]
    fn temp_names_round_trip_through_the_matcher() {
        for _ in 0..8 {
            let tmp = temp_path(Path::new("/x/creds.json")).unwrap();
            let name = tmp.file_name().unwrap().to_str().unwrap();
            assert!(is_temp_name(name, "creds.json"), "{name}");
            assert!(!is_temp_name(name, "creds"), "{name}");
        }
    }
}
