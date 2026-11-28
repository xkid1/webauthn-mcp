# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

<!-- Recommended next version: 0.2.0. These changes alter error codes, change defaults and
     reject input that 0.1.0 accepted, which is a breaking change for a 0.x crate.
     Version not bumped yet. -->

### Security

- **Sign-in identity is the credential owner.** Previously a client-supplied `userHandle` or a caller-supplied `credential` could decide which account signed in.
  - In `webauthn_verify_authentication` and `RelyingParty::finish_authentication`, the server store always wins over a caller-supplied `credential`.
  - `userId` is the owner of the verified credential. `response.userHandle` is reported only as an unverified claim and never becomes `userId`.
  - `expectedUserHandle` declares the owner of a caller-supplied credential. On the store path it must equal the stored owner.
  - Owner checks run only after the signature verifies, so a forged assertion cannot be used to find out who owns a credential.
- **Adding a passkey to an existing account needs a fresh sign-in.** A `none`-attestation registration response needs no real authenticator, so anyone who knew a `user.id` could attach their own key to that account and then sign in as that user. A user who has stored credentials can now get a new one only with a single-use `enrollmentGrant` from a user-verified sign-in with one of them (policy `grant`, the default), or never (policy `deny`). A sign-in without the UV flag, or with a counter warning, still succeeds but earns no grant, so a stolen security key used without its PIN or biometric cannot add a passkey. A user has at most one outstanding grant: a newer sign-in's grant supersedes the previous one. The rule is checked again when the registration finishes.
- **User verification is a floor.** A call's `requireUserVerification` can tighten the configured requirement but never relax it, and when the config requires UV, generated options advertise `userVerification: "required"`.
- **Users whose credentials were all deleted are tombstoned.** They cannot register a new passkey, or be claimed through a caller-supplied credential, until an operator clears the tombstone.
- **Caller-supplied credentials are off by default.** With the new `allowCallerCredentials` set to `false`, a `credential` whose ID is not in the store is refused with `CREDENTIAL_NOT_FOUND`. When it is enabled, a caller credential is still refused with `USER_HANDLE_MISMATCH` if the declared owner, or the user the ceremony is restricted to, has or had stored credentials.
- **Caller-held challenges are off by default.** `expectedChallenge` has no server-side single-use or expiry check, so it allowed replay. It is now refused with `INVALID_INPUT` unless `allowExplicitChallenge` is enabled, and must then be 16–1024 bytes.
- **Deleting a credential revokes its ID.** A revoked ID is refused on every authentication path and cannot be registered again (`INVALID_INPUT`).
- **Store limits fail closed.** The revocation and tombstone lists (10,000 entries each) never drop an entry. When a list is full, a delete is refused with the new `STORE_LIMIT_REACHED` and memory and file stay unchanged. A credentials file over either limit is refused at startup (exit code 78) instead of being trimmed. The owner accepted the availability trade-off: a full revocation list blocks every delete, including revoking a compromised key, until an operator prunes it.
- **Credentials file durability.**
  - Every change is written to disk before memory is updated, so a failed write leaves both unchanged.
  - Temporary files get a random name and are created exclusively (an existing path or symlink is never reused) with mode `0600` on Unix.
  - Loading reads `version` first and refuses unknown top-level keys and duplicate credential IDs. A credential that is both stored and revoked is treated as deleted.
  - An unwritable credentials directory is refused at startup, also with `--check-config` (exit code 78), instead of failing on the first write.
  - At startup, temporary files left by a crash are removed, but only names matching `<file>.<24 hex digits>.tmp` that are older than 60 seconds.
- **Error messages no longer echo client input.** This covers origins, attestation format names, serde values and unknown keys, enrollment grants, and credentials-file contents. The internal-error log prints only known method names.
- **Security event log.** Credential registration and deletion, tombstoning, tombstone and revocation clearing, refused enrollments, store limits, grant issue / redeem / store-full, sign-in success and failure, and use of a revoked credential are logged to stderr as `key=value` lines. Users and credentials appear only as per-process salted 8-hex fingerprints; no challenges, keys, signatures, grants or raw IDs.
- **`webauthn_inspect` has per-field size limits**, published in its schema; larger input is `INVALID_INPUT`.

### Added

- **Config options**, also shown by `webauthn_get_config` and `webauthn://config` (with the `revokedCredentials` count):
  - `allowCallerCredentials` / `WEBAUTHN_ALLOW_CALLER_CREDENTIALS` (default `false`);
  - `existingUserEnrollment` / `WEBAUTHN_EXISTING_USER_ENROLLMENT`: `grant` (default) or `deny`;
  - `allowExplicitChallenge` / `WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE` (default `false`).
- **Enrollment grants.** A successful, user-verified (UV flag set) sign-in with a stored credential on a `ceremonyId`, under the `grant` policy, returns `enrollmentGrant` and `enrollmentGrantExpiresAtMs`. The grant is 16 random bytes (base64url), single use, valid for 5 minutes, held in memory only, and bound to the owner and to the credential that signed in. `webauthn_generate_registration_options` takes it as the new `enrollmentGrant` input.
- **Error codes `ENROLLMENT_NOT_AUTHORIZED` and `STORE_LIMIT_REACHED`.**
- **Revocation and tombstone lists**, each bounded to 10,000 entries and persisted in the credentials file. A full list refuses new entries (`STORE_LIMIT_REACHED`); nothing is evicted. `store_near_limit` is logged at 90%.
- **Operator prunes (library only, never MCP tools):** `CredentialStore::clear_revocation` and `CredentialStore::clear_tombstone`.
- **Startup warnings:** `RelyingParty::startup_warnings()`, printed as `[webauthn-mcp] warning: …` at server start and with `--check-config`, for a memory-only store, `allowCallerCredentials` and `allowExplicitChallenge`.
- **`webauthn_get_config` fields:** `revokedCredentials`, `maxRevokedCredentials`, `tombstonedUsers` and `maxTombstonedUsers`.
- **Test suites:** `smoke` and `e2e` run the real binary over stdio (set `WEBAUTHN_MCP_CMD` to test a release binary or a Docker image), `server_manifest` checks `server.json` against the Dockerfile and `Cargo.toml`, and `security_log` checks the log contains no raw IDs or secrets.
- **Credentials file format version 2:** `{"version":2,"credentials":[…],"revokedCredentialIds":[…],"tombstonedUserIds":[…]}`. Version 1 files still load.
- **New public items:**
  - limits: `MAX_DESCRIPTORS`, `MAX_USER_HANDLE_BYTES`, `MAX_USER_NAME_CHARS`, `MAX_DISPLAY_NAME_CHARS`, `libs::cose::MAX_COSE_KEY_BYTES`, `MIN_EXPLICIT_CHALLENGE_BYTES`, `MAX_EXPLICIT_CHALLENGE_BYTES`, `MAX_CREDENTIALS`, `MAX_REVOKED`, `MAX_TOMBSTONED_USERS`, `MAX_PACKAGE_NAME_LEN`, `MAX_FINGERPRINTS`, and the `MIN_TIMEOUT_MS` / `MAX_TIMEOUT_MS` / `DEFAULT_TIMEOUT_MS` re-exports;
  - enrollment: the `enrollment_grant` module with `EnrollmentGrantStore`, `RedeemedGrant`, `ENROLLMENT_GRANT_BYTES`, `ENROLLMENT_GRANT_TTL_MS` and `MAX_PENDING_ENROLLMENT_GRANTS`, plus the `ExistingUserEnrollment` enum;
  - validation helpers: `check_descriptor_count`, `validate_user_handle`, `user_handles_equal`, `validate_base64url_bytes` and `base64url::max_encoded_len`;
  - `CredentialStore` methods: `is_revoked`, `revoked_count`, `has_credentials_for`, `has_credential_history`, `is_tombstoned`, `tombstoned_count`, `is_persistent`, and the operator-only `clear_tombstone` and `clear_revocation` (deliberately not MCP tools);
  - `RelyingParty::startup_warnings`;
  - fields: `allow_caller_credentials`, `existing_user_enrollment` and `allow_explicit_challenge` on `RelyingPartyConfig`, `ResolvedConfig` and `ConfigSummary`; `enrollment_grant` and `enrollment_grant_expires_at_ms` on `FinishedAuthentication`; `enrollment_authorized_by` on `PendingCeremony`; `enrollment_grant` on `RegistrationOptionsInput`.
- **Map-only library input types.** `RegistrationOptionsInput`, `AuthenticationOptionsInput`, `UserInput`, `CredentialDescriptorInput`, `StoredCredential`, `AuthenticatorSelectionCriteria` and the registration and authentication response types deserialise from JSON objects only.

### Changed

- **Defaults:** `allowCallerCredentials` and `allowExplicitChallenge` are `false`, and `existingUserEnrollment` is `grant`.
- **Enrollment grants require user verification.** A sign-in whose assertion lacks the UV flag, or that has a counter warning, succeeds as before but returns no `enrollmentGrant`. A newer grant for a user supersedes the previous one. When the grant store (10,000) is full, the oldest grant is evicted and `grant_store_full` is logged; this can only deny a grant, never grant access.
- **`requireUserVerification` per call** can only tighten the configured requirement.
- **`--help` and `--version` print to stdout** (they never start the server). Errors stay on stderr, and while serving, stdout carries only JSON-RPC.
- **Modern-era `ping` returns `-32601`** by design: MCP 2026-07-28 removed `ping` (SEP-2575). Legacy-era `ping` still works.
- **The `enrollmentGrant` error** now says it must be exactly 16 bytes (22 characters).
- **`webauthn_verify_registration` is marked `destructive: true`**, because it adds a sign-in method to an account. Hosts should confirm with the user before calling it.
- **Error codes:**
  - A bad signature combined with a wrong `userHandle` now returns `SIGNATURE_INVALID`, not `USER_HANDLE_MISMATCH`.
  - A `user.id`, `userId` or `expectedUserHandle` that is not base64url, or a malformed `response.userHandle`, now returns `INVALID_INPUT`.
  - An `expectedChallenge` while `allowExplicitChallenge` is off returns `INVALID_INPUT`.
  - Registering for an existing user without a valid grant, under `deny`, or for a tombstoned user returns `ENROLLMENT_NOT_AUTHORIZED`.
- **Every limit advertised in a tool schema is now enforced:**
  - `user.name` and `user.displayName`: at most 256 characters
  - `excludeCredentials` / `allowCredentials`: at most 256 entries each
  - user handles: 1–64 bytes
  - credential IDs: 1–1023 bytes
  - `credential.publicKey`: at most 2048 bytes, also enforced by `RelyingParty` on the caller-credential path
  - `enrollmentGrant`: exactly 22 base64url characters (16 bytes)
  - `packageName`: at most 255 bytes
  - at most 32 fingerprints and 32 asset-link apps
  - `timeoutMs`: 10000–600000
- **Stricter input:**
  - IDs and challenges must be strict base64url.
  - Unknown fields in credential descriptors are rejected.
  - `webauthn_inspect` and `webauthn_android_origin` take exactly one input.
  - Positional arrays and formats that are not self-describing are rejected for the map-only types above.
- **Config strictness:** unknown keys under `authenticatorSelection`, and an unknown `existingUserEnrollment` value, now fail config loading (exit code 78).
- **Tool descriptions and schemas** now describe owner-based identity, the caller-credential and enrollment policies, enrollment grants, explicit challenges, revocation and tombstones, and publish the enforced limits.
- **Credentials file:** the store always writes version 2, now including `tombstonedUserIds`. Temporary files are named `<file>.<24 hex digits>.tmp` instead of a fixed name.

### CI and release

- `.github/` was rewritten for this Rust crate. `ci.yml` has a single required check, `CI ok`. It runs the `smoke` and `e2e` suites against the release binary on Linux, macOS and Windows (`E2E` job) and against the Docker image (`scripts/test-image.sh`), checks the MSRV with `RUSTUP_TOOLCHAIN=1.85`, and runs a pinned `cargo-deny` (0.22.2) built from source. CodeQL, dependency review, OpenSSF Scorecard, Dependabot and PR labelling workflows were added.
- `publish.yml` replaces `release.yml`. A `vX.Y.Z` tag is checked against `Cargo.toml`, `server.json` and this changelog. Each release binary passes the `smoke` suite, and the image is pushed by digest and passes `smoke` and `e2e` before it is tagged. Every release file gets a build-provenance attestation. Publishing waits for the `release` environment reviewers. crates.io is reached through OIDC trusted publishing, with no stored token. The GitHub Release is created as a draft and published last.
- **Container tags:** releases push `X.Y.Z`, `X.Y` and `latest` (prereleases only `X.Y.Z`).
- **MCP registry:** `server.json` is named `io.github.xkid1/webauthn-mcp`, points at the `xkid1/webauthn-mcp` repository, and lists the OCI image `ghcr.io/xkid1/webauthn-mcp:X.Y.Z` (`registryType: "oci"`) as its package, with the required env vars `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME` and `WEBAUTHN_ORIGINS` and a required named volume (`--mount type=volume,src=webauthn-mcp-data,dst=/data`) so credentials survive container restarts. The image carries the label `io.modelcontextprotocol.server.name="io.github.xkid1/webauthn-mcp"`, which the registry uses to verify ownership. The release verify job asserts these values.
- The Dockerfile pins the bookworm build image and the distroless runtime image by digest, and `/data` is owned by the non-root user.

### Migration

- **Library users:**
  - Take the signed-in identity from `FinishedAuthentication::user_id`, never from `verified.user_handle`.
  - To add a credential to a user who already has one, pass the `enrollment_grant` from their latest user-verified `finish_authentication` (on a `ceremonyId`) as `RegistrationOptionsInput::enrollment_grant`. Re-enrolling an existing user without it fails with `ENROLLMENT_NOT_AUTHORIZED`.
  - Users whose credentials were all deleted need `CredentialStore::clear_tombstone` (after an out-of-band identity check) before they can register again.
  - Struct literals need the new fields: `enrollment_grant: None` for `RegistrationOptionsInput` (it has no `Default`), and the new config fields for `ResolvedConfig`. `RelyingPartyConfig` literals can use `..Default::default()`.
  - `ErrorCode::ALL` now has 31 entries; update exhaustive `match` statements for `ErrorCode::EnrollmentNotAuthorized` and `ErrorCode::StoreLimitReached`.
  - Handle `STORE_LIMIT_REACHED` from `CredentialStore::delete` (and `webauthn_delete_credential`): nothing was deleted. Alert an operator, who prunes with `clear_revocation` / `clear_tombstone` after review, then retry.
  - Update matches on `USER_HANDLE_MISMATCH` for forged assertions, which now return `SIGNATURE_INVALID`.
  - Make sure user handles are base64url of 1–64 bytes, build inputs from JSON objects (not arrays), and remove unknown keys from `authenticatorSelection` in config files.
- **If you pass `credential` to `webauthn_verify_authentication`** (your own store): set `allowCallerCredentials: true` (or `WEBAUTHN_ALLOW_CALLER_CREDENTIALS=true`) and pass `expectedUserHandle` to declare the owner. Users who have, or had, credentials in the server store must sign in with those.
- **If you use `expectedChallenge`:** set `allowExplicitChallenge: true` (or `WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE=true`), use challenges of at least 16 bytes, and enforce single use and expiry yourself. Switching to `ceremonyId` is safer.
- **Scripts that read `--help` or `--version` from stderr** must read stdout now.
- **Docker users:** mount a named volume at `/data` (without one, `--rm` deletes the anonymous volume and its credentials), and don't let two running servers share one volume or credentials file: the store does not lock it.
- **Before upgrading,** back up the credentials file. A file with more than 10,000 revoked IDs or tombstoned users is refused at startup. After the first write it is version 2. Builds without the revocation list cannot read it, and builds without tombstones drop `tombstonedUserIds` when they next write it.

## [0.1.0] - 2026-11-23

### Added

- **MCP server over stdio.** It is dual-era: it serves MCP 2026-07-28 (stateless `_meta`, `server/discover`, `resultType`, cache hints) and legacy `initialize` clients (2025-11-25, 2025-06-18, 2025-03-26).
- **Ten tools:**
  - registration and authentication options and verification
  - credential list and delete
  - `inspect` (decode only)
  - Android origin and `assetlinks.json`
  - config
- **Three resources:** `webauthn://config`, `webauthn://error-codes` and `webauthn://guide`.
- **Relying party:** WebAuthn L3 §7.1 and §7.2 verification with single-use ceremony handles and a JSON-file credential store (atomic writes, mode 0600).
- **In-crate codecs:** CBOR, COSE (EdDSA, Ed25519, ES256, ES384, RS256/384/512, PS256/384/512), ASN.1/X.509, and base64url.
- **Attestation:** `none`, `packed` (self and x5c) and `fido-u2f`, with chain validation against PEM or DER trust anchors.
