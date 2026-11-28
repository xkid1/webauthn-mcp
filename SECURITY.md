# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (or go to <https://github.com/xkid1/webauthn-mcp/security/advisories/new>). Include a minimal reproduction, ideally as a failing test that uses the software authenticator in `tests/common`.

You will get an acknowledgement within 72 hours. Confirmed issues get a fix, a RustSec / GitHub advisory, and credit unless you decline it.

## Scope

In scope:

- any response that passes `webauthn_verify_*` when it should fail (origin, challenge, RP ID, flags, signature, counter, attestation)
- signing in as, or reporting the identity of, a user other than the credential's owner
- adding a credential to an existing user without a valid, user-verified enrollment grant, or to a tombstoned user
- a deleted (revoked) credential ID that still signs in or can be registered again, while it is on the revocation list
- a revocation or tombstone that is dropped (evicted, trimmed or lost on a failed write) instead of failing closed
- replay of a ceremony started with a `ceremonyId`
- tool arguments that bypass validation, or error messages that echo client input
- memory or CPU exhaustion through crafted input
- a credentials file that ends up inconsistent with memory, or is written with weaker permissions than `0600` on Unix
- anything that writes secrets (challenges, keys, signatures, user handles, enrollment grants) to stdout or stderr

Out of scope:

- certificate revocation and FIDO MDS status (documented non-goals)
- the security of the MCP client or host, including a host that calls destructive tools (`webauthn_verify_registration`, `webauthn_delete_credential`) without asking the user
- the security of the operator's machine, the credentials file's directory, or the container runtime

## Operator opt-ins that weaken guarantees

These settings are off by default. Turning them on is the operator's decision, and the weaker behaviour they allow is documented, not a vulnerability:

| Setting | What you give up |
| --- | --- |
| `allowCallerCredentials` | The caller vouches for a credential the server has never seen. Identity for such a sign-in is only as trustworthy as the caller's own store. The server still refuses a caller credential for a user who has, or had, stored credentials. |
| `allowExplicitChallenge` | The server keeps no state for `expectedChallenge`, so it cannot enforce single use or expiry. Replay protection is the caller's job, and the signature counter is often 0 for synced passkeys. This path never stores a registration or issues an enrollment grant. |
| `counterPolicy: lenient` | A counter regression (possible cloned authenticator) is reported as `counterWarning` instead of failing. |
| `allowCrossOrigin` | Ceremonies embedded in another top-level origin are accepted, limited to `allowedTopOrigins`. |

Other operator responsibilities:

- **Windows:** the credentials file's `0600` mode applies on Unix only. On Windows the file inherits its directory's ACL, so keep it in a directory only the server's account can read. A readable file exposes user names and public keys; a writable one lets anyone add credentials.
- **One process per credentials file (known limitation).** The store does not lock the file; each process keeps the full state in memory and writes it back whole. Two processes sharing one file, for example two MCP clients both using the registry install's shared `webauthn-mcp-data` volume, overwrite each other: a deletion or revocation can be undone (a deleted key signs in again) and signature counters can be rolled back (weakening clone detection). Use a separate file or volume per running server, or never run two at once.
- **Anonymous Docker volumes:** running the image without `--mount` / `-v` gives an anonymous `/data` volume that `docker run --rm` deletes on exit, losing credentials, revocations and tombstones. The server cannot detect this and prints no warning.

## Operator actions

### Store full (`STORE_LIMIT_REACHED`)

The revocation list and the tombstone list hold at most 10,000 entries each. They never drop an entry, because forgetting a revocation would let a deleted key back in. The owner accepted the cost: **when a list is full, every delete is refused, including revoking a compromised key**, until an operator makes room.

- **Symptoms:** `webauthn_delete_credential` (and `CredentialStore::delete`) fails with `STORE_LIMIT_REACHED` and nothing changes. A credentials file already over a limit is refused at startup (exit code 78).
- **Detection:**
  - `[webauthn-mcp] security event=store_near_limit list=revoked|tombstoned` on stderr at 90% (once per process run);
  - `event=store_limit_reached list=…` on each refused delete;
  - `webauthn_get_config`: `revokedCredentials` / `maxRevokedCredentials` and `tombstonedUsers` / `maxTombstonedUsers`.
  - A sudden run of `event=credential_deleted` lines suggests a client is deleting credentials to fill the list. Find out which client before pruning.
  - `event=revoked_credential_used` means a deleted credential ID was presented. It is logged before any signature check, because the key is gone and possession cannot be verified. Investigate it, but it is not proof that anyone holds the key.
- **Safe pruning:**
  1. Stop the server and back up the credentials file.
  2. Choose entries from the file itself (`revokedCredentialIds` and `tombstonedUserIds` are oldest first), using your own records of why each was deleted. **Log fingerprints cannot be matched to file entries:** they use a random salt that changes every process run.
  3. Remove a revoked ID only if that credential is known to be destroyed or no attacker can hold it. A pruned ID can be registered again and, with `allowCallerCredentials`, accepted as a caller-supplied credential.
  4. Prune with the library: `CredentialStore::open(path)`, then `clear_revocation(id)` or `clear_tombstone(user_id)`. Each call is persisted and logged (`revocation_cleared`, `tombstone_cleared`). These actions are deliberately not MCP tools.
  5. Restart the server and retry the refused deletes.

### Tombstone recovery

When a user's last credential is deleted, the user is tombstoned and cannot register a new passkey or be claimed through a caller-supplied credential. `CredentialStore::clear_tombstone` makes the user "new" again, so anyone who knows the `user.id` could then register a first passkey for it without a grant. Confirm the person's identity out of band first.

### Credentials file

Back it up before upgrading. Restore it only from a trusted copy: a hand-edited or restored file can re-introduce users or credentials. The loader drops any credential that is also on the revocation list.

## Security log

Security events go to **stderr** (stdout is the MCP JSON-RPC stream), one line each: `[webauthn-mcp] security event=<name> key=value …`. Events cover credential registration and deletion, tombstones, revocation and tombstone clearing, refused enrollments, store limits, enrollment grants, sign-in success and failure, and use of a revoked credential. The full table is in the README.

- `credential=` and `user=` are 8-hex-digit fingerprints (the first 4 bytes of SHA-256 over a per-process random salt and the value). They correlate events within one run only.
- `reason=` is a stable error code or a fixed category, never a message. `uv=`, `grant=` and `list=` take fixed values.
- The log contains no challenges, keys, signatures, enrollment grants, user names, raw user handles or raw credential IDs. A line that does is a vulnerability (in scope above).

## Verifying releases

Every release archive, `SHA256SUMS` and the `.crate` file has a GitHub build-provenance attestation signed by the `publish.yml` workflow. The container image has one too. With the [GitHub CLI](https://cli.github.com/):

```bash
# a downloaded release file
gh attestation verify webauthn-mcp-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz -R xkid1/webauthn-mcp

# the container image
gh attestation verify oci://ghcr.io/xkid1/webauthn-mcp:X.Y.Z -R xkid1/webauthn-mcp
```

To also pin the signing workflow, add `--signer-workflow xkid1/webauthn-mcp/.github/workflows/publish.yml`. You can check archive checksums against the release's `SHA256SUMS` with `sha256sum -c SHA256SUMS --ignore-missing`.

## Supported versions

During 0.x, only the latest minor release receives fixes.
