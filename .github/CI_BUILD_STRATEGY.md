# CI, release and repository automation

How the GitHub Actions workflows for `webauthn-mcp` (Rust MCP server, lib `webauthn_mcp` +
bin `webauthn-mcp`) fit together, what each check runs, and the one-time repository
settings they rely on. The workflows never change settings themselves.

## Principles

- **Same commands locally and in CI.** They are the ones in `CLAUDE.md`; CI sets
  `RUSTFLAGS=-D warnings` and always passes `--locked` (`Cargo.lock` is committed).
- **Minimal, audited dependencies** (`ring`, `serde`, `serde_json`): `cargo-deny` enforces
  licences, sources, bans and advisories; Dependabot never auto-merges a `cargo` update.
- **Least privilege.** Every workflow starts from `permissions: {}` (or `contents: read`);
  jobs request only what they need. `pull_request_target` workflows never check out PR code.
- **One required check.** `CI ok` aggregates the matrix, so branch protection does not depend
  on job names, and docs-only PRs (all Rust jobs skipped) can still merge.

## Workflow map

| File | Trigger | Jobs | Required? |
| --- | --- | --- | --- |
| `workflows/ci.yml` | PR, push to `main`, weekly, manual, `workflow_call` | `Changes`, `Check (os)` x3, `E2E (os)` x3, `MSRV (1.85)`, `Docker image`, `cargo-deny`, **`CI ok`** | `CI ok`: yes |
| `workflows/test.yml` | PR, push to `main`, manual | `Tests` (`cargo test --locked`) | no (standalone convenience workflow; `ci.yml` remains required) |
| `workflows/e2e.yml` | PR, push to `main`, manual | `E2E (release binary)` (smoke + e2e) | no (standalone convenience workflow; `ci.yml` remains required) |
| `workflows/publish.yml` (Publish) | tag `v*.*.*` | see "Release process" | n/a |
| `workflows/codeql.yml` | PR, push to `main`, weekly | `Analyze (rust)`, `Analyze (actions)` | recommended |
| `workflows/dependency-review.yml` | PR | `Dependency review` | yes |
| `workflows/pr-title.yml` | PR opened/edited | `PR title` (Conventional Commits) | optional |
| `workflows/pr-labeler.yml` | PR | labels from `labeler.yml` | no |
| `workflows/pr-welcome.yml` | first issue / PR | greeting | no |
| `workflows/dependabot-auto-merge.yml` | Dependabot PRs | auto-merge of group `github-actions-minor-patch` only | no |
| `workflows/scorecard.yml` | `main`, branch-protection change, weekly | OpenSSF Scorecard to code scanning | no |
| `workflows/stale.yml` | daily | stale after 60 days, close 14 days later | no |
| `actions/changes` | used by `ci.yml` | `code=false` when only docs/metadata changed | n/a |
| `dependabot.yml` | weekly | `cargo`, `github-actions`, `docker`; 5-day cooldown | n/a |
| `release.yml` | read by GitHub | release-notes categories by PR label | n/a |

## Check commands (what `ci.yml` runs)

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                        # ubuntu, macos, windows
cargo build --release --locked
cargo run --release --locked -- --check-config --config examples/config.example.json
# E2E job: the end-user suites against the release binary (host files enabled)
WEBAUTHN_MCP_CMD=target/release/webauthn-mcp WEBAUTHN_MCP_E2E_HOST_FILES=1 \
  cargo test --locked --test smoke --test e2e
RUSTUP_TOOLCHAIN=1.85 cargo check --locked --all-targets   # MSRV; rust-toolchain.toml would win over `rustup default`
docker build -t webauthn-mcp:ci . && docker run --rm webauthn-mcp:ci --version   # also asserts the io.modelcontextprotocol.server.name label
bash scripts/test-image.sh webauthn-mcp:ci   # smoke + e2e through `docker run --rm -i`
cargo deny check                           # cargo-deny 0.22.2, built with cargo install --locked
```

### End-user suites (`tests/smoke.rs`, `tests/e2e`)

They start the real binary over stdio like an MCP client (14 + 70 tests, about a second each).
`cargo test --locked` already runs them against the debug build. `WEBAUTHN_MCP_CMD` (split on
whitespace) points them at something else: a release binary, or an image through
`scripts/test-image.sh`, which holds the exact `-e WEBAUTHN_*` list (from the header of
`tests/e2e/main.rs`). Tests that need host files run only with `WEBAUTHN_MCP_E2E_HOST_FILES=1`,
which is correct for a host binary and wrong for a container. Locally:

```bash
cargo build --release --locked
WEBAUTHN_MCP_CMD=target/release/webauthn-mcp WEBAUTHN_MCP_E2E_HOST_FILES=1 cargo test --locked --test smoke --test e2e
docker build -t webauthn-mcp:local . && bash scripts/test-image.sh webauthn-mcp:local
```

`actions/changes` reports `code=false` only when a PR or push to `main` touches nothing but an
allow-list of docs (root `README/CHANGELOG/SECURITY/CLAUDE.md`, `LICENSE`, `.github/*.md`, issue
templates, `FUNDING.yml`). Everything else, including every workflow edit, runs the full set.
`cargo-deny` always runs. The weekly run catches new RustSec advisories and stable lints.

## Release process

1. Bump `version` in `Cargo.toml` (+ `Cargo.lock`) and `server.json` (`version`,
   `packages[].version`), and move CHANGELOG `[Unreleased]` entries under `## [X.Y.Z]`. Merge to `main`.
2. Tag that commit: `git tag vX.Y.Z && git push origin vX.Y.Z`. Do not create the release by hand.
3. `publish.yml` runs, in this order (nothing is public until the approval):
   - **CI** (`ci.yml` via `workflow_call`) and **Verify release**: tag is `vMAJOR.MINOR.PATCH[-pre]`
     and on `main`; tag == `Cargo.toml` == `server.json`; `server.json` has the real name
     `io.github.xkid1/webauthn-mcp`, an OCI package (`registryType: oci`, identifier
     `ghcr.io/xkid1/webauthn-mcp[:X.Y.Z]`, version == tag) and the repository URL; the Dockerfile has
     the registry ownership label; CHANGELOG heading exists; `cargo package --locked` succeeds (the `.crate` is kept as an asset).
   - **Binary (x5)**: Linux x86_64/aarch64 (glibc 2.35), macOS aarch64 and x86_64 (cross-compiled on
     Apple silicon), Windows x86_64. Read-only jobs, exact Rust 1.100.1. Each binary must pass
     `--version` and `cargo test --test smoke` on its runner (x86_64 macOS only under Rosetta, else skipped).
   - **Attest release files**: `SHA256SUMS` plus a provenance attestation for every file.
   - **Approve release**: waits for the `release` environment reviewers.
   - **Container image**: build the multi-arch image and push it **by digest, untagged** (provenance
     `mode=max`, SBOM); run smoke + e2e against that digest; only then add the `X.Y.Z`/`X.Y` tags to the
     same digest (`imagetools create`, nothing rebuilt) and attest it. Fails if `X.Y.Z` already exists.
     A failed test leaves an untagged, unreferenced digest in GHCR (harmless; delete it in package settings).
   - **GitHub Release (draft)**: verifies the attestations, checks the tag still points at the
     built commit, creates a **draft** with generated notes (`release.yml`) and the attested files.
   - **Publish to crates.io**: second `release` approval (last point of no return), OIDC token,
     `cargo publish --locked --no-verify`. Skips itself if that version is already on crates.io.
   - **Publish GitHub Release**: only now does the draft become public.
4. If a job fails, use **Re-run failed jobs** (not "re-run all": an existing image tag is refused).
   A failure after the image push leaves a draft release; fix and re-run, or bump the version.
5. **Never re-tag or overwrite a published version; bump instead.** The workflow refuses to touch a
   published release, an existing image tag, or a tag that moved.

### First release (automated bootstrap)

Trusted publishing requires an existing crate, so the first crates.io upload uses a temporary
API token in the same release workflow. No local `cargo publish` is needed.

1. Create a crates.io API token with **`publish-new` only** and add it as the repository Actions
   secret `CRATES_IO_BOOTSTRAP_TOKEN` (Settings -> Secrets and variables -> Actions). Do not use
   the token that was pasted into chat; revoke that token first and generate a replacement.
2. Push the version tag (for the initial release, `v0.1.0`). After CI, binary and container
   checks, the `release` environment approvals allow `publish.yml` to publish the crate and then
   make the GitHub Release public.
3. Once the crate exists, configure its crates.io trusted publisher: owner `xkid1`, repository
   `webauthn-mcp`, workflow `publish.yml`, environment `release`.
4. Delete the `CRATES_IO_BOOTSTRAP_TOKEN` repository secret. Later tags publish through OIDC
   trusted publishing without a stored crates.io token.

The workflow detects whether the crate exists. It uses the bootstrap secret only for the first
crate version, skips an already-published version on retries, and uses OIDC for later versions.

## Publishing to the MCP registry (manual, not automated)

`server.json` describes an OCI package: the GHCR image `ghcr.io/xkid1/webauthn-mcp`. The registry
checks ownership through the image label `io.modelcontextprotocol.server.name`, set in the
`Dockerfile` and equal to `server.json` `name` (`io.github.xkid1/webauthn-mcp`); CI and `Verify
release` both assert it. After the release has finished and the GHCR package is **public**, the
owner publishes the entry by hand with the registry's publisher CLI (`mcp-publisher`, authenticating
as the `io.github.xkid1` namespace, then `publish` from the repo root). The image must already
exist with that label, so this always comes after the release workflow, never before.

## Supply-chain controls

- Every action is pinned to a full commit SHA with a `# vX.Y.Z` comment; Dependabot updates both.
  `dtolnay/rust-toolchain` has no tags, so it is pinned to a `master` SHA (update by hand) and the
  compiler is chosen with `toolchain:`. Docker base images are pinned by tag **and** digest.
- `cargo-deny` (`deny.toml`): licence allow-list, crates.io only, yanked and wildcards denied. It is
  built from source (`cargo install --locked`, pinned version) instead of using the cargo-deny
  action, whose image downloads a tarball with no checksum.
- Dependabot: 5-day cooldown, grouped minor/patch, `build(deps)` / `ci(deps)` prefixes. Only
  `github-actions-minor-patch` auto-merges after `CI ok`; cargo, docker and release-path actions
  (`docker/*`, attest, crates-io-auth, upload/download-artifact) never do.
- Releases: attestations, SBOM, trusted publishing (no registry secret), exact compiler, no cache,
  `persist-credentials: false`, attestations verified again before upload.
- CodeQL (`rust`, `actions`), dependency review and Scorecard run on PRs and weekly.

## One-time repository settings (owner)

1. **Ruleset for `main`**: require a PR; required checks `CI ok` and `Dependency review` (`E2E (os)` and
   `Docker image` are folded into `CI ok`, so they need no entry of their own; a check can only be selected after it has run once); block force-pushes and deletion.
2. **Tag ruleset for `v*`** (required): only maintainers create tags; block updates and deletion.
3. **Environment `release`** (required): required reviewers (the owner); **deployment branches and
   tags restricted to tag pattern `v*`**. No secrets belong in it.
4. **Immutable releases** (Settings -> General -> Releases): enable, so a published release's tag
   and assets can never change.
5. **crates.io publishing**: for the first release, add `CRATES_IO_BOOTSTRAP_TOKEN` as a
   repository Actions secret with `publish-new` scope; after it creates the crate, configure the
   trusted publisher (owner `xkid1`, repository `webauthn-mcp`, workflow `publish.yml`, environment
   `release`) and remove the secret.
6. **GHCR**: after the first push, make the package public and link it to the repository.
7. **General**: allow auto-merge and squash merging.
8. **Code security**: private vulnerability reporting, Dependabot alerts, dependency graph, secret
   scanning with push protection, and **CodeQL default setup OFF** (`codeql.yml` is advanced setup).
9. **Actions**: default token read-only; "Allow GitHub Actions to create and approve pull requests" off.
10. **Labels to create** (the labeler creates the path-based ones itself): `security`,
    `skip-changelog` (excluded from release notes), `pinned` (exempt from stale), `dependencies`
    (Dependabot), `good first issue`, plus GitHub's `bug`, `enhancement`, `question`.
    Path-based: `mcp`, `relying-party`, `android`, `protocol`, `attestation`, `types`, `utils`,
    `tests`, `docs`, `ci`, `docker`, `tooling`.

## Troubleshooting

- `CI ok` red: open the failed `Check (os)`, `E2E (os)`, `MSRV`, `Docker image` or `cargo-deny` job.
- `Verify release` fails: tag, `Cargo.toml`, `server.json` or CHANGELOG disagree (or `server.json`
  still has placeholders or is not the OCI entry). Fix on `main`, delete the unpublished tag, re-tag.
- crates.io 403: the trusted publisher must match owner, repository, workflow file and environment exactly.
