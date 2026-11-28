# Pull Request

<!--
Thanks for contributing!
The PR title must follow Conventional Commits, e.g. `fix(relying-party): reject a BE=0, BS=1 response`.
Security vulnerabilities go in a private advisory (SECURITY.md), not a public PR.
-->

## Summary

<!-- What changed and why. Link the issue it fixes, e.g. "Fixes #123", and the spec step, e.g. "WebAuthn L3 §7.2 step 21". -->

## Change type

- [ ] Bug fix
- [ ] Feature or behavior change
- [ ] Security hardening (stricter check or new opt-in)
- [ ] Breaking change (removed/renamed public item, changed tool schema, a stricter default that can reject previously accepted input; `ErrorCode` values are only ever added)
- [ ] Refactor or maintenance
- [ ] Documentation, CI or packaging

## Verification

CI runs these on Linux, macOS and Windows, plus the MSRV (1.85) check and `cargo deny check`.
The required check is `CI ok`.

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --locked`
- [ ] smoke + e2e pass against the real binary (`cargo test --locked --test smoke --test e2e`; CI also runs them on the release binary and the Docker image)
- [ ] `cargo run --locked -- --check-config --config examples/config.example.json` (when config or examples changed)
- [ ] `cargo deny check` (when `Cargo.toml`, `Cargo.lock` or `deny.toml` changed)
- [ ] Tests added or updated for every behavior change; every new security check has a negative test asserting the right `ErrorCode`

## Review checklist

- [ ] No new dependency (or the maintainer approved it in the linked issue and `deny.toml` still passes)
- [ ] No `unsafe`, `unwrap`/`expect`/`panic!`, indexing or slicing in non-test code; nothing printed to stdout (it carries the JSON-RPC stream)
- [ ] No security default weakened (exact origins, `timing_safe_eq`, single-use ceremonies, UP/UV, BE/BS, algorithm allow-list, counter policy, fail-closed verification)
- [ ] Errors are `WebAuthnError` with an `ErrorCode`; messages and logs contain no challenges, keys, signatures, user handles or echoed client input
- [ ] Layering respected (`apps -> libs -> utils -> types`); tool arguments use strict types (`deny_unknown_fields`) with per-field limits
- [ ] If a tool changed: its `ToolDef` schema and description are updated, `destructive` / `read_only` / `idempotent` are correct, and the README tool catalogue matches
- [ ] If a `WEBAUTHN_*` variable was added: `config.rs`, the `--help` text in `main.rs` and `examples/` are updated
- [ ] `CHANGELOG.md` has an entry under **[Unreleased]**
- [ ] A version bump keeps `Cargo.toml`, `Cargo.lock` and `server.json` in sync
- [ ] No secrets or credential files committed
