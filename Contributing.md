# Contributing to `webauthn-mcp`

Thanks for considering a contribution. Bug reports, security reviews, documentation fixes, and
focused code changes are welcome.

Before contributing, read the [Code of Conduct](CODE_OF_CONDUCT.md), the [security policy](SECURITY.md),
and the architecture and development notes in [CLAUDE.md](CLAUDE.md).

## Report a bug or suggest a change

- Search [existing issues](https://github.com/xkid1/webauthn-mcp/issues) before opening a new one.
- Use the repository's issue templates and provide a small, reproducible example where possible.
- Do not post security vulnerabilities publicly. Follow the private reporting instructions in
  [SECURITY.md](SECURITY.md).
- Never include real credentials, private keys, enrollment grants, or user data in an issue or
  pull request.

## Prepare a change

1. Fork the repository and create a branch for your change.
2. Keep the change focused and explain the user-facing problem it solves.
3. Add or update tests for behavior changes. Security checks should test rejection paths and
   assert the expected stable `ErrorCode`.
4. Update the README, examples, and `CHANGELOG.md` when behavior or public interfaces change.
5. Do not add dependencies without maintainer approval. Do not publish a crate or push a release
   tag; releases are managed by the maintainer.

Follow the architecture and security rules in [CLAUDE.md](CLAUDE.md), especially strict input
validation, fail-closed verification, secret-safe logging, and the one-way layer structure
(`apps → libs → utils → types`).

## Check your changes

Install the stable Rust toolchain specified by `rust-toolchain.toml`, then run these from the
repository root:

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The test command includes the stdio smoke and E2E tests. To run just those suites against a
release binary:

```bash
cargo build --release --locked
WEBAUTHN_MCP_CMD=target/release/webauthn-mcp WEBAUTHN_MCP_E2E_HOST_FILES=1 \
  cargo test --locked --test smoke --test e2e
```

CI also checks the release build, supported Rust version, Docker image, and dependency policy.
See [CI_BUILD_STRATEGY.md](.github/CI_BUILD_STRATEGY.md) for the workflow details.

## Open a pull request

- Use a [Conventional Commit](https://www.conventionalcommits.org/) title, such as
  `fix(mcp): reject malformed tool arguments` or `docs: explain VS Code setup`.
- Describe the change and why it is needed. Link the related issue when there is one.
- List the checks you ran and note any checks you could not run.
- Complete the repository's [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
- Keep the pull request focused; avoid unrelated formatting or generated files.

The maintainer will review the change and may ask for revisions before merging.
