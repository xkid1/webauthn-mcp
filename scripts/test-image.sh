#!/usr/bin/env bash
# Runs the end-user suites (tests/smoke.rs, tests/e2e) against a container image, exactly
# like an MCP client would start it: `docker run --rm -i <image>` over stdio.
#
#   scripts/test-image.sh <image-reference>
#
# Used by ci.yml (locally built image) and publish.yml (image by digest, before it is tagged).
# Needs docker and a Rust toolchain; run it from the repository root.
set -euo pipefail

image="${1:?usage: test-image.sh <image-reference>}"

# Every WEBAUTHN_* variable the suites set on the child process, copied verbatim from the
# header of tests/e2e/main.rs. `-e VAR` (no value) passes the harness's value through to the
# container. WEBAUTHN_CREDENTIALS_FILE is deliberately absent: the image sets its own path
# (/data/credentials.json), and the tests that need host files are skipped for containers.
vars=(
  WEBAUTHN_RP_ID WEBAUTHN_RP_NAME WEBAUTHN_ORIGINS WEBAUTHN_TIMEOUT_MS
  WEBAUTHN_USER_VERIFICATION WEBAUTHN_REQUIRE_USER_VERIFICATION WEBAUTHN_ATTESTATION
  WEBAUTHN_ALGORITHMS WEBAUTHN_COUNTER_POLICY WEBAUTHN_ALLOW_CALLER_CREDENTIALS
  WEBAUTHN_EXISTING_USER_ENROLLMENT WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE
)

cmd="docker run --rm -i"
for var in "${vars[@]}"; do
  cmd+=" -e $var"
done
cmd+=" $image"

# WEBAUTHN_MCP_E2E_HOST_FILES stays unset: the container cannot see the host's temp files.
unset WEBAUTHN_MCP_E2E_HOST_FILES
export WEBAUTHN_MCP_CMD="$cmd"
echo "WEBAUTHN_MCP_CMD=$WEBAUTHN_MCP_CMD"

cargo test --locked --test smoke
cargo test --locked --test e2e
