# Base images are pinned by version AND digest (Dependabot's docker ecosystem bumps both).
# To refresh by hand (read-only lookup):
#   docker buildx imagetools inspect rust:<version>-slim-bookworm
#   docker buildx imagetools inspect gcr.io/distroless/cc-debian12:nonroot
# Build and runtime are both Debian 12 (bookworm, glibc 2.36), so the dynamically linked
# binary runs unchanged in the runtime stage.
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# /data is created here because the distroless runtime has no shell to run mkdir.
RUN cargo build --release --locked \
    && strip target/release/webauthn-mcp \
    && mkdir /data

# Distroless, non-root (uid/gid 65532), no shell. An MCP stdio server has no port to probe,
# so there is no HEALTHCHECK; the MCP client owns the process lifecycle.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
# Owned by nonroot so WEBAUTHN_CREDENTIALS_FILE is writable; copied before VOLUME so a fresh
# named volume inherits this ownership.
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /src/target/release/webauthn-mcp /usr/local/bin/webauthn-mcp
# Proves ownership of the image to the MCP registry; must equal server.json `name`.
# The org.opencontainers.image.* labels are added at build time by docker/metadata-action
# in publish.yml, so they are deliberately not repeated here.
LABEL io.modelcontextprotocol.server.name="io.github.xkid1/webauthn-mcp"
USER 65532:65532
ENV WEBAUTHN_CREDENTIALS_FILE=/data/credentials.json
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/webauthn-mcp"]
