# ============================================================================
# Stage 1: Builder
# ============================================================================
FROM rust:1-bookworm AS builder

WORKDIR /usr/src/rrm

# Copy manifests and build script first to cache dependency layer
COPY Cargo.toml Cargo.lock build.rs ./
COPY proto ./proto
COPY src ./src

# Build release binary (uses protoc-bin-vendored so no external protoc needed)
RUN cargo build --release --locked

# ============================================================================
# Stage 2: Runtime (Distroless)
# ============================================================================
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

WORKDIR /app

# Copy compiled binary and config with nonroot ownership
COPY --chown=nonroot:nonroot --from=builder /usr/src/rrm/target/release/rrm /app/rrm
COPY --chown=nonroot:nonroot config /app/config

USER nonroot:nonroot

EXPOSE 50051 8080
STOPSIGNAL SIGTERM

ENV RRM_SERVER__LISTEN_ADDR="0.0.0.0:50051"
ENV RRM_SERVER__HTTP_LISTEN_ADDR="0.0.0.0:8080"

# Configure admin Basic Auth credentials at runtime (do not bake secrets into the image):
#   -e RRM_AUTH__ADMIN__USERNAME="admin"
#   -e RRM_AUTH__ADMIN__PASSWORD="<strong-secret>"
# Optional OAuth 2.0 / OIDC JWT configuration at runtime:
#   -e RRM_AUTH__OAUTH__ENABLED="true"
#   -e RRM_AUTH__OAUTH__ISSUER="https://idp.example.com/realms/master"
#   -e RRM_AUTH__OAUTH__JWKS_URL="https://idp.example.com/realms/master/protocol/openid-connect/certs"
#   -e RRM_AUTH__OAUTH__AUDIENCE="rrm"
#   -e RRM_AUTH__OAUTH__ADMIN_ROLE="rrm-admin"
#   -e RRM_AUTH__OAUTH__GROUPS_CLAIM="groups"
#   -e RRM_AUTH__OAUTH__SPACE_GROUP_PREFIX=""

ENTRYPOINT ["/app/rrm"]

