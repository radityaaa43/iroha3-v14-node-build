# syntax=docker/dockerfile:1.7
# Iroha 3 V14 driver image: the pinned V14 node image (irohad, iroha, kagami from upstream fbe677b9) plus the helper
# cbdc_confidential_v2, an example of crate iroha_cli built from the same checkout and lock. Built by driver/build.sh,
# which assembles the build context (upstream checkout + image/Cargo.lock + the helper source); do not build by hand.
FROM rust:1.93.1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update -y && \
    apt-get install -y build-essential mold
COPY . .
ARG CARGO_BUILD_JOBS="2"
# Same cache mounts and `mold --run` as upstream's builder. The target dir is a cache mount, so the binary is copied out
# in the same RUN.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    set -e; \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS}" mold --run cargo build --locked --release -p iroha_cli --example cbdc_confidential_v2; \
    mkdir -p /outbin; \
    cp /app/target/release/examples/cbdc_confidential_v2 /outbin/cbdc_confidential_v2

# V14 node image pinned by digest (platforms/iroha/deploy/v14/image in the consumer repo pins the same one). Runtime is
# debian bookworm-slim with curl and jq, user iroha (uid 1001).
FROM ghcr.io/radityaaa43/iroha3-v14-node:fbe677b9-01b640eca1b9376e0102507658a84052ec070055@sha256:5d7bf7a485bf62b7b70895df71be2f79269fb75a7b4d3be134dce8dfb8d5794e
COPY --from=builder --chmod=755 /outbin/cbdc_confidential_v2 /usr/local/bin/cbdc_confidential_v2
LABEL org.opencontainers.image.source=https://github.com/radityaaa43/iroha3-v14-node-build \
      org.opencontainers.image.revision=fbe677b98ed309808074ec5a0a8a16de2a0c2286
