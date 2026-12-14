#!/usr/bin/env bash
# Build the Iroha 3 V14 validator image: upstream hyperledger-iroha/iroha at COMMIT, no patch, built with the upstream
# Dockerfile. Runs on GitHub-hosted runners (.github/workflows/build-image.yml), never on the operator host.
#   image/build.sh <image-tag>        Env: CARGO_BUILD_JOBS (default 2), IROHA_REPO (default upstream on GitHub)
# Consumer: KPID-poc/Rupiah-Digital-Eksplorasi pins the digest in platforms/iroha/deploy/v14/image/kustomization.yaml.
set -euo pipefail
COMMIT=fbe677b98ed309808074ec5a0a8a16de2a0c2286 # the V14 network's commit
RUST_IMAGE=rust:1.93.1-slim-bookworm             # rust-toolchain.toml at COMMIT; upstream's FROM rust:slim-bookworm floats
TAG=${1:?usage: build.sh <image-tag>}
REPO=${IROHA_REPO:-https://github.com/hyperledger-iroha/iroha}
here=$(cd "$(dirname "$0")" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$work/iroha
git init -q "$src"
git -C "$src" fetch -q --depth 1 "$REPO" "$COMMIT"
git -C "$src" checkout -q --detach FETCH_HEAD
[[ $(git -C "$src" rev-parse HEAD) == "$COMMIT" ]] || { echo "checkout is not $COMMIT" >&2; exit 1; }
mkdir -p "$src/dist" # the Dockerfile COPYs dist/ (prebuilt binaries, unused with USE_PREBUILT=0)
# Upstream gitignores Cargo.lock at COMMIT, so cargo would resolve against today's crates.io index (and fail:
# halo2_gadgets 0.3.1 is yanked). image/Cargo.lock is the lock the V14 network's binaries were built with.
cp "$here/Cargo.lock" "$src/Cargo.lock"

# Three builder-stage lines change, no source:
# - the packages: kagami is not a default workspace member, so the Dockerfile's own BINARIES default fails
#   ("no bin target named kagami"); the V14 binaries were built with the same three packages;
# - the Rust image pin;
# - VERGEN_GIT_SHA: .dockerignore drops .git, so without it the binaries report "unknown"
#   (crates/build-support/src/lib.rs); irohad logs it as git_commit_sha at startup (crates/irohad/src/main.rs).
#   IROHA_GIT_COMMIT_HASH is upstream's own build arg (crates/iroha_core/build.rs: RBC persistence).
pkgs="-p irohad -p iroha_cli -p iroha_kagami"
dockerfile=$work/Dockerfile
sed -e "s|^FROM rust:slim-bookworm AS builder|FROM $RUST_IMAGE AS builder|" \
  -e "s|set -- cargo \${CARGOFLAGS} build --profile|set -- cargo \${CARGOFLAGS} build $pkgs --profile|" \
  -e "s|^ARG IROHA_GIT_COMMIT_HASH=\"\"|ARG IROHA_GIT_COMMIT_HASH=\"\"\nENV VERGEN_GIT_SHA=$COMMIT|" \
  "$src/Dockerfile" >"$dockerfile"
grep -q "^FROM $RUST_IMAGE AS builder" "$dockerfile" && grep -qF "build $pkgs --profile" "$dockerfile" &&
  grep -q "^ENV VERGEN_GIT_SHA=$COMMIT" "$dockerfile" ||
  { echo "upstream Dockerfile builder lines changed; update image/build.sh" >&2; exit 1; }

DOCKER_BUILDKIT=1 docker build -f "$dockerfile" \
  --build-arg CARGOFLAGS=--locked \
  --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  --build-arg IROHA_GIT_COMMIT_HASH="$COMMIT" \
  --label org.opencontainers.image.source=https://github.com/radityaaa43/iroha3-v14-node-build \
  --label org.opencontainers.image.revision="$COMMIT" \
  -t "$TAG" "$src"

# The gate before any push: irohad must report COMMIT. irohad --version prints only the crate version; the commit is in
# its startup line git_commit_sha, so a one-peer kagami localnet is started inside the image until irohad logs it.
# This only needs the startup line: a plain kagami localnet is a non-Sora config, so irohad --sora on it never serves
# Torii. A check that needs Torii starts the network with kagami's start.sh instead (see driver/build.sh).
docker run --rm --entrypoint irohad "$TAG" --version
docker run --rm --entrypoint iroha "$TAG" --help >/dev/null
out=$(docker run --rm --entrypoint sh "$TAG" -c '
  cd /tmp && kagami localnet --peers 1 --out-dir n >/dev/null 2>&1 || { echo "kagami localnet failed"; exit 0; }
  timeout 30 irohad --sora --config n/peer0.toml 2>&1 | grep -m1 git_commit_sha')
grep -q "git_commit_sha=\"$COMMIT\"" <<<"$out" || { echo "image does not report $COMMIT: ${out:-no git_commit_sha line}" >&2; exit 1; }
echo "built $TAG; irohad reports git_commit_sha $COMMIT"
