# iroha3-v14-node-build

Builds the Iroha 3 V14 validator image `ghcr.io/radityaaa43/iroha3-v14-node`: upstream
[hyperledger-iroha/iroha](https://github.com/hyperledger-iroha/iroha) at `fbe677b98ed309808074ec5a0a8a16de2a0c2286`,
no patch, built with the upstream `Dockerfile` (profile `deploy`, default features, binaries `irohad`, `iroha`,
`kagami`). It runs on GitHub-hosted runners ([`build-image.yml`](.github/workflows/build-image.yml)).

[`image/build.sh`](image/build.sh) changes three builder-stage lines of the Dockerfile and no source: it names the
packages (`kagami` is not a default workspace member), pins the Rust image to the toolchain of the commit, and sets
`VERGEN_GIT_SHA` (`.dockerignore` drops `.git`). [`image/Cargo.lock`](image/Cargo.lock) is the lock file the V14
network's binaries were built with; upstream gitignores `Cargo.lock` at this commit, and a fresh resolve fails because
`halo2_gadgets` 0.3.1 has been yanked.

Before the push, the job starts a one-peer `kagami localnet` inside the image and requires irohad's startup line
`git_commit_sha="fbe677b9…"`. The job summary prints the digest to pin.
