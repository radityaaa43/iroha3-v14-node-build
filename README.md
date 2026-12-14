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

## Driver image

[`driver/`](driver/) builds `ghcr.io/radityaaa43/iroha3-v14-driver`, everything a V14 wallet driver shells out to: the
upstream `iroha` CLI (from the pinned V14 node image `iroha3-v14-node`, `fbe677b9…`, by digest) and the helper
`cbdc_confidential_v2` (an example of crate `iroha_cli`, source in [`driver/cbdc_confidential_v2.rs`](driver/cbdc_confidential_v2.rs)),
which keygens, builds notes and memos and proves confidential transfers over stdin/stdout. It runs on GitHub-hosted
runners ([`build-driver-image.yml`](.github/workflows/build-driver-image.yml)); the job summary prints the digest to pin
and the `prove-transfer` timings.

[`driver/build.sh`](driver/build.sh) changes no upstream source. It fetches upstream at `fbe677b98ed309808074ec5a0a8a16de2a0c2286`,
adds two files to the checkout, the V14 lock [`image/Cargo.lock`](image/Cargo.lock) (upstream gitignores it) and the helper
example, and builds `cargo build --locked --release -p iroha_cli --example cbdc_confidential_v2` with the toolchain
of the node image build (`rust:1.93.1-slim-bookworm`, `mold`). The helper is copied onto the node image as
`/usr/local/bin/cbdc_confidential_v2`; the build prints the `sha256` of its source.

Before the push the build requires, inside the image (the log has PASS/FAIL lines only, no key, seed or proof):

- the `iroha` binary embeds `fbe677b9…` as its `VERGEN_GIT_SHA`, and `iroha tools version` against a one-peer
  `kagami localnet` (started by its own `start.sh`) reports it; this check also runs on the base node image before the
  compile, so it fails fast;
- the helper's stdin contract holds: `keygen`, `new-asset-id`, `note`, `prove-transfer` (1 input, 2 outputs, one of them
  change), `seal-memo`, `open-memos` (finds exactly that note) and `nullifier` (equals `nullifiers[0]` of the proof);
- no `*.key`, `*.pem`, `*.p12`, `*.seed`, `custody*` or `*.secret` file in the image outside the CA bundles.

[`driver/measure.sh`](driver/measure.sh) then runs `prove-transfer` (1 input, 2 outputs) five times, each in a fresh
container, and prints wall time and peak container memory (cgroup v2 `memory.peak`) per run with min, median and max, plus
the runner's `nproc`, `free -m` and CPU model, to the log and the job summary. The numbers belong to GitHub-hosted runner
hardware, not to the ACK nodes; the request is a throwaway test note kept in a temp file that is deleted afterwards.

The consumer, KPID-poc/Rupiah-Digital-Eksplorasi, pins the digest in
`platforms/iroha/deploy/v14/driver-image/kustomization.yaml`.
