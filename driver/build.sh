#!/usr/bin/env bash
# Build the Iroha 3 V14 driver image: the pinned V14 node image plus the helper cbdc_confidential_v2, built from upstream
# hyperledger-iroha/iroha at COMMIT with no source patch (only the example file and the V14 lock are added to the
# checkout). Runs on GitHub-hosted runners (.github/workflows/build-driver-image.yml), never on the operator host.
#   driver/build.sh <image-tag>        Env: CARGO_BUILD_JOBS (default 2), IROHA_REPO (default upstream on GitHub)
# Consumer: KPID-poc/Rupiah-Digital-Eksplorasi pins the digest in platforms/iroha/deploy/v14/driver-image/kustomization.yaml.
# The gate prints PASS/FAIL lines only: keys, seeds and proofs of its throwaway test notes never reach the log.
set -euo pipefail
COMMIT=fbe677b98ed309808074ec5a0a8a16de2a0c2286 # the V14 network's commit, same as image/build.sh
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
# Upstream gitignores Cargo.lock at COMMIT and a fresh resolve fails (halo2_gadgets 0.3.1 is yanked): use the lock the
# V14 network's binaries were built with.
cp "$here/../image/Cargo.lock" "$src/Cargo.lock"
# Upstream has no crates/iroha_cli/examples/ at COMMIT; Cargo discovers examples/*.rs by itself (no manifest change).
mkdir -p "$src/crates/iroha_cli/examples"
cp "$here/cbdc_confidential_v2.rs" "$src/crates/iroha_cli/examples/cbdc_confidential_v2.rs"
echo "helper source: $(sha256sum "$src/crates/iroha_cli/examples/cbdc_confidential_v2.rs")"

# ---- Gate: any FAIL exits 1 before the push. Everything runs inside the image, one throwaway container per check. ----
run() { docker run --rm --entrypoint bash "${2:-$TAG}" -c "$1"; }

# a. The CLI in the image carries COMMIT: one-peer localnet, wait for Torii, then `iroha tools version` (client git sha
#    and the server's version). irohad is started by the start.sh that kagami localnet writes: it runs from the network
#    directory with the --sora flag only when the config was generated for it (a bare `irohad --sora` on this config
#    never served Torii, run 49335886843). On failure only irohad's error lines are printed, without key-like lines.
read -r -d '' gate_cli <<'EOF2' || true
set -euo pipefail
cd /tmp
kagami localnet --peers 1 --out-dir n >/dev/null 2>&1 || { echo "FAIL kagami localnet"; exit 1; }
url=$(sed -n 's/^torii_url *= *"\(.*\)"/\1/p' n/client.toml | head -1)
[ -n "$url" ] || { echo "FAIL no torii_url in n/client.toml (files: $(ls n | tr '\n' ' '))"; exit 1; }
IROHAD_BIN=/usr/local/bin/irohad IROHA_CLI=/usr/local/bin/iroha bash n/start.sh >/tmp/start.log 2>&1 </dev/null &
diag() {
  echo "FAIL $1"
  ls n | tr '\n' ' '; echo
  for f in /tmp/start.log n/peer0.log; do
    [ -f "$f" ] || continue
    echo "-- $f (error lines, key-like lines dropped)"
    grep -iE 'panic|error|fatal|failed' "$f" | grep -viE 'key|seed|secret|private' | cut -c1-300 | tail -15 || true
  done
  exit 1
}
grep -aqF fbe677b98ed309808074ec5a0a8a16de2a0c2286 "$(command -v iroha)" || { echo "FAIL iroha binary has no VERGEN_GIT_SHA"; exit 1; }
echo "PASS iroha binary embeds the commit (VERGEN_GIT_SHA)"
for _ in $(seq 180); do curl -sf -o /dev/null --max-time 2 "${url%/}/health" && break; sleep 1; done
curl -sf -o /dev/null --max-time 2 "${url%/}/health" || diag "torii /health not answering at $url after 180 s"
v=$(iroha --config n/client.toml tools version 2>&1) || diag "iroha tools version"
echo "$v" | grep -viE 'key|seed|secret|private'
grep -q fbe677b98ed309808074ec5a0a8a16de2a0c2286 <<<"$v" || diag "iroha CLI does not report the commit"
echo "PASS iroha CLI reports the commit"
EOF2
# Gate a first on the base node image (same iroha binary, no compile needed) so a broken check fails in minutes, then
# again on the built image.
base=$(sed -n 's/^FROM \(ghcr\.io\/[^ ]*\)$/\1/p' "$here/Dockerfile" | tail -1)
[[ -n $base ]] || { echo "no base image in driver/Dockerfile" >&2; exit 1; }
echo "gate a on base image $base"
run "$gate_cli" "$base"
DOCKER_BUILDKIT=1 docker build -f "$here/Dockerfile" \
  --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  -t "$TAG" "$src"

echo "gate a on $TAG"
run "$gate_cli"

# b. The helper's stdin contract: 1 input, 2 outputs (the second is change to the sender), memo round trip, and the
#    nullifier command agrees with the proof. Throwaway keys live in shell variables only; helper stderr is dropped so
#    no value can leak into the log; only PASS/FAIL lines are printed.
read -r -d '' gate_helper <<'EOF' || true
set -euo pipefail
H=cbdc_confidential_v2
fail() { echo "FAIL $1"; exit 1; }
pass() { echo "PASS $1"; }
rnd() { head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
j() { jq -r "$1" <<<"${2:-$F}"; } # field of the sender (F) or of the object given as $2
F=$("$H" keygen 2>/dev/null)
T=$("$H" keygen 2>/dev/null)
jq -e --argjson t "$T" '
  def h64: type=="string" and test("^[0-9a-f]{64}$");
  def ok: (.spend_key|h64) and (.diversifier|h64) and (.owner_tag|h64) and (.memo_seed|h64)
          and (.memo_pub|type=="string" and test("^[0-9a-f]+$"));
  ok and ($t|ok) and .spend_key != $t.spend_key' <<<"$F" >/dev/null || fail keygen
pass keygen
A=$("$H" new-asset-id 2>/dev/null </dev/null | jq -r .)
[ -n "$A" ] && [ "$A" != null ] || fail new-asset-id
pass new-asset-id
rho0=$(rnd); rho1=$(rnd); rho2=$(rnd)
C0=$(jq -n --arg a "$A" --arg r "$rho0" --arg o "$(j .owner_tag)" '{asset:$a,amount:1000,rho:$r,owner_tag:$o}' \
  | "$H" note 2>/dev/null | jq -r .)
[[ $C0 =~ ^[0-9a-f]{64}$ ]] || fail note
pass note
P=$(jq -n --arg a "$A" --arg sk "$(j .spend_key)" --arg dv "$(j .diversifier)" --arg c0 "$C0" \
  --arg r0 "$rho0" --arg r1 "$rho1" --arg r2 "$rho2" --arg to "$(j .owner_tag "$T")" --arg own "$(j .owner_tag)" '{
    chain:"driver-image-gate", asset:$a, spend_key:$sk, tree:[$c0],
    inputs:[{amount:1000,rho:$r0,diversifier:$dv,leaf_index:0}],
    outputs:[{amount:600,rho:$r1,owner_tag:$to},{amount:400,rho:$r2,owner_tag:$own}]}' \
  | "$H" prove-transfer 2>/dev/null) || fail prove-transfer
jq -e '(.nullifiers|length==1) and (.outputs|length==2)' <<<"$P" >/dev/null || fail "prove-transfer output shape"
pass "prove-transfer 1 input, 2 outputs"
OUT0=$(jq -r '.outputs[0]' <<<"$P")
M=$(jq -n --arg mp "$(j .memo_pub "$T")" --arg a "$A" --arg c "$OUT0" --arg r "$rho1" \
  '{memo_pub:$mp,asset:$a,commitment:$c,amount:600,rho:$r}' | "$H" seal-memo 2>/dev/null) || fail seal-memo
pass seal-memo
O=$(jq -n --arg ms "$(j .memo_seed "$T")" --arg ot "$(j .owner_tag "$T")" --arg a "$A" --argjson m "$M" \
  '{memo_seed:$ms,owner_tag:$ot,asset:$a,memos:[$m]}' | "$H" open-memos 2>/dev/null) || fail open-memos
jq -e --arg c "$OUT0" 'length==1 and .[0].commitment==$c and .[0].amount==600' <<<"$O" >/dev/null || fail "open-memos does not find exactly the sealed note"
pass "open-memos finds exactly the sealed note (amount 600)"
N=$(jq -n --arg a "$A" --arg sk "$(j .spend_key)" --arg r "$rho0" '{chain:"driver-image-gate",asset:$a,spend_key:$sk,rho:$r}' \
  | "$H" nullifier 2>/dev/null) || fail nullifier
jq -e --argjson p "$P" '.nullifier==$p.nullifiers[0]' <<<"$N" >/dev/null || fail "nullifier differs from nullifiers[0] of the proof"
pass "nullifier equals nullifiers[0] of the proof"
EOF
run "$gate_helper"

# c. Hygiene: no key, seed or custody file in the image (CA bundles under /etc/ssl and friends are not ours). Runs as
#    root so that no directory is unreadable.
n=$({ docker run --rm --user 0 --entrypoint find "$TAG" / -xdev \
  \( -path /etc/ssl -o -path /usr/share/ca-certificates -o -path /usr/lib/ssl -o -path /proc -o -path /sys \) -prune -o \
  \( -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.seed' -o -name 'custody*' -o -name '*.secret' \) \
  -print 2>/dev/null || true; } | wc -l)
[[ $n -eq 0 ]] || { echo "FAIL image holds $n key/seed/custody-like files"; exit 1; }
echo "PASS image hygiene: 0 key/seed/custody-like files"
echo "built $TAG; gate passed"
