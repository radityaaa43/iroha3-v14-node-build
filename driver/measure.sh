#!/usr/bin/env bash
# Measure prove-transfer (1 input, 2 outputs) in the driver image on this runner: wall time and peak container memory per
# run, each run in a FRESH container (cold process, as the wallet driver's per-request invocation is). Runs on GitHub-hosted
# runners (.github/workflows/build-driver-image.yml); the numbers go to the job summary for the finding.
#   driver/measure.sh <image-tag> [runs=5]
# The request holds a throwaway spend key: it lives in a runner temp file that is deleted at exit and is never printed.
set -euo pipefail
TAG=${1:?usage: measure.sh <image-tag> [runs]}
RUNS=${2:-5}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out() { echo "$1"; [[ -z ${GITHUB_STEP_SUMMARY:-} ]] || echo "$1" >>"$GITHUB_STEP_SUMMARY"; }

# Prepare the request once, inside a container; only the request JSON leaves it (to the temp file).
read -r -d '' prep <<'INNER' || true
set -euo pipefail
H=cbdc_confidential_v2
rnd() { head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
F=$("$H" keygen); T=$("$H" keygen)
A=$("$H" new-asset-id | jq -r .)
rho0=$(rnd)
C0=$(jq -n --arg a "$A" --arg r "$rho0" --argjson f "$F" '{asset:$a,amount:1000,rho:$r,owner_tag:$f.owner_tag}' | "$H" note | jq -r .)
jq -nc --arg a "$A" --arg c0 "$C0" --arg r0 "$rho0" --arg r1 "$(rnd)" --arg r2 "$(rnd)" --argjson f "$F" --argjson t "$T" '{
  chain:"driver-image-measure", asset:$a, spend_key:$f.spend_key, tree:[$c0],
  inputs:[{amount:1000,rho:$r0,diversifier:$f.diversifier,leaf_index:0}],
  outputs:[{amount:600,rho:$r1,owner_tag:$t.owner_tag},{amount:400,rho:$r2,owner_tag:$f.owner_tag}]}'
INNER
docker run --rm --entrypoint bash "$TAG" -c "$prep" >"$tmp/request.json"
jq -e '.inputs|length==1' "$tmp/request.json" >/dev/null || { echo "FAIL request not prepared" >&2; exit 1; }

# One run: read the request from stdin, time the prover, check the output, report the cgroup v2 peak.
read -r -d '' one <<'INNER' || true
set -euo pipefail
cat >/tmp/req.json
s=$(date +%s%N)
cbdc_confidential_v2 prove-transfer </tmp/req.json >/tmp/out.json
e=$(date +%s%N)
jq -e '(.nullifiers|length==1) and (.outputs|length==2) and ((.proof_b64 // "")|length>0)' /tmp/out.json >/dev/null \
  || { echo "FAIL prove-transfer output has no proof_b64 or wrong shape" >&2; exit 1; }
peak=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo '?')
echo "$(( (e - s) / 1000000 )) $peak"
INNER

out "### prove-transfer 1-in-2-out, image \`$TAG\`"
out "runner: nproc=$(nproc), cpu=$(lscpu | sed -n 's/^Model name: *//p' | head -1)"
out "free -m: $(free -m | sed -n 2p | tr -s ' ')"
walls=()
for i in $(seq "$RUNS"); do
  r=$(docker run --rm -i --entrypoint bash "$TAG" -c "$one" <"$tmp/request.json")
  read -r wall peak <<<"$r"
  out "run $i wall_ms=$wall peak_bytes=$peak"
  walls+=("$wall")
done
mapfile -t sorted < <(printf '%s\n' "${walls[@]}" | sort -n)
out "wall_ms min=${sorted[0]} median=${sorted[$(( ${#sorted[@]} / 2 ))]} max=${sorted[-1]} (n=${#sorted[@]})"
