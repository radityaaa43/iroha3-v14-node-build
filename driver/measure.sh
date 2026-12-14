#!/usr/bin/env bash
# Measure prove-transfer (1 input, 2 outputs) in the driver image on this runner, for a Merkle tree of 1 leaf and of 4096
# leaves. Per run (each run in a FRESH container: cold process, as the wallet driver's per-request invocation is):
#   wall_ms            wall clock around the prover process only (background start .. wait)
#   cpu_ms             user_ms + sys_ms: CPU time of the prover process, from bash `times` (children line) read after
#                      `wait`, minus the same line read just before the start, so cat/jq/etc. are not counted. The
#                      timing is 1 ms at best and may be coarser (kernel tick); cpu_ms > wall_ms means several threads.
#   rss_hwm_kb         peak resident set of the prover: VmHWM from /proc/<pid>/status, polled every 5 ms and the last
#                      value read is kept. VmHWM is the process's own high-water mark and includes resident pages of the
#                      mapped binary and libraries. Sampling may miss the last ms before exit, so this is a LOWER BOUND
#                      of the true maximum (the final allocation burst, if any, can be missed).
#   cgroup_peak_bytes  cgroup v2 memory.peak of the container: counts only pages charged to this container (includes
#                      bash, jq, the request file in tmpfs/page cache, and the prover). Pages of the binary already
#                      cached by earlier containers are not charged here, so it can be below rss_hwm_kb (run 49347831075:
#                      7.0-8.5 MB against 10.8-11.7 MB).
# Summary per size: min / median / max of wall_ms, cpu_ms, rss_hwm_kb, cgroup_peak_bytes. Runs on GitHub-hosted runners
# (build-driver-image.yml and measure-driver-image.yml); the numbers go to the job summary for the finding.
#   driver/measure.sh <image-tag> [runs=5]
# The requests hold a throwaway spend key: they live in runner temp files that are deleted at exit and are never printed.
set -euo pipefail
TAG=${1:?usage: measure.sh <image-tag> [runs]}
RUNS=${2:-5}
SIZES=(1 4096)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out() { echo "$1"; [[ -z ${GITHUB_STEP_SUMMARY:-} ]] || echo "$1" >>"$GITHUB_STEP_SUMMARY"; }

# Prepare both requests once, inside one container; only the request JSON lines leave it (to the temp files), never printed.
# Line 1: tree of 1 leaf. Line 2: tree of 4096 leaves = C0 at leaf 0 (the input note) + 4095 copies of C1 (a second note
# of the recipient, fresh rho) at leaves 1..4095.
read -r -d '' prep <<'INNER' || true
set -euo pipefail
H=cbdc_confidential_v2
rnd() { head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
F=$("$H" keygen); T=$("$H" keygen)
A=$("$H" new-asset-id | jq -r .)
rho0=$(rnd)
C0=$(jq -n --arg a "$A" --arg r "$rho0" --argjson f "$F" '{asset:$a,amount:1000,rho:$r,owner_tag:$f.owner_tag}' | "$H" note | jq -r .)
C1=$(jq -n --arg a "$A" --arg r "$(rnd)" --argjson t "$T" '{asset:$a,amount:1,rho:$r,owner_tag:$t.owner_tag}' | "$H" note | jq -r .)
# n = number of leaves; built inside one jq call (a 4096-leaf tree is too large for one argv value).
mk() { jq -nc --argjson n "$1" --arg a "$A" --arg c0 "$C0" --arg c1 "$C1" --arg r0 "$rho0" --arg r1 "$(rnd)" --arg r2 "$(rnd)" --argjson f "$F" --argjson t "$T" '{
  chain:"driver-image-measure", asset:$a, spend_key:$f.spend_key, tree:([$c0] + [range($n - 1) | $c1]),
  inputs:[{amount:1000,rho:$r0,diversifier:$f.diversifier,leaf_index:0}],
  outputs:[{amount:600,rho:$r1,owner_tag:$t.owner_tag},{amount:400,rho:$r2,owner_tag:$f.owner_tag}]}'; }
mk 1
mk 4096
INNER
docker run --rm --entrypoint bash "$TAG" -c "$prep" >"$tmp/requests.ndjson"
for n in "${SIZES[@]}"; do
  line=$(( n == 1 ? 1 : 2 ))
  sed -n "${line}p" "$tmp/requests.ndjson" >"$tmp/request-$n.json"
  jq -e --argjson n "$n" '(.inputs|length==1) and (.tree|length==$n)' "$tmp/request-$n.json" >/dev/null \
    || { echo "FAIL request for $n leaves not prepared" >&2; exit 1; }
done
rm -f "$tmp/requests.ndjson"

# One run: read the request from stdin, run the prover in the background, sample its VmHWM, then report
# "wall_ms cpu_ms user_ms sys_ms rss_hwm_kb cgroup_peak_bytes" (a '?' where a value is unavailable).
# Subtleties, all deliberate:
#  - `times` is run with its output redirected to a file, NOT in $(...) or a pipe: those fork a subshell whose own
#    process times start at zero, so they would print zeros instead of this shell's children.
#  - the 5 ms wait uses `read -t` on an fd held open for write by this shell (nothing ever arrives), and the status
#    file is read with the `read` builtin: a `sleep` or `grep` per poll would be a reaped child and would be added to
#    the children CPU time that `times` reports.
#  - the wall clock is $EPOCHREALTIME (bash 5), also fork-free.
read -r -d '' one <<'INNER' || true
set -euo pipefail
[[ -n ${EPOCHREALTIME:-} ]] || { echo "FAIL bash without EPOCHREALTIME" >&2; exit 1; }
cat >/tmp/req.json
exec 9<> <(:)
pid=
hwm=
poll_hwm() {
  local k v _
  while read -r k v _; do
    [[ $k == VmHWM: ]] && { hwm=$v; return 0; }
  done 2>/dev/null </proc/$pid/status || :
}
times >/tmp/t0
s=${EPOCHREALTIME/[.,]/}
cbdc_confidential_v2 prove-transfer </tmp/req.json >/tmp/out.json & pid=$!
while kill -0 "$pid" 2>/dev/null; do
  poll_hwm
  read -r -t 0.005 -u 9 || :
done
wait "$pid" || { echo "FAIL prove-transfer exited non-zero ($?)" >&2; exit 1; }
e=${EPOCHREALTIME/[.,]/}
times >/tmp/t1
# children line of `times` is line 2: "<user> <sys>" as NmS.SSSs; take the difference end - start
read -r user sys < <({ sed -n 2p /tmp/t0; sed -n 2p /tmp/t1; } | awk '
  function ms(x,  a) { split(x, a, /[ms]/); return a[1] * 60000 + a[2] * 1000 }
  NR == 1 { u0 = ms($1); s0 = ms($2) }
  NR == 2 { printf "%d %d\n", ms($1) - u0 + 0.5, ms($2) - s0 + 0.5 }')
jq -e '(.nullifiers|length==1) and (.outputs|length==2) and ((.proof_b64 // "")|length>0)' /tmp/out.json >/dev/null \
  || { echo "FAIL prove-transfer output has no proof_b64 or wrong shape" >&2; exit 1; }
peak=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo '?')
echo "$(( (e - s) / 1000 )) $(( user + sys )) $user $sys ${hwm:-?} $peak"
INNER

# summ <name> <column> <file>: min / median (middle of the sorted list) / max of one column of the runs file.
summ() {
  local v
  mapfile -t v < <(cut -d' ' -f"$2" "$3" | grep -E '^[0-9]+$' | sort -n)
  if (( ${#v[@]} )); then
    echo "$1 min=${v[0]} median=${v[$(( ${#v[@]} / 2 ))]} max=${v[-1]} (n=${#v[@]})"
  else
    echo "$1 ?"
  fi
}

digest=$(docker inspect --format '{{index .RepoDigests 0}}' "$TAG" 2>/dev/null || echo "$TAG")
out "### prove-transfer 1-in-2-out, image \`$digest\`"
out "runner: nproc=$(nproc), cpu=$(lscpu | sed -n 's/^Model name: *//p' | head -1), kernel=$(uname -r)"
out "free -m: $(free -m | sed -n 2p | tr -s ' ')"
for n in "${SIZES[@]}"; do
  out "#### tree of $n leaves"
  : >"$tmp/runs-$n.txt"
  for i in $(seq "$RUNS"); do
    r=$(docker run --rm -i --entrypoint bash "$TAG" -c "$one" <"$tmp/request-$n.json")
    read -r wall cpu user sys rss peak <<<"$r"
    out "run $i leaves=$n wall_ms=$wall cpu_ms=$cpu user_ms=$user sys_ms=$sys rss_hwm_kb=$rss cgroup_peak_bytes=$peak"
    echo "$wall $cpu $user $sys $rss $peak" >>"$tmp/runs-$n.txt"
  done
  out "leaves=$n $(summ wall_ms 1 "$tmp/runs-$n.txt")"
  out "leaves=$n $(summ cpu_ms 2 "$tmp/runs-$n.txt")"
  out "leaves=$n $(summ rss_hwm_kb 5 "$tmp/runs-$n.txt")"
  out "leaves=$n $(summ cgroup_peak_bytes 6 "$tmp/runs-$n.txt")"
done
