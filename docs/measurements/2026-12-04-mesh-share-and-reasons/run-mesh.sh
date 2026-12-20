#!/usr/bin/env bash
# Two nodes on one host, meshed over loopback: node A (measured) and its peer B. Root, Linux, lab
# VM only. Measurement only: nothing here is run by CI or by the node.
#   sudo docs/measurements/2026-12-04-mesh-share-and-reasons/run-mesh.sh BINARY OUT_DIR [HOLD [CONNS [CHURN_A [CHURN_B]]]]
#
# B's detector fills B's own claims (from 12.0.0.0) and, once B is full, retracts its oldest and
# replaces them (drive.py --churn retract-oldest: only claims within the support bound can be
# lifted); B sends every claim, retraction and lease to A. A takes them all (the whole
# peer share, MAX_KNOWN_CLAIMS - OWN_RESERVE, from this one peer, every one enforced or waiting
# for the kernel map), while A's own detector fills A's own room, its event ids, strikes and
# support. A's tick, its RSS and its metrics are sampled every second; both state files are
# summarised at the end. Each retraction's answer waits for the disk, and answers waiting together
# share one copy of the state, so CONNS connections a node retract about CONNS / 0.4 s claims a second.
# Copied from ../2026-11-07-tick-at-every-bound/run-mesh.sh; this copy also samples both nodes'
# mesh repair counters every 5 s (counters.csv): digest mismatches, snapshots sent, throttled
# requests and dropped broadcasts; since 2026-12-20 also the own and the peer retraction records, and the peer's claims
# taken in (enforced or held) and refused.
set -euo pipefail
BIN=$(realpath "$1"); OUT=$(realpath -m "$2"); HOLD=${3:-600}; CONNS=${4:-16}; CHURN_A=${5:-retract-oldest}; CHURN_B=${6:-retract-oldest}
HERE=$(dirname "$(realpath "$0")")
DRIVE="$HERE/../2026-11-06-tick-at-bounds/drive.py"
# CHURN_AT=N in the environment starts each driver's hold once it holds N claims (no table full).
CHURN_AT=${CHURN_AT:-0}
# CLAIM_TTL in the environment is each signal's ttl in seconds (0: the node's own).
CLAIM_TTL=${CLAIM_TTL:-0}
# CLAIM_TTL_FIRST=N gives that ttl to each driver's first N signals only.
CLAIM_TTL_FIRST=${CLAIM_TTL_FIRST:-0}
# NODE_LOG in the environment is the nodes' log filter.
NODE_LOG=${NODE_LOG:-warn}
rm -rf "$OUT"; mkdir -p "$OUT/a" "$OUT/b"
ip link add ima0 type veth peer name ima1
ip link add imb0 type veth peer name imb1
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill -INT "$p" 2>/dev/null || true; done
    sleep 3
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    ip link del ima0 2>/dev/null || true; ip link del imb0 2>/dev/null || true
}
trap cleanup EXIT
for l in ima0 ima1 imb0 imb1; do ip link set "$l" up; done
"$BIN" --version >"$OUT/version.txt"
A_PUB=$("$BIN" --key-file "$OUT/a/node.key" --print-public-key)
B_PUB=$("$BIN" --key-file "$OUT/b/node.key" --print-public-key)
printf '[{"node_id": 2, "public_key": "%s"}]' "$B_PUB" >"$OUT/a/peers.json"
printf '[{"node_id": 1, "public_key": "%s"}]' "$A_PUB" >"$OUT/b/peers.json"
# The whole peer share for B: 262144 - 65536.
SHARE=196608
RUST_LOG="$NODE_LOG" "$BIN" --interface ima0 --node-id 1 --state-file "$OUT/a/state.json" \
    --db-path "$OUT/a/events.sntl" --key-file "$OUT/a/node.key" --peers-file "$OUT/a/peers.json" \
    --p2p-bind 127.0.0.1:7951 --metrics-bind 127.0.0.1:9471 \
    --peer-max-known "$SHARE" --peer-max-active "$SHARE" \
    --control-socket "$OUT/a/control.sock" --ipc-socket "$OUT/a/ipc.sock" >"$OUT/a/node.log" 2>&1 &
A=$!; PIDS+=("$A")
RUST_LOG="$NODE_LOG" "$BIN" --interface imb0 --node-id 2 --state-file "$OUT/b/state.json" \
    --db-path "$OUT/b/events.sntl" --key-file "$OUT/b/node.key" --peers-file "$OUT/b/peers.json" \
    --p2p-bind 127.0.0.1:7952 --seed-peer 127.0.0.1:7951 --metrics-bind 127.0.0.1:9472 \
    --control-socket "$OUT/b/control.sock" --ipc-socket "$OUT/b/ipc.sock" >"$OUT/b/node.log" 2>&1 &
B=$!; PIDS+=("$B")
metric() { curl -s "http://127.0.0.1:$1/metrics" | awk -v m="$2" '$1 == m { print $2 }'; }
for _ in $(seq 1 100); do [ "$(metric 9471 interdict_p2p_active_peers)" = 1 ] && break; sleep 0.2; done
[ "$(metric 9471 interdict_p2p_active_peers)" = 1 ] || { echo "the nodes did not mesh" >&2; exit 1; }
# A's sampler: drive.py with no connections only samples, for at most --max-seconds.
python3 "$DRIVE" --socket "$OUT/a/ipc.sock" --metrics http://127.0.0.1:9471/metrics --pid "$A" \
    --out "$OUT/a/sampled" --conns 0 --max-seconds "$((HOLD + 400))" &
SAMPLER=$!
# Both nodes' mesh repair counters every 5 s.
(
    echo "t_s,node,digest_mismatches,snapshots_sent,sync_requests_throttled,dropped_urgent,own_records,peer_records,peer_taken,peer_refused,digest_matches"
    T0=$(date +%s.%N)
    while kill -0 "$A" 2>/dev/null; do
        T=$(echo "$(date +%s.%N) - $T0" | bc)
        for n in a:9471 b:9472; do
            M=$(curl -s "http://127.0.0.1:${n#*:}/metrics")
            P=$((3 - $([ "${n%%:*}" = a ] && echo 1 || echo 2))) # the other node's id
            # A peer has no row before its first claim: 0.
            c() { echo "$M" | awk -v m="interdict_mesh_claims_total{issuer=\"$P\",result=\"$1\"}" '$1 == m { s = $2 } END { print s + 0 }'; }
            v() { echo "$M" | awk -v m="$1" '$1 == m { print $2 }'; }
            echo "$T,${n%%:*},$(v interdict_mesh_digest_mismatches_total),$(v interdict_mesh_snapshots_sent_total),$(v interdict_mesh_sync_requests_throttled_total),$(v 'interdict_mesh_broadcasts_dropped_total{class="urgent"}'),$(v 'interdict_mesh_retraction_records{scope="own"}'),$(v 'interdict_mesh_retraction_records{scope="peer"}'),$(($(c enforced) + $(c held))),$(c refused),$(v interdict_mesh_digest_matches_total)"
        done
        sleep 5
    done
) >"$OUT/counters.csv" &
COUNTERS=$!
python3 "$DRIVE" --socket "$OUT/b/ipc.sock" --metrics http://127.0.0.1:9472/metrics --pid "$B" \
    --out "$OUT/b/driven" --hold "$HOLD" --max-seconds "$((HOLD + 400))" --churn "$CHURN_B" --churn-at "$CHURN_AT" --ttl "$CLAIM_TTL" --ttl-first "$CLAIM_TTL_FIRST" --conns "$CONNS" --first 12.0.0.0 &
DRIVE_B=$!
python3 "$DRIVE" --socket "$OUT/a/ipc.sock" --metrics http://127.0.0.1:9471/metrics --pid "$A" \
    --out "$OUT/a/driven" --hold "$HOLD" --max-seconds "$((HOLD + 400))" --churn "$CHURN_A" --churn-at "$CHURN_AT" --ttl "$CLAIM_TTL" --ttl-first "$CLAIM_TTL_FIRST" --conns "$CONNS"
wait "$DRIVE_B"
kill "$SAMPLER" 2>/dev/null || true; wait "$SAMPLER" 2>/dev/null || true
kill "$COUNTERS" 2>/dev/null || true; wait "$COUNTERS" 2>/dev/null || true
curl -s http://127.0.0.1:9471/metrics >"$OUT/a/final-metrics.txt"
curl -s http://127.0.0.1:9472/metrics >"$OUT/b/final-metrics.txt"
for n in a b; do
    python3 - "$OUT/$n/state.json" >"$OUT/$n/state-summary.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
print(json.dumps({k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in s.items()}, indent=1, sort_keys=True))
PY
done
ls -l "$OUT"/a/state.json "$OUT"/b/state.json >"$OUT/state-files.txt"
