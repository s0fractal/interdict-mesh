#!/usr/bin/env bash
# Two nodes on one host, meshed over loopback: A's only source fills A's claim table
# (drive.py sends up to 4 x COUNT addresses: 262 144 claims, 65 536 of them in the kernel map; B takes
# its whole share of them), then returns to observe, then to drop again. Both nodes' ticks, map sizes and
# mesh repair counters are sampled four times a second. Root, Linux, lab VM only; not run by CI.
#   sudo docs/measurements/2026-12-16-source-switch-at-bounds/source-switch.sh BINARY OUT_DIR [COUNT]
set -euo pipefail
BIN=$(realpath "$1"); OUT=$(realpath -m "$2"); COUNT=${3:-65536}
HERE=$(dirname "$(realpath "$0")"); DRIVE="$HERE/../2026-11-06-tick-at-bounds/drive.py"
rm -rf "$OUT"; mkdir -p "$OUT/a" "$OUT/b"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill -INT "$p" 2>/dev/null || true; done; sleep 2
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    ip link del isa0 2>/dev/null || true; ip link del isb0 2>/dev/null || true
}
trap cleanup EXIT
for l in isa isb; do ip link add ${l}0 type veth peer name ${l}1; ip link set ${l}0 up; ip link set ${l}1 up; done
"$BIN" --version | tee "$OUT/version.txt"
SRC=$(sed -n 's/^SOURCE = "\(.*\)"$/\1/p' "$DRIVE"); SRC=${SRC:-bounds}
modes() {
    printf '{"format":"interdict-source-modes/1","sources":[{"source":"%s","mode":"%s","cause":"measurement"}]}' "$SRC" "$1" >"$OUT/modes.tmp"
    mv "$OUT/modes.tmp" "$OUT/modes.json"
}
modes drop
A_PUB=$("$BIN" --key-file "$OUT/a/node.key" --print-public-key); B_PUB=$("$BIN" --key-file "$OUT/b/node.key" --print-public-key)
printf '[{"node_id": 2, "public_key": "%s"}]' "$B_PUB" >"$OUT/a/peers.json"
printf '[{"node_id": 1, "public_key": "%s"}]' "$A_PUB" >"$OUT/b/peers.json"
node() {   # node <dir> <id> <iface> <p2p> <metrics> <more...>
    local d=$1 id=$2 ifc=$3 p=$4 m=$5; shift 5
    RUST_LOG=warn "$BIN" --interface "$ifc" --node-id "$id" --state-file "$OUT/$d/state.json" \
        --db-path "$OUT/$d/events.sntl" --key-file "$OUT/$d/node.key" --peers-file "$OUT/$d/peers.json" \
        --p2p-bind "127.0.0.1:$p" --metrics-bind "127.0.0.1:$m" --peer-max-known 196608 --peer-max-active 196608 \
        --control-socket "$OUT/$d/control.sock" --ipc-socket "$OUT/$d/ipc.sock" "$@" >"$OUT/$d/node.log" 2>&1 &
    PIDS+=("$!")
}
node a 1 isa0 7961 9481 --source-modes-file "$OUT/modes.json"
node b 2 isb0 7962 9482 --seed-peer 127.0.0.1:7961
metric() { curl -s "http://127.0.0.1:$1/metrics" | awk -v m="$2" '$1 == m { print $2 }'; }
for _ in $(seq 1 100); do [ "$(metric 9481 interdict_p2p_active_peers)" = 1 ] && break; sleep 0.2; done
python3 "$HERE/samples.py" "$OUT/samples.csv" & PIDS+=("$!")
python3 "$DRIVE" --socket "$OUT/a/ipc.sock" --metrics http://127.0.0.1:9481/metrics --pid "${PIDS[0]}" \
    --out "$OUT/a/driven" --count "$COUNT" --conns 4 --hold 5 --max-seconds 240 --ttl 3600 >"$OUT/drive.txt" 2>&1
active() { metric "$1" 'interdict_blocks_active{family="ipv4"}'; }
FULL=$((4 * COUNT < 65536 ? 4 * COUNT : 65536))
for _ in $(seq 1 120); do [ "$(active 9482)" = "$FULL" ] && break; sleep 1; done
sleep 20
switch() {
    modes "$1"; local t0; t0=$(date +%s.%N)
    printf '%s %s ' "$t0" "$1" >>"$OUT/switches.txt"
    printf 'RELOAD_SOURCE_MODES\n' | timeout 30 nc -U -q5 "$OUT/a/control.sock" | tr '\n' ' ' >>"$OUT/switches.txt"
    printf '\n' >>"$OUT/switches.txt"
    sleep 60
}
switch observe
switch drop
for p in 9481:a 9482:b; do curl -s "http://127.0.0.1:${p%:*}/metrics" >"$OUT/${p#*:}/final-metrics.txt"; done
cat "$OUT/switches.txt"
