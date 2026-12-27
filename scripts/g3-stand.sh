#!/usr/bin/env bash
# G3's two-node stand (ADR-0038): one source goes from observe to drop on its record in the store, and back
# to observe on a reproduced challenge, with no person in the loop.
#
# A sensor node (its detector is this script, signalling as source `stand-ids`) and a core node, each in its
# own network namespace, with an attacker and a client the operator knows is good, on one bridge with no
# route out. Beside the sensor: its Warrant 3 store, the shadow bridge (ADR-0036), the compiler (ADR-0037),
# a challenger and a replayer (scripts/source-challenge.py). Every step checks its own outcome.
#
#   sudo PY=/path/to/python scripts/g3-stand.sh [target/release]
#
# Needs root, iproute2, iputils ping, nc (openbsd) and curl; PY a Python with the pinned warrant-graph
# (.github/warrant-requirements.txt). Linux only. Takes about two minutes: the brake is one minute.
set -Eeuo pipefail
ABORTED_AT=""
trap 'ABORTED_AT="line $LINENO: $BASH_COMMAND"' ERR

BIN_DIR=$(cd "${1:-target/release}" && pwd)
ORCH="$BIN_DIR/orchestrator"; MON="$BIN_DIR/monitor"
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-python3}
WORK=$(mktemp -d); BR=g3st0; PIDS=(); FAILED=0; PASSED=0
SOURCE=stand-ids; GATE=(3 2 1/4); BRAKE=60; TTL=6
GOOD=10.251.0.40/29
declare -A ADDR=([sensor]=10.251.0.1 [core]=10.251.0.2 [attack]=10.251.0.66 [client]=10.251.0.40)
ATTACKERS=(10.251.0.70 10.251.0.71 10.251.0.72 10.251.0.73)
CLIENTS=(10.251.0.41 10.251.0.42)

check() {   # check <what> <command...>
    local what=$1; shift
    if "$@"; then echo "PASS $what"; PASSED=$((PASSED + 1)); else echo "FAIL $what"; FAILED=1; fi
}
say() { printf '     %s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }

cleanup() {
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    for p in "${PIDS[@]:-}"; do wait "$p" 2>/dev/null || true; done
    for n in sensor core attack client; do
        ip link del "g3-$n-h" 2>/dev/null || true
        ip netns del "g3-$n" 2>/dev/null || true
    done
    ip link del "$BR" 2>/dev/null || true
}
finish() {
    local code=$?
    cleanup
    [ -z "$ABORTED_AT" ] || { echo "FAIL scripts/g3-stand.sh aborted at $ABORTED_AT"; FAILED=1; }
    if [ "$FAILED" -eq 0 ] && [ "$code" -eq 0 ]; then
        echo "g3-stand: $PASSED passed, 0 failed"; rm -rf "$WORK"
    else
        echo "g3-stand: $PASSED passed, FAILED; logs kept in $WORK"; exit 1
    fi
}
trap finish EXIT
for tool in ip ping nc curl; do command -v "$tool" >/dev/null || { echo "g3-stand needs $tool"; exit 2; }; done
"$PY" -c 'import warrant.repo' 2>/dev/null || { echo "g3-stand needs PY with warrant-graph"; exit 2; }
cleanup

in_ns() { local n=$1; shift; ip netns exec "g3-$n" "$@"; }
reaches() { in_ns "$1" ping -c 1 -W 1 -I "$2" "$3" >/dev/null 2>&1; }   # reaches <ns> <from> <to>
fails_to_reach() { ! in_ns "$1" ping -c 2 -i 0.3 -W 1 -I "$2" "$3" >/dev/null 2>&1; }
audit() { "$MON" --dump "$WORK/$1/audit.log" 2>/dev/null; }
has() { local node=$1 text=$2 dump; dump=$(audit "$node") && grep -aqF -- "$text" <<<"$dump"; }
# lacks <node> <text>: its log was read whole and holds no such text; a log nobody could read shows nothing.
lacks() { local node=$1 text=$2 dump; dump=$(audit "$node") && ! grep -aqF -- "$text" <<<"$dump"; }
wait_for() {   # wait_for <seconds> <command...>
    local until=$((SECONDS + $1)); shift
    while [ "$SECONDS" -lt "$until" ]; do "$@" && return 0; sleep 0.5; done
    "$@"
}
signal() {   # signal <id> <target> <reason>: the sensor's detector, as source $SOURCE
    printf 'SIGNAL#%s:%s|%s|-|%s\n' "$1" "$SOURCE" "$2" "$3" | in_ns sensor nc -U -q1 "$WORK/sensor/ipc.sock" >/dev/null
}
outcome_of() { audit sensor | grep -a "BLOCK_OUTCOME|IP:$1|" | tail -1 | cut -f3; }

bridge_run() {
    "$PY" "$HERE/shadow-bridge.py" file --store "$WORK/store" --actor sensor --key "$WORK/keys/sensor.seed" \
        --gate "${GATE[@]}" --audit "$WORK/sensor/audit.log" --monitor "$MON" --node sensor
}
compile_run() {   # the compiler's table; with the node up, it asks the node to switch
    local ctl=()
    [ -S "$WORK/sensor/ctl.sock" ] && ctl=(--control-socket "$WORK/sensor/ctl.sock")
    "$PY" "$HERE/mode-compiler.py" compile --store "$WORK/store" --verdicts-by sensor --gate "${GATE[@]}" \
        --brake "$BRAKE" --modes-file "$WORK/modes.json" --challenger alice --node sensor "${ctl[@]}"
}
mode_in_table() { "$PY" -c 'import json,sys; t=json.load(open(sys.argv[1])); print({e["source"]: e["mode"] for e in t["sources"]}.get(sys.argv[2], "absent"))' "$WORK/modes.json" "$SOURCE"; }
newest_verdict() {
    "$PY" - "$WORK/store" "$SOURCE" <<'EOF'
import sys
from warrant.repo import Repo
rep = Repo(sys.argv[1]).report(); recs = rep["_recs"]
leaves = [lin["leaf"] or L for L, lin in rep["lineages"].items()
          if lin["schema"] == "shadow-verdict@1" and recs[lin["leaf"] or L]["body"].get("source") == sys.argv[2]]
print(recs[leaves[0]]["body"]["verdict"] if len(leaves) == 1 else "none")
EOF
}

# ---------------------------------------------------------------- topology
step "Topology: sensor, core, attacker and a known-good client on one bridge with no route out"
ip link add "$BR" type bridge
echo 1 >"/proc/sys/net/ipv6/conf/$BR/disable_ipv6"
ip link set "$BR" up
for n in sensor core attack client; do
    ip netns add "g3-$n"
    ip link add "g3-$n-h" type veth peer name "g3-$n"
    ip link set "g3-$n-h" master "$BR" up
    ip link set "g3-$n" netns "g3-$n"
    in_ns "$n" ip addr add "${ADDR[$n]}/24" dev "g3-$n"
    in_ns "$n" ip link set "g3-$n" up
    in_ns "$n" ip link set lo up
done
for a in "${ATTACKERS[@]}"; do in_ns attack ip addr add "$a/24" dev g3-attack; done
for c in "${CLIENTS[@]}"; do in_ns client ip addr add "$c/24" dev g3-client; done
no_route_out() {
    for n in sensor core attack client; do
        in_ns "$n" ip route get 1.1.1.1 >/dev/null 2>&1 && return 1
        in_ns "$n" ip -6 route get 2001:db8::1 >/dev/null 2>&1 && return 1
    done
    return 0
}
check "no namespace of the stand has a route out" no_route_out
check "the bridge has no address of the host" bash -c "[ -z \"\$(ip -o addr show dev $BR)\" ]"

# ---------------------------------------------------------------- store and keys
mkdir -p "$WORK"/{sensor,core,keys,store}
"$PY" - "$WORK" <<'EOF'
import json, sys
from pathlib import Path
from warrant import keys as K
from warrant.store import Store
work = Path(sys.argv[1]); dot = work / "store" / ".warrant"; dot.mkdir(parents=True)
keys = {a: K.Key.generate() for a in ("sensor", "alice", "replayer")}
for a, k in keys.items():
    (work / "keys" / f"{a}.seed").write_text(k.seed_hex() + "\n")
(dot / "v3.json").write_text(json.dumps({
    "warrant": "repository/3", "repository": "g3-stand-sensor",
    "trust": {"warrant": "trust/3", "keys": {a: [k.public] for a, k in keys.items()}},
    "profile": {"warrant": "profile/3", "roles": {"schema/author": ["sensor"], "replayer": ["replayer"]}}}))
Store(dot).init()
EOF
chmod 600 "$WORK"/keys/*.seed
for n in sensor core; do "$ORCH" --key-file "$WORK/$n/node.key" --print-public-key >"$WORK/$n/pub" 2>/dev/null; done
printf '[{"node_id": 2, "public_key": "%s"}]' "$(cat "$WORK/core/pub")" >"$WORK/sensor/peers.json"
printf '[{"node_id": 1, "public_key": "%s"}]' "$(cat "$WORK/sensor/pub")" >"$WORK/core/peers.json"

step "Before the node starts, the compiler writes its table: nothing is filed, so it names no source"
compile_run >"$WORK/compile.0.json"
check "the table names no source before any verdict" test "$(mode_in_table)" = absent

start_node() {   # start_node <name> <id> [extra args...]
    local n=$1 id=$2; shift 2
    RUST_LOG=info ip netns exec "g3-$n" "$ORCH" --interface "g3-$n" --node-id "$id" --xdp-mode generic \
        --state-file "$WORK/$n/state.json" --db-path "$WORK/$n/audit.log" --key-file "$WORK/$n/node.key" \
        --ipc-socket "$WORK/$n/ipc.sock" --control-socket "$WORK/$n/ctl.sock" --p2p-bind "${ADDR[$n]}:7946" \
        --peers-file "$WORK/$n/peers.json" --metrics-bind 127.0.0.1:9470 --block-ttl "$TTL" --block-ttl-max "$TTL" \
        "$@" >"$WORK/$n/node.log" 2>&1 </dev/null &
    PIDS+=($!)
}
# A source the table does not name takes the default: observe, so a source starts in observe (G3).
start_node sensor 1 --source-modes-file "$WORK/modes.json" --source-mode-default observe
start_node core 2 --seed-peer "${ADDR[sensor]}:7946"
peers_of() { in_ns "$1" curl -s http://127.0.0.1:9470/metrics | awk '$1 == "interdict_p2p_active_peers" { print $2 }'; }
meshed() { [ "$(peers_of sensor)" = 1 ] && [ "$(peers_of core)" = 1 ]; }
check "sensor and core are meshed" wait_for 30 meshed
check "the sensor's default is observe: $SOURCE, named nowhere, observes" has sensor "SOURCE_MODE|Source:*|Mode:observe"

# ---------------------------------------------------------------- observe
step "Observe: the detector signals three attackers; their packets pass and are counted"
for i in 0 1 2; do
    a=${ATTACKERS[$i]}
    signal "obs-$i" "$a" "stand scan"
    check "observe: $a, signalled by $SOURCE, still reaches the sensor" reaches attack "$a" "${ADDR[sensor]}"
    in_ns attack ping -c 3 -i 0.3 -W 1 -I "$a" "${ADDR[sensor]}" >/dev/null 2>&1 || true
done
check "observe: no claim of $SOURCE reached the core" lacks core MESH_BLOCK
outcomes_in() { for i in 0 1 2; do grep -q 'Mode:observe' <<<"$(outcome_of "${ATTACKERS[$i]}")" || return 1; done; }
check "observe: each block ended with an outcome in observe" wait_for $((TTL * 3)) outcomes_in
say "$(outcome_of "${ATTACKERS[0]}")"

# ---------------------------------------------------------------- shadow gate and brake
step "Shadow gate: the bridge files the verdict; the compiler waits out the brake (${BRAKE} s)"
bridge_run >"$WORK/bridge.1.json"
check "the bridge filed a verdict" grep -q '"filed": 1' "$WORK/bridge.1.json"
check "the verdict on $SOURCE is ELIGIBLE" test "$(newest_verdict)" = ELIGIBLE
filed_at=$SECONDS
compile_run >"$WORK/compile.1.json"
check "inside the brake the table still says observe" test "$(mode_in_table)" = observe
check "its cause names when it drops" grep -q 'drops at' "$WORK/compile.1.json"
sleep $((BRAKE + 2 - (SECONDS - filed_at)))
bridge_run >"$WORK/bridge.2.json"
compile_run >"$WORK/compile.2.json"
check "after the brake the table says drop" test "$(mode_in_table)" = drop
check "the node switched: SOURCE_MODE drop with the compiler's cause" \
    has sensor "SOURCE_MODE|Source:$SOURCE|Mode:drop|Cause:compiler: ELIGIBLE since"

# ---------------------------------------------------------------- drop
step "Drop: a new attacker is dropped here, and the core drops it too though it never saw it"
a=${ATTACKERS[3]}
signal drop-0 "$a" "stand scan"
check "drop: the sensor drops $a" fails_to_reach attack "$a" "${ADDR[sensor]}"
check "drop: the claim reached the core" wait_for 10 has core "MESH_BLOCK_V4|IP:$a"
check "drop: the core drops $a" fails_to_reach attack "$a" "${ADDR[core]}"

# ---------------------------------------------------------------- injected false positives
step "False positives: the detector signals the known-good client; the gate cannot tell"
c=${CLIENTS[0]}
signal fp-0 "$c" "stand false positive"
check "false positive: the sensor drops the good client $c" fails_to_reach client "$c" "${ADDR[sensor]}"
check "false positive: the core drops it too" wait_for 10 has core "MESH_BLOCK_V4|IP:$c"
in_ns client ping -c 3 -i 0.3 -W 1 -I "$c" "${ADDR[sensor]}" >/dev/null 2>&1 || true
dropped_some() { grep -Eq 'Dropped:[1-9][0-9]*\|.*Mode:drop' <<<"$(outcome_of "$c")"; }
check "false positive: its block dropped the client's packets" wait_for $((TTL * 3)) dropped_some
bridge_run >"$WORK/bridge.3.json"
check "the gate still says ELIGIBLE: a block that dropped packets is useful to it" test "$(newest_verdict)" = ELIGIBLE
c2=${CLIENTS[1]}
signal fp-1 "$c2" "stand false positive"
check "false positive: a second good client $c2 is dropped now" fails_to_reach client "$c2" "${ADDR[sensor]}"

# ---------------------------------------------------------------- challenge and replay
step "Challenge: alice knows the client is good; the replayer reproduces it from the chain"
"$PY" "$HERE/source-challenge.py" file --store "$WORK/store" --actor alice --key "$WORK/keys/alice.seed" \
    --verdicts-by sensor --source "$SOURCE" --good "$GOOD" --audit "$WORK/sensor/audit.log" --monitor "$MON" \
    >"$WORK/challenge.json"
check "alice filed one challenge citing both signals" grep -q '"records": 2' "$WORK/challenge.json"
"$PY" "$HERE/source-challenge.py" replay --store "$WORK/store" --actor replayer --key "$WORK/keys/replayer.seed" \
    --challenger alice --good "$GOOD" --audit "$WORK/sensor/audit.log" --monitor "$MON" >"$WORK/replay.json"
check "the replayer attested on it" grep -q '"replayed": 1' "$WORK/replay.json"
compile_run >"$WORK/compile.3.json"
check "the table says observe again" test "$(mode_in_table)" = observe
check "the node switched back: SOURCE_MODE observe naming the reproduced challenge" \
    has sensor "SOURCE_MODE|Source:$SOURCE|Mode:observe|Cause:compiler: no ELIGIBLE verdict since challenge"
check "back in observe: the live block on $c2 passes at the sensor at once" reaches client "$c2" "${ADDR[sensor]}"
check "back in observe: the core lets the same client go: its claim was taken back from the mesh" \
    wait_for 5 has core "MESH_UNBLOCK|IP:$c2"
check "back in observe: $c2 reaches the core" reaches client "$c2" "${ADDR[core]}"
c3=10.251.0.40
signal fp-2 "$c3" "stand false positive"
check "back in observe: a new signal on $c3 passes at the sensor" reaches client "$c3" "${ADDR[sensor]}"
sleep 2
check "back in observe: its claim stays off the mesh" lacks core "MESH_BLOCK_V4|IP:$c3|"

# ---------------------------------------------------------------- the brake again
step "The brake again: an ELIGIBLE verdict after the challenge does not drop before a new brake"
bridge_run >"$WORK/bridge.4.json"
compile_run >"$WORK/compile.4.json"
check "the table still says observe" test "$(mode_in_table)" = observe

# ---------------------------------------------------------------- the chains
step "Audit: both chains verify"
check "the sensor's audit chain verifies" "$MON" --verify "$WORK/sensor/audit.log"
check "the core's audit chain verifies" "$MON" --verify "$WORK/core/audit.log"
audit sensor | grep -a 'SOURCE_MODE|Source:stand-ids' | cut -f3 | while read -r line; do say "$line"; done
