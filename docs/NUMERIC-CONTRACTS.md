# Numeric contracts

Generated from `docs/numeric-contracts.json` and the constants themselves by
`orchestrator/src/numeric_contracts_tests.rs`; do not edit (roadmap goal G5). The value
column is read from the code; the words are the contract. Behaviour that depends on a
bound is a row of [INVARIANTS.md](INVARIANTS.md); an entry cites it.

## Mesh handshake and connections (ADR-0013)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-HANDSHAKE-TIMEOUT | `crate::p2p::HANDSHAKE_TIMEOUT` | 5 | s | each mesh connection, until its handshake authenticates it | compile-time constant | a connection that has not authenticated within this time is closed and frees its pending slot | a bound on an authenticated connection's idle time or on the time a handshake takes on a slow link | ADR-0013, `silent_connections_cannot_hold_the_node` |
| NC-PENDING-HANDSHAKES | `crate::p2p::MAX_PENDING_HANDSHAKES` | 16 | connections | the node, all inbound connections not yet authenticated | compile-time constant | at most this many unauthenticated connections are held at once; one more is refused at once | a bound on outbound connections to seed peers, which take no pending slot | ADR-0013, `pending_handshakes_are_bounded_per_address_and_in_total` |
| NC-PENDING-PER-ADDRESS | `crate::p2p::MAX_PENDING_PER_ADDRESS` | 2 | connections | one remote IP address, unauthenticated inbound connections | compile-time constant | one address holds at most this many pending slots, so it cannot take the slots pinned peers need | protection against many addresses (a botnet), which only the total bound limits | ADR-0013, `pending_handshakes_are_bounded_per_address_and_in_total` |
| NC-CONNECTIONS-PER-NODE | `crate::p2p::MAX_CONNECTIONS_PER_NODE` | 2 | connections | one authenticated peer node | compile-time constant | at most this many authenticated connections per node: the one it dialled and the one this node dialled | a bound on the number of peer nodes | ADR-0013 |

## Mesh traffic of an authenticated peer (ADR-0013)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-PEER-FRAME-RATE | `crate::p2p::FRAMES_PER_SEC` | 500 | frames/s | one authenticated connection, frames read from it | compile-time constant (token bucket refill) | past the budget the reader waits: the peer is slowed by TCP and no frame is dropped | a delivery deadline: a peer that keeps sending above the rate is delayed without bound | ADR-0013, `a_bucket_allows_its_burst_then_paces`, `a_fast_peer_is_paced_not_dropped` |
| NC-PEER-FRAME-BURST | `crate::p2p::FRAME_BURST` | 5 000 | frames | one authenticated connection, token bucket capacity | compile-time constant | this many frames pass at once before pacing starts | a queue length: nothing is buffered beyond what TCP holds | ADR-0013, `a_bucket_allows_its_burst_then_paces` |
| NC-PEER-BYTE-RATE | `crate::p2p::BYTES_PER_SEC` | 4 194 304 | bytes/s | one authenticated connection, bytes read from it | compile-time constant (token bucket refill) | past the budget the reader waits, as for frames | a bound on what this node sends to the peer | ADR-0013 |
| NC-PEER-BYTE-BURST | `crate::p2p::BYTE_BURST` | 33 554 432 (32 MiB) | bytes | one authenticated connection, token bucket capacity | compile-time constant | a whole snapshot (its frames at the frame limit) fits the burst | a memory reservation: the bucket is a counter | ADR-0013 |
| NC-MAX-FRAME | `crate::p2p::MAX_FRAME_BYTES` | 131 072 (128 KiB) | bytes | one mesh frame on the wire | compile-time constant | a frame whose length prefix exceeds this is refused before its payload is read | the size of a payload, which the envelope, signature and framing reduce (see NC-SNAPSHOT-PAYLOAD) | ADR-0013 |
| NC-SNAPSHOT-PAYLOAD | `crate::mesh_sync::SNAPSHOT_PAYLOAD_BUDGET` | 114 688 (112 KiB) | bytes | the JSON of one BlockSync snapshot frame | compile-time constant, derived from NC-MAX-FRAME less signature, envelope and framing (R26-02) | a snapshot frame built under this budget fits NC-MAX-FRAME | a bound on a snapshot's total size: a table is split over as many frames as it needs | ADR-0013 |
| NC-SYNC-COOLDOWN | `super::SYNC_COOLDOWN` | 5 | s | one peer, snapshots this node sends it in answer to SyncRequest | compile-time constant | a peer gets at most one snapshot per this time; a refused request is repeated by the peer at the next digest difference, so nothing is lost | a bound on how soon two nodes converge | ADR-0013, `a_peer_gets_one_snapshot_per_cooldown` |
| NC-URGENT-QUEUE | `crate::p2p::URGENT_QUEUE` | 256 | messages | one peer link, the urgent send queue (claims, retractions, snapshots, sync requests, keepalive) | compile-time constant | the writer empties this queue before the bulk queue | that an urgent message is never dropped on a link that stays full | ADR-0013, `claims_go_first_and_reports_are_dropped_first`, `the_writer_empties_the_urgent_queue_first` |
| NC-BULK-QUEUE | `crate::p2p::BULK_QUEUE` | 64 | messages | one peer link, the bulk send queue (telemetry, digests, notices) | compile-time constant | on a full link the bulk queue loses first, and each loss is counted by class | delivery of telemetry or digests | ADR-0013, `claims_go_first_and_reports_are_dropped_first` |

## Replay memory (ADR-0013, common::replay)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-CLOCK-SKEW | `common::replay::MAX_CLOCK_SKEW_MS` | 30 000 | ms | an envelope's timestamp against this node's clock, both ways | compile-time constant | an envelope stamped further than this from the local clock is refused; the bound is inclusive | clock synchronisation: two nodes further apart than this refuse each other | ADR-0013 |
| NC-REPLAY-WINDOW | `common::replay::REPLAY_WINDOW_MS` | 60 000 | ms | one sender, nonces remembered after arrival | derived: 2 x NC-CLOCK-SKEW | a nonce is remembered until a frame carrying it could no longer pass the skew check, inclusive | a memory bound by itself: the per-sender count bound follows from NC-PEER-FRAME-RATE and NC-PEER-FRAME-BURST over this window | ADR-0013, `replay_memory_expires_by_arrival_and_keeps_its_window`, `one_sender_cannot_crowd_out_another_in_the_replay_memory` |

## Local sockets (ADR-0013, F11)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-IPC-CONNECTIONS | `super::IPC_MAX_CONNS` | 64 | connections | the detector IPC socket | compile-time constant | at most this many open connections: a local producer cannot make the node spawn tasks without bound | who may connect, which the socket's file mode decides | ADR-0013 |
| NC-IPC-IDLE | `super::IPC_IDLE` | 300 | s | one detector IPC connection | compile-time constant | a connection idle this long is closed | a deadline on a line the node is handling | ADR-0013 |
| NC-IPC-LINE-BYTES | `super::MAX_IPC_LINE` | 4 096 (4 KiB) | bytes | one line on the detector IPC socket | compile-time constant | a line that reaches this length without its newline closes the connection; it is never buffered whole | a bound on a line's fields, which the IPC parser checks one by one | ADR-0013 |
| NC-IPC-LINE-RATE | `super::IPC_LINES_PER_SEC` | 1 000 | lines/s | one detector IPC connection | compile-time constant (token bucket refill) | past the budget the reader waits; every line is still handled | an answer deadline: an adapter in ACK mode gets its answers later | ADR-0013 |
| NC-IPC-LINE-BURST | `super::IPC_LINE_BURST` | 5 000 | lines | one detector IPC connection, token bucket capacity | compile-time constant | this many lines pass at once before pacing starts | a buffer: lines wait in the socket | ADR-0013 |
| NC-IPC-TOTAL-RATE | `super::IPC_TOTAL_PER_SEC` | 2 000 | lines/s | all detector IPC connections together | compile-time constant (token bucket refill) | together the connections are paced to this rate; a new block costs a signature (~0.2 ms), so this bounds the signing cost of IPC | fairness between connections beyond their own per-connection bucket | ADR-0013 |
| NC-IPC-TOTAL-BURST | `super::IPC_TOTAL_BURST` | 20 000 | lines | all detector IPC connections together, token bucket capacity | compile-time constant | this many lines pass at once across all connections before pacing starts | a buffer | ADR-0013 |
| NC-CONTROL-CONNECTIONS | `super::CONTROL_MAX_CONNS` | 16 | connections | the operator control socket | compile-time constant | at most this many open control connections | who may connect, which the socket's file mode decides | ADR-0013 |
| NC-CONTROL-IDLE | `super::CONTROL_IDLE` | 60 | s | one control connection | compile-time constant | a control connection idle this long is closed | a deadline on a command the node is executing | ADR-0013 |
| NC-CONTROL-LINE-BYTES | `crate::control::MAX_LINE` | 1 024 (1 KiB) | bytes | one command line on the control socket | compile-time constant | a command line that reaches this length without its newline is refused and the connection closed | a bound on a reply, which interdict-ctl bounds on its side | ADR-0013 |
| NC-CONTROL-LINE-RATE | `super::CONTROL_LINES_PER_SEC` | 50 | lines/s | one control connection | compile-time constant (token bucket refill) | past the budget the reader waits | a bound across control connections | ADR-0013 |
| NC-CONTROL-LINE-BURST | `super::CONTROL_LINE_BURST` | 500 | lines | one control connection, token bucket capacity | compile-time constant | this many commands pass at once before pacing starts | a buffer | ADR-0013 |

## Block table memory (ADR-0009, ADR-0013, ADR-0025)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-BLOCKLIST-CAPACITY | `common::BLOCKLIST_CAPACITY` | 65 536 | entries | one XDP blocklist map (IPv4 and IPv6 each) | compile-time constant shared by the kernel program and the node | at most this many enforced targets per address family | how many targets the node knows of: claims beyond what it enforces are kept within NC-KNOWN-CLAIMS | ADR-0013 |
| NC-KNOWN-CLAIMS | `crate::block_table::MAX_KNOWN_CLAIMS` | 262 144 | claims | the node's block table, known claims and retraction records | derived: 4 x NC-BLOCKLIST-CAPACITY | a claim past this bound is refused, so a flooding peer cannot exhaust memory | that every refused claim is remembered by id (see NC-REFUSED-CLAIMS) | ADR-0025 |
| NC-OWN-RESERVE | `crate::block_table::OWN_RESERVE` | 65 536 | claims | the node's block table, room only its own decisions may use | derived: 1 x NC-BLOCKLIST-CAPACITY | peers' claims together stop at NC-KNOWN-CLAIMS less this reserve, so a table full of peer claims never refuses this node's own detections | a reservation of enforcement slots in the blocklist maps | ADR-0025 |
| NC-PEER-SHARE-DEFAULT | `crate::block_table::PEER_MAX_KNOWN_DEFAULT` | 65 536 | claims | one peer, its claims this node keeps, enforced or not | compile-time default; a peer's envelope may say less | one peer cannot make this node keep more of its claims than this | how many of them this node enforces, which the peer's max_active bounds | ADR-0025, `a_full_share_of_a_peer_matches_its_digest_until_room_frees` |
| NC-REFUSED-CLAIMS | `crate::block_table::MAX_REFUSED_CLAIMS` | 196 608 | claim ids | peers' claims refused for want of room, remembered by id | derived: NC-KNOWN-CLAIMS - NC-OWN-RESERVE | as many refusals are remembered as peers' claims may hold; a refusal past it is forgotten and that peer is asked for a snapshot at most once per NC-SYNC-COOLDOWN | that a forgotten refusal never costs a snapshot | ADR-0025, ADR-0013 |
| NC-PEER-RETRACTIONS | `crate::block_table::MAX_PEER_RETRACTIONS` | 196 608 | records | retraction records a peer's retractions may fill | derived: NC-KNOWN-CLAIMS - NC-OWN-RESERVE | the last NC-OWN-RESERVE retraction records are this node's own, so a peer cannot take away its room to take back its own claims; a peer's retraction past it still lifts a claim held here, without a record | that this node's own retractions never fill their room under its own churn, or that a claim lifted without a record is answered when a copy arrives again before its end (its lease record still caps it) | ADR-0025, ADR-0019, `a_peers_retractions_leave_room_for_this_nodes_own`, `a_peers_retraction_of_a_held_claim_lifts_it_with_the_records_full` |
| NC-LEASE-ROOM-BATCH | `crate::block_table::LEASE_ROOM_BATCH` | 1 024 | records | lease records found in one pass when a new one meets NC-KNOWN-CLAIMS | compile-time constant | the pass over every lease record that finds which to forget at the bound runs once per this many new records, not for each, so a peer's burst of new claims at the bound costs the tick about a millisecond per this many claims; the record forgotten for each new one is still the one of a claim no longer held whose horizon comes first | that the pass itself is shorter, or that it runs that rarely when claims whose horizons come before its candidates keep being let go (each such one starts a new pass) | `lease_records_at_the_bound_are_found_a_batch_per_pass_and_forgotten_in_order`, `the_lease_record_forgotten_at_the_bound_is_always_the_first_not_held`, `lease_records_stay_bounded_by_forgetting_the_first_ended_one` |
| NC-STRIKE-TARGETS | `crate::block_table::MAX_STRIKES` | 65 536 | targets | targets whose strikes (TTL escalation) are remembered at once | derived: 1 x NC-BLOCKLIST-CAPACITY | past the bound the oldest target is forgotten first and a forgotten target restarts at the base TTL | that an attacker who floods distinct sources cannot reset some target's escalation | ADR-0013, `strike_memory_is_bounded_by_count` |
| NC-STRIKE-MEMORY | `crate::block_table::STRIKE_MEMORY` | 86 400 | s | one address, its past blocks counted towards escalation | compile-time constant | a block older than this no longer escalates a new one | a retention bound on the audit log | ADR-0013 |
| NC-EVENT-IDS | `crate::block_table::MAX_EVENTS` | 65 536 | event ids | detector event ids remembered at once | derived: 1 x NC-BLOCKLIST-CAPACITY | past the bound the oldest id is forgotten first, and each eviction is counted | that a replay of an evicted event id is recognised | ADR-0009, ADR-0013 |
| NC-EVENT-MEMORY | `crate::block_table::EVENT_MEMORY` | 86 400 | s | one detector event id | derived: equal to NC-STRIKE-MEMORY | a replay within this time adds no strike, so a replay can never escalate a block | recognition beyond NC-EVENT-IDS ids | ADR-0009, ADR-0013 |
| NC-REASON-BYTES | `crate::block_table::MAX_REASON_BYTES` | 512 | bytes | one claim's reason | compile-time constant (R26-02) | a reason this node writes is cut to this length on a character boundary, and a peer's claim carrying a longer one is refused, so every claim's size is bounded | that a reason's text is meaningful or unique | ADR-0013 |
| NC-SUPPORT-PER-TARGET | `crate::block_table::MAX_SUPPORT_PER_TARGET` | 8 | reasons | one target, detector reasons remembered for retraction | compile-time constant | past this the earliest-ending reasons become anonymous: they still hold the block, but no retraction takes them back | that every reason can be retracted | ADR-0019 |
| NC-SUPPORT-TARGETS | `crate::block_table::MAX_SUPPORT_TARGETS` | 262 144 | targets | targets whose reasons are remembered | derived: equal to NC-KNOWN-CLAIMS | every own detector claim the table can hold can carry its reasons | reasons for a target past this bound, whose claim then has none to retract | ADR-0019 |
| NC-SUPPORT-REASONS | `crate::block_table::MAX_SUPPORT_REASONS` | 524 288 | reasons | reasons remembered across all targets | derived: NC-SUPPORT-PER-TARGET x NC-BLOCKLIST-CAPACITY | the memory and state-file bound of reasons stays what it was when targets were bounded at one blocklist; once they are taken, a new reason of a remembered target becomes anonymous | that every target holds NC-SUPPORT-PER-TARGET reasons at once | ADR-0019 |
| NC-FORGET-GRACE | `crate::block_table::FORGET_GRACE` | 600 | s | a retraction or lift record, past the moment its claim can no longer count | compile-time constant (twenty times NC-CLOCK-SKEW) | a clock stepped back by less than this (NTP, a resumed VM) cannot bring a lifted claim back to life | protection against a longer step back | ADR-0019 |
| NC-RETRIES-PER-TICK | `crate::block_table::MAX_RETRIES_PER_TICK` | 256 | operations | pending kernel map operations retried in one tick | compile-time constant | a full map does not cost a system call per entry per tick | how soon a failed operation succeeds | ADR-0013 |
| NC-TICK-SETTLES | `crate::block_table::MAX_TICK_SETTLES` | 4 096 | targets | touched targets settled per tick by the mass-expiry pacer | compile-time constant | tens of thousands of claims expiring together spread kernel map updates across ticks within S7 without dropping outcomes | that all expired kernel entries are removed in one single tick under mass expiry | `mass_expiry_spreads_kernel_deletes_across_ticks_within_budget`, `urgent_operator_lift_bypasses_mass_expiry_backlog` |
| NC-MESH-FLOORS | `crate::block_table::MAX_MESH_FLOORS` | 4 096 | floors | saved mesh replay floors in one state file | compile-time constant | a state file holds at most this many floors, one per trusted sender | a limit on how many senders the node trusts at run time | ADR-0013 |

## State file and durability (RC-2)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-STATE-FILE-BYTES | `crate::state_input::MAX_STATE_BYTES` | 1 028 850 688 (1 004 737 KiB) | bytes | one state file read at start | derived from the maximal compact writer profile (state_input.rs); its counts and record sizes are checked against real serialisation | a larger state file is refused | that a writer profile beyond it fits: raising a count past this ceiling needs a new input policy, not a larger cap | ADR-0013 |
| NC-DURABLE-WAIT | `crate::state_store::DURABLE_WAIT` | 2 | s | one operator decision, its state write | compile-time constant | the decision waits at most this long for its write; past that its answer says the outcome is not yet known | that the write has failed when the wait ends | ADR-0013 |
| NC-STALE-AFTER | `crate::state_store::STALE_AFTER` | 5 | s | a change waiting for its state write | compile-time constant | a change not durable after this long makes the node DEGRADED | a bound on when it becomes durable | ADR-0013 |
| NC-COPY-SPACING | `crate::state_store::COPY_SPACING` | 4 | times the previous copy's duration | state copies handed to the writer | compile-time constant | a copy starts at least this many times its predecessor's duration after that one started, so copies hold the table lock at most a quarter of the time | a wall-clock period between copies | ADR-0013 |

## Audit log

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-AUDIT-RECORD-PAYLOAD | `common::audit_log::MAX_PAYLOAD` | 65 536 (64 KiB) | bytes | one audit record's payload | compile-time constant | a longer payload is refused when written and when read back | a bound on a segment's size | ADR-0013 |
| NC-AUDIT-SEGMENTS | `common::audit_log::MAX_RETAINED_SEGMENTS` | 4 096 | segments | retained segments in one audit directory | compile-time constant | a directory beyond this budget is refused before its inventory grows | a disk-space bound | ADR-0013 |

## Kernel events and labels

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-EVENTS-PER-CPU | `common::MAX_EVENTS_PER_CPU_PER_SEC` | 64 | events/s | one CPU, events written to the ring buffer | compile-time constant shared by the kernel program and the node (N03) | past this the events of that CPU are only counted | a node-wide bound: P busy CPUs can emit P times this | ADR-0013 |
| NC-EVENTS-RING | `common::EVENTS_RING_BYTES` | 262 144 (256 KiB) | bytes | the shared kernel event ring buffer | compile-time constant (a power of two, as the kernel requires) | the ring has this size | that no event is lost when user space falls behind | ADR-0013 |
| NC-SOURCE-LABELS | `crate::detections::MAX_SOURCES` | 16 | labels | detection source labels in metrics, besides other | compile-time constant | the first this many source names get their own label; every later one counts as other | a bound on the sources the node accepts | ADR-0013 |
| NC-ISSUER-LABELS | `crate::detections::MAX_ISSUERS` | 64 | labels | issuer labels in metrics, besides other | compile-time constant | the first this many issuers get their own label; later ones count as other | a bound on the peers the node trusts | ADR-0013 |
| NC-CLOCK-STEP | `crate::clock_watch::STEP_THRESHOLD_MS` | 5 000 | ms | the disagreement between the wall clock and the monotonic clock | compile-time constant | a disagreement below this is drift or scheduling, not a step | clock correction | ADR-0013 |

## FlowSpec (ADR-0020)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-FLOWSPEC-OPS-PER-ROUND | `crate::flowspec::MAX_OPS_PER_ROUND` | 64 | operations | rule changes in one FlowSpec round | compile-time constant | the rest wait for the next round | a time budget: a slow gobgpd can stretch an error-free round to (2 + 64 + 2) calls of NC-FLOWSPEC-CALL-TIMEOUT | ADR-0020 |
| NC-FLOWSPEC-CALL-TIMEOUT | `crate::flowspec::CALL_TIMEOUT` | 5 | s | one gobgp call | compile-time constant | a call that takes longer is killed, and both RIB families are read again before the plan continues | a remote rollback of what the killed call did | ADR-0020 |
| NC-FLOWSPEC-RIB-BYTES | `crate::flowspec::MAX_RIB_BYTES` | 67 108 864 (64 MiB) | bytes | one RIB family read from the gobgp CLI | compile-time constant | above it readback is unavailable, and a truncated RIB never authorises a write | that a larger RIB is read | ADR-0020 |
| NC-FLOWSPEC-SHUTDOWN | `crate::flowspec::SHUTDOWN_BUDGET` | 10 | s | the attempt to withdraw the node's rules on shutdown | compile-time constant | the attempt ends by this deadline | that any number of rules is withdrawn in it | ADR-0020 |

## Detector adapters (delivery)

| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-SIGNAL-BYTES | `orchestrator::delivery::MAX_SIGNAL_BYTES` | 4 096 (4 KiB) | bytes | one signal line an adapter sends, newline included | compile-time constant, equal to NC-IPC-LINE-BYTES (held equal by a test) | an adapter never sends a line the node would refuse for its length | that the node accepts the line's content | ADR-0013 |
| NC-ANSWER-BYTES | `orchestrator::delivery::MAX_ANSWER_BYTES` | 8 192 (8 KiB) | bytes | one acknowledgement an adapter reads, newline included | compile-time constant: room for an echoed invalid field and the diagnostic prefix of a final ERR | a longer answer is not read whole and does not settle the signal | a bound on the time the answer takes | ADR-0013 |
