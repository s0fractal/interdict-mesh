# Numeric contracts

Generated from `docs/numeric-contracts.json` and the constants themselves by
`orchestrator/src/numeric_contracts_tests.rs`; do not edit (roadmap goal G5). The value
column is read from the code (for a flag or a setting of the peers file, what the node runs
with when it is not given); the words are the contract. Behaviour that depends on a
bound is a row of [INVARIANTS.md](INVARIANTS.md); an entry cites it.

## Mesh handshake and connections (ADR-0013)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-HANDSHAKE-TIMEOUT | `crate::p2p::HANDSHAKE_TIMEOUT` | 5 | s | each mesh connection, until its handshake authenticates it | compile-time constant | a connection that has not authenticated within this time is closed and frees its pending slot | a bound on an authenticated connection's idle time or on the time a handshake takes on a slow link | ADR-0013, `silent_connections_cannot_hold_the_node` |
| NC-PENDING-HANDSHAKES | `crate::p2p::MAX_PENDING_HANDSHAKES` | 16 | connections | the node, all inbound connections not yet authenticated | compile-time constant | at most this many unauthenticated connections are held at once; one more is refused at once | a bound on outbound connections to seed peers, which take no pending slot | ADR-0013, `pending_handshakes_are_bounded_per_address_and_in_total` |
| NC-PENDING-PER-ADDRESS | `crate::p2p::MAX_PENDING_PER_ADDRESS` | 2 | connections | one remote IP address, unauthenticated inbound connections | compile-time constant | one address holds at most this many pending slots, so it cannot take the slots pinned peers need | protection against many addresses (a botnet), which only the total bound limits | ADR-0013, `pending_handshakes_are_bounded_per_address_and_in_total` |
| NC-CONNECTIONS-PER-NODE | `crate::p2p::MAX_CONNECTIONS_PER_NODE` | 2 | connections | one authenticated peer node | compile-time constant | at most this many authenticated connections per node: the one it dialled and the one this node dialled | a bound on the number of peer nodes | ADR-0013 |
| NC-DIAL-BACKOFF-MIN | `crate::p2p::DIAL_BACKOFF_MIN` | 1 | s | each seed peer this node dials | compile-time constant | the pause before the next dial starts at this, doubles after each failed dial or dropped connection, and starts over after a connection that lived at least NC-DIAL-BACKOFF-MAX | that a peer is reached within it: the dial itself comes after the pause | `backoff_grows_to_a_cap_and_resets_after_a_stable_connection` |
| NC-DIAL-BACKOFF-MAX | `crate::p2p::DIAL_BACKOFF_MAX` | 30 | s | each seed peer this node dials | compile-time constant | the pause between two dials never grows past this, so a peer that came back is dialled within it | how long the dial and the handshake take (NC-HANDSHAKE-TIMEOUT bounds an inbound one) | `backoff_grows_to_a_cap_and_resets_after_a_stable_connection` |

## Mesh traffic of an authenticated peer (ADR-0013)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-PEER-FRAME-RATE | `crate::p2p::FRAMES_PER_SEC` | 500 | frames/s | one authenticated connection, frames read from it | compile-time constant (token bucket refill) | past the budget the reader waits: the peer is slowed by TCP and no frame is dropped | a delivery deadline: a peer that keeps sending above the rate is delayed without bound | ADR-0013, `a_bucket_allows_its_burst_then_paces`, `a_fast_peer_is_paced_not_dropped` |
| NC-PEER-FRAME-BURST | `crate::p2p::FRAME_BURST` | 5 000 | frames | one authenticated connection, token bucket capacity | compile-time constant | this many frames pass at once before pacing starts | a queue length: nothing is buffered beyond what TCP holds | ADR-0013, `a_bucket_allows_its_burst_then_paces` |
| NC-PEER-BYTE-RATE | `crate::p2p::BYTES_PER_SEC` | 4 194 304 | bytes/s | one authenticated connection, bytes read from it | compile-time constant (token bucket refill) | past the budget the reader waits, as for frames | a bound on what this node sends to the peer | ADR-0013 |
| NC-PEER-BYTE-BURST | `crate::p2p::BYTE_BURST` | 33 554 432 (32 MiB) | bytes | one authenticated connection, token bucket capacity | compile-time constant | this many bytes pass at once before pacing starts | that a whole snapshot fits: a node's whole share at the bounds is about 58 MiB, paced at NC-PEER-BYTE-RATE past the burst (ADR-0013, amendment 2026-12-04). Nor a memory reservation: the bucket is a counter | ADR-0013 |
| NC-MAX-FRAME | `crate::p2p::MAX_FRAME_BYTES` | 131 072 (128 KiB) | bytes | one mesh frame on the wire | compile-time constant | a frame whose length prefix exceeds this is refused before its payload is read | the size of a payload, which the envelope, signature and framing reduce (see NC-SNAPSHOT-PAYLOAD) | ADR-0013 |
| NC-SNAPSHOT-PAYLOAD | `crate::mesh_sync::SNAPSHOT_PAYLOAD_BUDGET` | 114 688 (112 KiB) | bytes | the JSON of one BlockSync snapshot frame | compile-time constant, derived from NC-MAX-FRAME less signature, envelope and framing (R26-02) | a snapshot frame built under this budget fits NC-MAX-FRAME | a bound on a snapshot's total size: a table is split over as many frames as it needs | ADR-0013 |
| NC-SYNC-COOLDOWN | `super::SYNC_COOLDOWN` | 5 | s | one peer, snapshots this node sends it in answer to SyncRequest | compile-time constant | a peer gets at most one snapshot per this time; a refused request is repeated by the peer at the next digest difference, so nothing is lost | a bound on how soon two nodes converge, or on the snapshot each new connection starts with | ADR-0013, `a_peer_gets_one_snapshot_per_cooldown` |
| NC-URGENT-QUEUE | `crate::p2p::URGENT_QUEUE` | 256 | messages | one peer link, the urgent send queue (claims, retractions, digests, sync requests, keepalives) | compile-time constant | the writer empties this queue before the bulk queue | that an urgent message is never dropped on a link that stays full | ADR-0013, `claims_go_first_and_reports_are_dropped_first`, `the_writer_empties_the_urgent_queue_first` |
| NC-BULK-QUEUE | `crate::p2p::BULK_QUEUE` | 64 | messages | one peer link, the bulk send queue (snapshots, telemetry, alerts, audit heads) | compile-time constant | on a full link telemetry, alerts and audit heads are dropped first, and each loss is counted by class; a snapshot waits for room instead | delivery of telemetry, alerts or audit heads, or how soon a snapshot arrives | ADR-0013, `claims_go_first_and_reports_are_dropped_first` |
| NC-DIGEST-INTERVAL | `crate::mesh_sync::DIGEST_INTERVAL` | 15 | s | this node's digest of its own claims, to every connected peer | compile-time constant | a digest is queued on the first one-second tick this long after the last one that was queued, so a peer whose view differs can ask for a snapshot | that a peer received it, or that a difference is repaired within it: the answer is bounded by NC-SYNC-COOLDOWN and the queues | ADR-0013 |

## Replay memory (ADR-0013, common::replay)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-CLOCK-SKEW | `common::replay::MAX_CLOCK_SKEW_MS` | 30 000 | ms | an envelope's timestamp against this node's clock, both ways | compile-time constant | an envelope stamped further than this from the local clock is refused; the bound is inclusive | clock synchronisation: two nodes further apart than this refuse each other | ADR-0013 |
| NC-REPLAY-WINDOW | `common::replay::REPLAY_WINDOW_MS` | 60 000 | ms | one sender, nonces remembered after arrival | derived: 2 x NC-CLOCK-SKEW | a nonce is remembered until a frame carrying it could no longer pass the skew check, inclusive | a memory bound by itself: the per-sender count bound follows from NC-PEER-FRAME-RATE and NC-PEER-FRAME-BURST over this window | ADR-0013, `replay_memory_expires_by_arrival_and_keeps_its_window`, `one_sender_cannot_crowd_out_another_in_the_replay_memory` |

## Local sockets (ADR-0013, F11)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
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

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-BLOCKLIST-CAPACITY | `common::BLOCKLIST_CAPACITY` | 65 536 | entries | one XDP blocklist map (IPv4 and IPv6 each) | compile-time constant shared by the kernel program and the node | at most this many enforced targets per address family | how many targets the node knows of: claims beyond what it enforces are kept within NC-KNOWN-CLAIMS | ADR-0013 |
| NC-KNOWN-CLAIMS | `crate::block_table::MAX_KNOWN_CLAIMS` | 262 144 | claims | the node's block table: its known claims, and apart from them its retraction records | derived: 4 x NC-BLOCKLIST-CAPACITY | a claim past this bound is refused, so a flooding peer cannot exhaust memory | that every refused claim is remembered by id (see NC-REFUSED-CLAIMS) | ADR-0025 |
| NC-OWN-RESERVE | `crate::block_table::OWN_RESERVE` | 65 536 | claims | the node's block table, room only its own decisions may use | derived: 1 x NC-BLOCKLIST-CAPACITY | peers' claims together stop at NC-KNOWN-CLAIMS less this reserve, so a table full of peer claims never refuses this node's own detections | a reservation of enforcement slots in the blocklist maps | ADR-0025 |
| NC-PEER-SHARE-DEFAULT | `--peer-max-known` | 65 536 | claims | one peer, its claims this node keeps, enforced or not | the flag's default; max_known of a peer's envelope in the peers file sets that peer's own | unless configured otherwise, one peer cannot make this node keep more of its claims than this | how many of them this node enforces, which NC-PEER-MAX-ACTIVE bounds | ADR-0025, `a_full_share_of_a_peer_matches_its_digest_until_room_frees`, `a_peers_default_share_is_the_flags_default` |
| NC-REFUSED-CLAIMS | `crate::block_table::MAX_REFUSED_CLAIMS` | 196 608 | claim ids | peers' claims refused for want of room, remembered by id | derived: NC-KNOWN-CLAIMS - NC-OWN-RESERVE | as many refusals are remembered as peers' claims may hold; a refusal past it is forgotten and that peer is asked for a snapshot at most once per NC-SYNC-COOLDOWN | that a forgotten refusal never costs a snapshot | ADR-0025, ADR-0013 |
| NC-PEER-RETRACTIONS | `crate::block_table::MAX_PEER_RETRACTIONS` | 196 608 | records | retraction records a peer's retractions may fill | derived: NC-KNOWN-CLAIMS - NC-OWN-RESERVE | the last NC-OWN-RESERVE retraction records are this node's own, so a peer cannot take away its room to take back its own claims; a peer's retraction past it still lifts a claim held here, without a record | that this node's own retractions never fill their room under its own churn, or that a claim lifted without a record is answered when a copy arrives again before its end (its lease record still caps it) | ADR-0025, ADR-0019, `a_peers_retractions_leave_room_for_this_nodes_own`, `a_peers_retraction_of_a_held_claim_lifts_it_with_the_records_full` |
| NC-LEASE-ROOM-BATCH | `crate::block_table::LEASE_ROOM_BATCH` | 1 024 | records | lease records found in one pass when a new one meets NC-KNOWN-CLAIMS | compile-time constant | the pass over every lease record that finds which to forget at the bound runs once per this many new records, not for each, so a peer's burst of new claims at the bound costs the tick about a millisecond per this many claims; the record forgotten for each new one is still the one of a claim no longer held whose horizon comes first | that the pass itself is shorter, or that it runs that rarely when claims whose horizons come before its candidates keep being let go (each such one starts a new pass) | `lease_records_at_the_bound_are_found_a_batch_per_pass_and_forgotten_in_order`, `the_lease_record_forgotten_at_the_bound_is_always_the_first_not_held`, `lease_records_stay_bounded_by_forgetting_the_first_ended_one` |
| NC-STRIKE-TARGETS | `crate::block_table::MAX_STRIKES` | 65 536 | targets | targets whose strikes (TTL escalation) are remembered at once | derived: 1 x NC-BLOCKLIST-CAPACITY | past the bound the oldest target is forgotten first and a forgotten target restarts at the base TTL | that an attacker who floods distinct sources cannot reset some target's escalation | ADR-0013, `strike_memory_is_bounded_by_count` |
| NC-STRIKE-MEMORY | `crate::block_table::STRIKE_MEMORY` | 86 400 | s | one address, its past blocks counted towards escalation | compile-time constant | a block older than this no longer escalates a new one | a retention bound on the audit log | ADR-0013 |
| NC-EVENT-IDS | `crate::block_table::MAX_EVENTS` | 65 536 | event ids | detector event ids remembered at once | derived: 1 x NC-BLOCKLIST-CAPACITY | past the bound the oldest id is forgotten first, and each eviction is counted | that a replay of an evicted event id is recognised | ADR-0009, ADR-0013 |
| NC-EVENT-MEMORY | `crate::block_table::EVENT_MEMORY` | 86 400 | s | one detector event id | derived: equal to NC-STRIKE-MEMORY | a replay within this time adds no strike, so a replay can never escalate a block | recognition beyond NC-EVENT-IDS ids | ADR-0009, ADR-0013 |
| NC-REASON-BYTES | `crate::block_table::MAX_REASON_BYTES` | 512 | bytes | one claim's reason | compile-time constant (R26-02) | a reason this node writes is cut to this length on a character boundary, and a peer's claim carrying a longer one is refused, so every claim's size is bounded | that a reason's text is meaningful or unique | ADR-0013 |
| NC-SUPPORT-PER-TARGET | `crate::block_table::MAX_SUPPORT_PER_TARGET` | 8 | reasons | one target, detector reasons remembered for retraction | compile-time constant | past this the earliest-ending reasons become anonymous: they still hold the block, but no retraction takes them back | that every reason can be retracted | ADR-0019 |
| NC-SUPPORT-TARGETS | `crate::block_table::MAX_SUPPORT_TARGETS` | 262 144 | targets | targets whose reasons are remembered | derived: equal to NC-KNOWN-CLAIMS | every own detector claim the table can hold can carry its reasons | reasons for a target past this bound, or for a new one once NC-SUPPORT-REASONS are taken: its claim then has none to retract and ends by its TTL | ADR-0019 |
| NC-SUPPORT-REASONS | `crate::block_table::MAX_SUPPORT_REASONS` | 524 288 | reasons | reasons remembered across all targets | derived: NC-SUPPORT-PER-TARGET x NC-BLOCKLIST-CAPACITY | the memory and state-file bound of reasons stays what it was when targets were bounded at one blocklist; once they are taken, a new reason of a remembered target becomes anonymous | that every target holds NC-SUPPORT-PER-TARGET reasons at once | ADR-0019 |
| NC-FORGET-GRACE | `crate::block_table::FORGET_GRACE` | 600 | s | a retraction or lift record, past the moment its claim can no longer count | compile-time constant (twenty times NC-CLOCK-SKEW) | a clock stepped back by less than this (NTP, a resumed VM) cannot bring a lifted claim back to life | protection against a longer step back | ADR-0019 |
| NC-RETRIES-PER-TICK | `crate::block_table::MAX_RETRIES_PER_TICK` | 256 | operations | pending kernel map operations retried in one tick | compile-time constant | a full map does not cost a system call per entry per tick | how soon a failed operation succeeds | ADR-0013 |
| NC-TICK-SETTLES | `crate::block_table::MAX_TICK_SETTLES` | 4 096 | targets | touched targets settled per tick by the mass-expiry pacer | compile-time constant | tens of thousands of claims expiring together spread kernel map updates across ticks within S7; the expiries of one tick fit the outcomes kept until collected (MAX_OUTCOMES) | that all expired kernel entries are removed in one single tick under mass expiry, or that no outcome is lost when retries (NC-RETRIES-PER-TICK) or lifts fall in the same tick: the oldest are then dropped and counted | `mass_expiry_spreads_kernel_deletes_across_ticks_within_budget`, `urgent_operator_lift_bypasses_mass_expiry_backlog` |
| NC-MESH-FLOORS | `crate::block_table::MAX_MESH_FLOORS` | 4 096 | floors | saved mesh replay floors in one state file | compile-time constant | a state file holds at most this many floors, one per trusted sender | a limit on how many senders the node trusts at run time | ADR-0013 |
| NC-RETRACTORS | `crate::block_table::MAX_RETRACTORS` | 4 | nodes | each retracted claim id, the nodes remembered as having retracted it | compile-time constant | at most this many nodes are remembered per id; with the set full this node's own detector retraction of that claim is refused and the claim's support kept, not dropped without a record | that a further peer's retraction is remembered: its name is not kept | ADR-0019, `a_full_retractor_set_preserves_support_until_its_owner_fits` |
| NC-OUTCOMES | `crate::block_table::MAX_OUTCOMES` | 4 096 | outcomes | outcomes of removed kernel entries waiting for the one-second tick to record them | compile-time constant | at most this many wait; past it the oldest is dropped and counted, and the count is an audit record | that every outcome reaches the audit log | `every_removed_block_leaves_its_outcome`, `uncollected_outcomes_are_bounded_and_counted`, `dropped_outcomes_are_recorded_and_none_is_no_record` |
| NC-CAPACITY-WARNING | `crate::block_table::WATERMARK` | 0.8 | share | each blocklist family, of NC-BLOCKLIST-CAPACITY | compile-time constant | the operator is told once when the entries in use reach this share, and once when they fall below it | that anything is refused at this share: new blocks fail only at the capacity itself | `counts_by_family_and_reports_watermark_crossings_once` |

## What may be blocked, and for how long (flags; ADR-0007)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-MIN-BLOCK-PREFIX-V4 | `--min-block-prefix-v4` | 16 | bits | every IPv4 target, whoever asks for it: --block, the operator, a detector, a peer | the flag's default; a value above 32 counts as 32 | an IPv4 prefix shorter than this is refused; with 32 only single addresses can be blocked, with 0 no prefix is too wide | a limit on single addresses, which always pass it, or on how many prefixes are blocked; protected addresses are refused at any width | `prefixes_must_not_cover_protected_addresses_or_be_too_wide`, `the_special_values_of_the_policy_flags_are_the_ones_their_contracts_name` |
| NC-MIN-BLOCK-PREFIX-V6 | `--min-block-prefix-v6` | 48 | bits | every IPv6 target, whoever asks for it: --block, the operator, a detector, a peer | the flag's default; a value above 128 counts as 128 | an IPv6 prefix shorter than this is refused; with 128 only single addresses can be blocked, with 0 no prefix is too wide | a limit on single addresses, which always pass it, or on how many prefixes are blocked; protected addresses are refused at any width | `prefixes_must_not_cover_protected_addresses_or_be_too_wide`, `the_special_values_of_the_policy_flags_are_the_ones_their_contracts_name` |
| NC-BLOCK-TTL | `--block-ttl` | 900 | s | one target, this node's own detector decisions that name no duration | the flag's default | the first such block lasts this long and each repeat within NC-STRIKE-MEMORY twice the one before, up to the ceiling (NC-BLOCK-TTL-MAX); 0 makes every detector decision of this node permanent, also one that names a duration | a lower bound: a source's own duration is used as given, within the ceiling. --block and operator bans never expire, and a peer's claim keeps its own end | `detector_blocks_escalate_and_are_capped`, `zero_base_makes_detector_blocks_permanent`, `a_source_duration_is_the_ttl_within_the_ceiling_and_adds_no_strike` |
| NC-BLOCK-TTL-MAX | `--block-ttl-max` | 86 400 | s | every detector decision that expires: this node's own, and a peer's while it is enforced here | the flag's default; for this node's own decisions a value below --block-ttl counts as --block-ttl | no expiring detector decision, escalated or with a duration its source named, is enforced here for longer | an end for --block, for operator bans, or for this node's own detector decisions under --block-ttl 0; and a new decision about the same target starts a new lifetime | `detector_blocks_escalate_and_are_capped`, `a_source_duration_is_the_ttl_within_the_ceiling_and_adds_no_strike` |
| NC-PROTECTED-REFRESH | `super::PROTECTED_REFRESH` | 2 | s | this host's own addresses and default gateways, which are never blocked | compile-time constant | they are read again at this interval; when they changed, the never-block policy is replaced and every claim checked against it, so an address that became protected is released then and not only refused afterwards | a deadline for the release: the read, the table's lock and the kernel's answer come after the interval; while the read fails the last known addresses stay in force and the node reports itself DEGRADED | POLICY-L1, `a_target_that_becomes_protected_is_released_and_its_waiting_claims_stay_out` |

## What a peer may impose (flags and the peers file; ADR-0007)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-QUORUM | `--quorum` | 2 | nodes | a peer's claim on a wide prefix (NC-QUORUM-PREFIX-V4, NC-QUORUM-PREFIX-V6) | the flag's default; 0 counts as 1 | such a claim is enforced here only while at least this many distinct pinned nodes, this one included, hold a claim on that exact prefix that would count here; 1 disables the quorum | that the nodes judge independently or have different owners; a quorum for this node's own decisions or for narrower targets, which need none. Above the number of nodes, no peer's wide claim is enforced | ADR-0007, `a_wide_prefix_from_one_peer_waits_for_a_second_node`, `a_local_wide_block_needs_no_quorum`, `the_special_values_of_the_policy_flags_are_the_ones_their_contracts_name` |
| NC-QUORUM-PREFIX-V4 | `--quorum-prefix-v4` | 24 | bits | IPv4 targets of peers' claims | the flag's default, taken as given | an IPv4 prefix shorter than this is wide and needs the quorum; one of exactly this length is not. 0 makes none wide, and above 32 even a single address is | that a narrower prefix is safe to block on one peer's word, or that a wide one may be blocked at all (NC-MIN-BLOCK-PREFIX-V4) | ADR-0007, `the_quorum_applies_only_to_prefixes_wider_than_its_bound` |
| NC-QUORUM-PREFIX-V6 | `--quorum-prefix-v6` | 64 | bits | IPv6 targets of peers' claims | the flag's default, taken as given | an IPv6 prefix shorter than this is wide and needs the quorum; one of exactly this length is not. 0 makes none wide, and above 128 even a single address is | that a narrower prefix is safe to block on one peer's word, or that a wide one may be blocked at all (NC-MIN-BLOCK-PREFIX-V6) | ADR-0007, `the_quorum_applies_only_to_prefixes_wider_than_its_bound` |
| NC-PEER-MAX-ACTIVE | `--peer-max-active` | 16 384 | claims | one peer, its claims that hold a place for enforcement here | the flag's default; max_active of a peer's envelope in the peers file sets that peer's own | one peer's claims hold at most this many places at once; further ones are known and wait for a free one | room in the kernel's maps, which all issuers share (NC-BLOCKLIST-CAPACITY), or a bound on the claims this node keeps (NC-PEER-SHARE-DEFAULT) | ADR-0007, `a_peers_envelope_bounds_what_it_can_block_here` |
| NC-PEER-MAX-TTL | `--peer-max-ttl` | 86 400 | s | one claim of a peer, from the start of its enforcement here | --block-ttl-max when --peer-max-ttl is not given; max_ttl_secs of a peer's envelope in the peers file sets that peer's own | a peer's claim is enforced here for at most this long, whatever end it carries; 0 enforces none | more than NC-BLOCK-TTL-MAX allows, which bounds it too; nor a bound on the peer making a new claim on the same target | ADR-0007, `a_peers_envelope_bounds_what_it_can_block_here`, `the_special_values_of_the_policy_flags_are_the_ones_their_contracts_name` |
| NC-PEER-MIN-PREFIX-V4 | `EnvelopeSpec.min_prefix_v4` | 0 | bits | one peer, the IPv4 targets of its claims here | 0 in PeerLimits::from_args; min_prefix_v4 of that peer's envelope in the peers file sets that peer's own, and no flag sets it for all. 0 to 32; a peers file with more is refused whole | an IPv4 prefix this peer claims that is shorter than this is known and shared but never enforced here on its word; one of exactly this length may be. 0 holds none back by its width | that a prefix it admits is enforced: the quorum (NC-QUORUM-PREFIX-V4), the node's own bound (NC-MIN-BLOCK-PREFIX-V4) and protected addresses still decide; nor a bound on this node's own claims or on other peers | ADR-0007, `an_out_of_envelope_claim_is_never_enforced_for_either_family`, `peers_file_envelopes_are_parsed_and_checked`, `a_peers_envelope_sets_what_it_names_and_leaves_the_rest_at_the_default` |
| NC-PEER-MIN-PREFIX-V6 | `EnvelopeSpec.min_prefix_v6` | 0 | bits | one peer, the IPv6 targets of its claims here | 0 in PeerLimits::from_args; min_prefix_v6 of that peer's envelope in the peers file sets that peer's own, and no flag sets it for all. 0 to 128; a peers file with more is refused whole | an IPv6 prefix this peer claims that is shorter than this is known and shared but never enforced here on its word; one of exactly this length may be. 0 holds none back by its width | that a prefix it admits is enforced: the quorum (NC-QUORUM-PREFIX-V6), the node's own bound (NC-MIN-BLOCK-PREFIX-V6) and protected addresses still decide; nor a bound on this node's own claims or on other peers | ADR-0007, `an_out_of_envelope_claim_is_never_enforced_for_either_family`, `peers_file_envelopes_are_parsed_and_checked`, `a_peers_envelope_sets_what_it_names_and_leaves_the_rest_at_the_default` |

## Attack and storm signals (flags; ADR-0006)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-ATTACK-DROPS | `--attack-drops-per-sec` | 1 000 | packets/s | this node, its drops averaged over one telemetry window | the flag's default | at this rate or above, without the drops only storm mode adds, the node reports itself under attack to the mesh; 0 makes it always report so | a block or a drop: the report only counts towards the storm threshold. A node under --enforce observe never reports an attack | ADR-0006, `drops_only_storm_mode_adds_above_the_threshold_are_not_an_attack` |
| NC-ATTACK-REPORT-TTL | `--attack-report-ttl-secs` | 600 | s | one attack report of an outside detector (ATTACK:), per source and victim | the flag's default | a report its detector neither repeats nor clears keeps this node under attack for this long; 0 ignores reports | a bound on the attack, or on a report its detector keeps repeating, which starts the time again | `reports_hold_until_cleared_or_expired` |
| NC-STORM-THRESHOLD | `--storm-threshold` | 0.5 | share | the nodes this node has heard from lately, itself included | the flag's default; a value that is not finite or not in [0, 1) is refused at startup | the cluster is in a distributed storm when the share of these nodes under attack is above this, not equal to it | a smallest cluster: one node of one under attack is above any threshold | ADR-0006, `a_storm_threshold_outside_zero_to_one_is_refused` |
| NC-RX-RATE-ALERT | `--rx-rate-alert-pps` | 500 | packets/s | this node, packets received between two ticks | the flag's default; no value is refused, and NaN never alerts | a rate above this is logged once when it is crossed and once when it falls back | a block, an attack report or an anomaly model: the threshold is fixed and steady traffic above it stays above it | `a_rate_is_compared_with_the_threshold`, `a_rate_alert_reports_crossings_only` |
| NC-LOAD-REPORT | `common::load::TELEMETRY_INTERVAL_MS` | 5 000 | ms | this node's load reports, to itself and its peers | compile-time constant | a report is made on the first one-second tick this long after the last one | that a peer receives it: reports are the first thing a full queue drops | `claims_go_first_and_reports_are_dropped_first` |
| NC-PEER-SILENCE | `common::load::PEER_SILENCE_MS` | 15 000 | ms | each peer in this node's view of the cluster | compile-time constant | a peer not heard for longer than this leaves the view, and with it the share of nodes under attack that NC-STORM-THRESHOLD is compared with; it is three report intervals, so one lost report does not remove a node | that the peer is down: only its reports are missing | ADR-0006, `no_proposed_interval_takes_the_node_out_of_its_peers_view` |

## State file and durability (RC-2)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-STATE-FILE-BYTES | `crate::state_input::MAX_STATE_BYTES` | 1 028 850 688 (1 004 737 KiB) | bytes | one state file read at start | derived from the maximal compact writer profile (state_input.rs); its counts and record sizes are checked against real serialisation | a larger state file is refused | that a writer profile beyond it fits: raising a count past this ceiling needs a new input policy, not a larger cap | ADR-0013 |
| NC-DURABLE-WAIT | `crate::state_store::DURABLE_WAIT` | 2 | s | one operator decision, its state write | compile-time constant | the decision waits at most this long for its write; past that its answer says the outcome is not yet known | that the write has failed when the wait ends | ADR-0013 |
| NC-STALE-AFTER | `crate::state_store::STALE_AFTER` | 5 | s | a change waiting for its state write | compile-time constant | a change not durable after this long makes the node DEGRADED | a bound on when it becomes durable | ADR-0013 |
| NC-COPY-SPACING | `crate::state_store::COPY_SPACING` | 4 | times the previous copy's duration | state copies handed to the writer | compile-time constant | a copy starts at least this many times its predecessor's duration after that one started, so copies hold the table lock at most a quarter of the time | a wall-clock period between copies | ADR-0013 |
| NC-STATE-RETRY | `crate::state_store::RETRY_AFTER` | 1 | s | a state write that failed | compile-time constant | it is tried again after this pause, or at once when a newer state is handed over, which then takes its place | that the next write succeeds: a file that stays old is reported by NC-STALE-AFTER | ADR-0013 |

## Audit log

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-AUDIT-RECORD-PAYLOAD | `common::audit_log::MAX_PAYLOAD` | 65 536 (64 KiB) | bytes | one audit record's payload | compile-time constant | a longer payload is refused when written and when read back | a bound on a segment's size | ADR-0013 |
| NC-AUDIT-SEGMENTS | `common::audit_log::MAX_RETAINED_SEGMENTS` | 4 096 | segments | retained segments in one audit directory | compile-time constant | a directory beyond this budget is refused before its inventory grows | a disk-space bound | ADR-0013 |
| NC-AUDIT-MAX-BYTES | `--audit-max-bytes` | 104 857 600 (100 MiB) | bytes | the active audit file | the flag's default | the first record after the file reaches this size starts a new segment; 0 turns rotation off and the file grows without bound | an exact size: the record that crosses it stays in the file, so a segment can exceed it by one record | `rotation_keeps_one_chain_across_segments` |
| NC-AUDIT-KEEP | `--audit-keep` | 10 | segments | rotated audit segments beside the active file | the flag's default | after a rotation at most this many of the newest rotated segments remain and older ones are deleted; 0 keeps none | a period of time or a copy elsewhere: what was deleted can no longer be read or replayed here. Nothing is deleted while rotation is off | `rotation_keeps_one_chain_across_segments` |
| NC-AUDIT-HEAD-INTERVAL | `--audit-head-secs` | 60 | s | this node's offers of its durable audit head to its peers | the flag's default; 0 counts as 1 | the head is offered at most once in this time, and only when the log has grown since the last offer | that a peer received or recorded it | ADR-0021 |
| NC-ANCHOR-INTERVAL | `--anchor-secs` | 3 600 | s | head statements written to --anchor-dir | the flag's default; 0 counts as 1 | with --anchor-dir a statement is written at most once in this time, and only when the log has grown | a timestamp: a separate process stamps the statements. Without --anchor-dir nothing is written | ADR-0022 |
| NC-AUDIT-QUEUE | `super::SentinelDb::QUEUE_CAPACITY` | 10 000 | records | records waiting for the thread that writes the audit log | compile-time constant | at most this many wait; one more is dropped and counted, and the writer records the count as AUDIT_QUEUE_OVERFLOW, so a block decision never waits for the disk | that every record is kept | ADR-0013 |
| NC-AUDIT-SYNC-INTERVAL | `super::SentinelDb::SYNC_INTERVAL` | 100 | ms | records the writer has taken and not yet fsynced | compile-time constant | the next fsync starts this long after the last one started, whatever the pace of records, or as soon as that one ended if it took longer | how long the fsync takes, or anything about a record still in the queue: a power loss before the fsync loses both | AUDIT-W2 |
| NC-AUDIT-SYNC-BATCH | `super::SentinelDb::SYNC_BATCH` | 64 | records | records the writer has taken and not yet fsynced | compile-time constant | when this many are waiting they are fsynced without waiting for NC-AUDIT-SYNC-INTERVAL | a smaller loss on power failure than the records written since the last fsync and those still queued | AUDIT-W2 |
| NC-WITNESS-INTERVAL | `crate::mesh_sync::WITNESS_MIN_INTERVAL` | 30 | s | audit heads each peer offers to this node | compile-time constant | at most one head of a peer is recorded in this node's log in this time, so a peer cannot grow the log by sending faster; the refused ones are counted | that every head a peer offered is witnessed | AUDIT-W2, ADR-0021, `a_peers_audit_head_is_witnessed_once_per_interval` |

## Kernel events and labels

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-EVENTS-PER-CPU | `common::MAX_EVENTS_PER_CPU_PER_SEC` | 64 | events/s | one CPU, events written to the ring buffer | compile-time constant shared by the kernel program and the node (N03) | past this the events of that CPU are only counted | a node-wide bound: P busy CPUs can emit P times this | ADR-0013 |
| NC-EVENTS-RING | `common::EVENTS_RING_BYTES` | 262 144 (256 KiB) | bytes | the shared kernel event ring buffer | compile-time constant (a power of two, as the kernel requires) | the ring has this size | that no event is lost when user space falls behind | ADR-0013 |
| NC-SOURCE-LABELS | `crate::detections::MAX_SOURCES` | 16 | labels | detection source labels in metrics, besides other | compile-time constant | the first this many source names get their own label; every later one counts as other | a bound on the sources the node accepts | ADR-0013 |
| NC-ISSUER-LABELS | `crate::detections::MAX_ISSUERS` | 64 | labels | issuer labels in metrics, besides other | compile-time constant | the first this many issuers get their own label; later ones count as other | a bound on the peers the node trusts | ADR-0013 |
| NC-CLOCK-STEP | `crate::clock_watch::STEP_THRESHOLD_MS` | 5 000 | ms | the disagreement between the wall clock and the monotonic clock | compile-time constant | a disagreement below this is drift or scheduling, not a step | clock correction | ADR-0013 |

## FlowSpec (ADR-0020)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-FLOWSPEC-OPS-PER-ROUND | `crate::flowspec::MAX_OPS_PER_ROUND` | 64 | operations | rule changes in one FlowSpec round | compile-time constant | the rest wait for the next round | a time budget: a slow gobgpd can stretch an error-free round to (2 + 64 + 2) calls of NC-FLOWSPEC-CALL-TIMEOUT | ADR-0020 |
| NC-FLOWSPEC-CALL-TIMEOUT | `crate::flowspec::CALL_TIMEOUT` | 5 | s | one gobgp call | compile-time constant | a call that takes longer is killed, and both RIB families are read again before the plan continues | a remote rollback of what the killed call did | ADR-0020 |
| NC-FLOWSPEC-RIB-BYTES | `crate::flowspec::MAX_RIB_BYTES` | 67 108 864 (64 MiB) | bytes | one RIB family read from the gobgp CLI | compile-time constant | above it readback is unavailable, and a truncated RIB never authorises a write | that a larger RIB is read | ADR-0020 |
| NC-FLOWSPEC-SHUTDOWN | `crate::flowspec::SHUTDOWN_BUDGET` | 10 | s | the attempt to withdraw the node's rules on shutdown | compile-time constant | the attempt ends by this deadline | that any number of rules is withdrawn in it | ADR-0020 |
| NC-FLOWSPEC-ROUND-PAUSE | `crate::flowspec::ROUND_PAUSE` | 1 | s | reconciliation with the BGP speaker while the node runs | compile-time constant | after each round, successful, superseded or failed, the next one waits this long; a change of the wanted rules does not shorten it | a bound on how old the rules upstream are: a round takes up to NC-FLOWSPEC-CALL-TIMEOUT per call | ADR-0020 |

## Detector adapters (delivery)

| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |
|---|---|---|---|---|---|---|---|---|
| NC-SIGNAL-BYTES | `orchestrator::delivery::MAX_SIGNAL_BYTES` | 4 096 (4 KiB) | bytes | one signal line an adapter sends, newline included | compile-time constant, equal to NC-IPC-LINE-BYTES (held equal by a test) | an adapter never sends a line the node would refuse for its length | that the node accepts the line's content | ADR-0013 |
| NC-ANSWER-BYTES | `orchestrator::delivery::MAX_ANSWER_BYTES` | 8 192 (8 KiB) | bytes | one acknowledgement an adapter reads, newline included | compile-time constant: room for an echoed invalid field and the diagnostic prefix of a final ERR | a longer answer is not read whole and does not settle the signal | a bound on the time the answer takes | ADR-0013 |
| NC-ANSWER-TIMEOUT | `orchestrator::delivery::ANSWER_TIMEOUT` | 2 | s | one answer of the node, read by a detector adapter | compile-time constant | the whole answer must arrive within this time, however its parts are spread; a late one leaves the signal in the outbox and the adapter connects again | a bound on connecting, or on sending several signals; nor that the node did not act on a signal whose answer was late | ADR-0013, `a_silent_open_peer_hits_the_deadline_in_handshake_and_signal_reads` |
| NC-DELIVERY-BACKOFF-MIN | `orchestrator::delivery::BACKOFF_MIN` | 500 | ms | a detector adapter whose signal got no answer | compile-time constant | the first retry waits this long, and the pause doubles after each failure and starts over after an answer | that the signal is delivered: an outbox that is full drops its oldest | ADR-0013 |
| NC-DELIVERY-BACKOFF-MAX | `orchestrator::delivery::BACKOFF_MAX` | 10 | s | a detector adapter whose signal got no answer | compile-time constant | the pause between retries never grows past this, so a node that came back is sent its signals again within it and one connection | that nothing was lost while the node was away | ADR-0013 |

## Numbers without a contract

As the code declares them (`docs/numeric-contract-exemptions.json`, held to the code by
`scripts/check-numeric-contracts.py`). One that behaviour comes to depend on gets a contract above.

| File | Constant, flag or setting | Declared as | Kind | What it is |
|---|---|---|---|---|
| common/src/audit_log.rs | `CHAIN_LEN` | `32` | protocol-format | BLAKE3 audit hash chain digest width (32 bytes) |
| common/src/audit_log.rs | `HEADER_LEN` | `4 + 4 + 8 + 8` | protocol-format | Fixed binary audit record frame header width (magic + len + seq + ts) |
| common/src/audit_log.rs | `LOCK_SETTLE` | `Duration::from_millis(100)` | internal-heuristic | File lock retry sleep before next NonBlocking try_lock poll |
| common/src/audit_log.rs | `MAGIC` | `*b"SAL2"` | protocol-format | The bytes that begin an audit record |
| common/src/audit_log.rs | `SEGMENT_HEADER_LEN` | `4 + 8 + CHAIN_LEN` | protocol-format | Fixed audit segment header width (magic + seq + prev-chain digest) |
| common/src/audit_log.rs | `SEGMENT_MAGIC` | `*b"SALS"` | protocol-format | The bytes that begin an audit log segment |
| common/src/audit_record.rs | `ALL` | `&[$(Kind::$kind),*]` | identifier | Every kind of audit record, as the macro lists them; not a bound |
| common/src/canonical.rs | `MAX_KEYS` | `32` | protocol-format | Fixed canonical JSON key limit per schema helper |
| common/src/civil.rs | `DAY_MS` | `86_400_000` | time-unit | SI milliseconds per 24-hour UTC day |
| common/src/lib.rs | `ACK` | `0x10` | bit-layout | TCP ACK header flag bitmask |
| common/src/lib.rs | `ADMIN_SSH_PORT` | `2222` | protocol-format | Default trap admin SSH destination port selector |
| common/src/lib.rs | `BLOCK_HIT_SLOTS` | `2 * BLOCKLIST_CAPACITY` | bit-layout | Per-CPU eBPF block-hit counters array size derived from BLOCKLIST_CAPACITY |
| common/src/lib.rs | `DROP_EVENT_SIZE` | `300` | bit-layout | C ABI struct byte size verified by compile-time layout assertion |
| common/src/lib.rs | `DROP_IPV4_FRAGMENTS` | `1 << 0` | bit-layout | eBPF XDP config bitflag enabling IPv4 fragment drops |
| common/src/lib.rs | `DROP_REASON_SLOTS` | `16` | bit-layout | Per-CPU drop reason counter array slot count in eBPF ABI |
| common/src/lib.rs | `ENTRY_SLOT_MASK` | `!OBSERVE_ENTRY` | bit-layout | Bitmask extracting slot index from eBPF value word |
| common/src/lib.rs | `EVENT_RECORD_BYTES` | `(abi::DROP_EVENT_SIZE + 8).div_ceil(8) * 8` | bit-layout | 8-byte aligned ringbuf record size derived from DROP_EVENT_SIZE |
| common/src/lib.rs | `FAST_PATH_HIT` | `2` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `FIN` | `0x01` | bit-layout | TCP FIN header flag bitmask |
| common/src/lib.rs | `FRAGMENT_BLOCKED` | `9` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `HASH_SIZE` | `32` | protocol-format | SHA-256 / BLAKE3 digest size (32 bytes) |
| common/src/lib.rs | `INVALID_TCP_FLAGS` | `10` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `MALFORMED_HEADER` | `5` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `MANUAL_BLOCK` | `8` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `MAX_PAYLOAD` | `256` | bit-layout | Fixed packet payload capture slice length in XDP DropEvent ABI |
| common/src/lib.rs | `OBSERVE_ENTRY` | `1 << 31` | bit-layout | High-bit marker separating observe entries from enforced slots |
| common/src/lib.rs | `OBSERVE_ONLY` | `1 << 2` | bit-layout | eBPF XDP global observe-only mode config bitflag |
| common/src/lib.rs | `PACKET_STATS_SIZE` | `320` | bit-layout | C ABI struct byte size verified by compile-time layout assertion |
| common/src/lib.rs | `PSH` | `0x08` | bit-layout | TCP PSH header flag bitmask |
| common/src/lib.rs | `RST` | `0x04` | bit-layout | TCP RST header flag bitmask |
| common/src/lib.rs | `SLOW_PATH_LPM_HIT` | `3` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `SOCK_REDIRECTED` | `7` | bit-layout | XDP pass/redirect reason discriminator code |
| common/src/lib.rs | `STATIC_BLOCK` | `1` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `STRICT_PARSE` | `1 << 1` | bit-layout | eBPF XDP config bitflag enabling strict L3/L4 parsing |
| common/src/lib.rs | `STRICT_PARSE_FAILED` | `11` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `SYN` | `0x02` | bit-layout | TCP SYN header flag bitmask |
| common/src/lib.rs | `TRAP_INTERCEPTED` | `6` | bit-layout | XDP trap-intercept reason discriminator code |
| common/src/lib.rs | `URG` | `0x20` | bit-layout | TCP URG header flag bitmask |
| common/src/lib.rs | `VFR_ANOMALY` | `4` | bit-layout | XDP drop reason discriminator code |
| common/src/lib.rs | `ZERO` | `Self { rx_packets: 0, rx_bytes: 0, dropped_packets: 0, drops_by_reason: [0; DROP_REASON_SLOTS], events_suppressed: 0, event_window_start_ns: 0, events_in_window: 0, events_lost: 0, observed_packets: 0, observed_by_reason: [0; DROP_REASON_SLOTS], }` | runtime-state | The counters of a packet-statistics slot before its first packet |
| common/src/load.rs | `MAX_TELEMETRY_INTERVAL_MS` | `PEER_SILENCE_MS / 2 - REPORT_TICK_MS` | internal-heuristic | Derived from PEER_SILENCE_MS: the shadow proposal's upper bound, held by no_proposed_interval_takes_the_node_out_of_its_peers_view |
| common/src/load.rs | `REPORT_TICK_MS` | `1_000` | internal-heuristic | The main loop's one-second tick, on which reports are sent |
| common/src/storm.rs | `STORM_FLAGS` | `config_flags::STRICT_PARSE \| config_flags::DROP_IPV4_FRAGMENTS` | bit-layout | Static XDP config bitmask preset for storm defense |
| common/src/wire.rs | `HEADER_LEN` | `3 + 1 + 8 + 8 + 8 + 4` | protocol-format | Fixed P2P wire envelope header byte length |
| common/src/wire.rs | `MAGIC` | `b"SKM"` | protocol-format | The bytes that begin a mesh frame |
| common/src/wire.rs | `VERSION_MAX` | `2` | protocol-format | Maximum supported P2P wire protocol version |
| common/src/wire.rs | `VERSION_MIN` | `2` | protocol-format | Minimum supported P2P wire protocol version |
| orchestrator/src/bin/interdict-crowdsec.rs | `OUTBOX_CAP` | `100_000` | adapter-local | Bounded retry outbox queue capacity inside CrowdSec adapter |
| orchestrator/src/bin/interdict-ctl.rs | `BANS_REFRESH` | `Duration::from_secs(5)` | cli-display | CTL live bans view refresh interval |
| orchestrator/src/bin/interdict-ctl.rs | `BANS_STALE_AFTER` | `Duration::from_secs(15)` | cli-display | CTL live bans display staleness indicator threshold |
| orchestrator/src/bin/interdict-ctl.rs | `CONTROL_ERROR_CHARS` | `512` | cli-display | CTL terminal error message truncation width |
| orchestrator/src/bin/interdict-ctl.rs | `CONTROL_REPLY_BYTES` | `256 * 1024` | cli-display | CTL client socket read cap for control query responses |
| orchestrator/src/bin/interdict-ctl.rs | `CONTROL_TIMEOUT` | `Duration::from_secs(3)` | cli-display | CTL client socket request timeout |
| orchestrator/src/bin/interdict-ctl.rs | `MAX_LISTED_BANS` | `4096` | cli-display | Maximum rows displayed per CTL list-bans query |
| orchestrator/src/bin/interdict-ctl.rs | `NODE_FORGET_AFTER` | `Duration::from_secs(3600)` | cli-display | CTL UI prune threshold for vanished nodes in watch view |
| orchestrator/src/bin/interdict-ctl.rs | `NODE_STALE_AFTER` | `Duration::from_secs(15)` | cli-display | CTL UI staleness badge threshold for quiet nodes |
| orchestrator/src/bin/interdict-ctl.rs | `TELEMETRY_IDLE` | `Duration::from_secs(10)` | cli-display | CTL telemetry listener idle client timeout |
| orchestrator/src/bin/interdict-ctl.rs | `TELEMETRY_MAX_CONNS` | `32` | cli-display | CTL telemetry listener concurrent client cap |
| orchestrator/src/bin/interdict-ctl.rs | `TELEMETRY_MAX_LINE` | `8192` | cli-display | CTL telemetry JSON line read cap |
| orchestrator/src/bin/interdict-fastnetmon-notify.rs | `DELIVERY_BUDGET` | `Duration::from_secs(3)` | adapter-local | FastNetMon notification IPC send+ack total deadline |
| orchestrator/src/bin/interdict-fastnetmon-notify.rs | `EXIT_NOT_ACTED_ON` | `2` | exit-code | CLI exit status when daemon rejects notification |
| orchestrator/src/bin/interdict-fastnetmon-notify.rs | `EXIT_NOT_DELIVERED` | `1` | exit-code | CLI exit status when IPC delivery fails |
| orchestrator/src/bin/interdict-fastnetmon-notify.rs | `RETRY_POLL` | `Duration::from_millis(100)` | adapter-local | Poll sleep between transient IPC reconnect attempts |
| orchestrator/src/bin/interdict-suricata.rs | `COOLDOWN_CAP` | `100_000` | adapter-local | Suricata adapter per-target alert deduplication map cap |
| orchestrator/src/bin/interdict-suricata.rs | `MAX_EVE_LINE_BYTES` | `1024 * 1024` | adapter-local | Suricata EVE JSON line read cap |
| orchestrator/src/bin/interdict-suricata.rs | `MAX_POLL_BYTES` | `1024 * 1024` | adapter-local | Maximum EVE file bytes drained per poll iteration |
| orchestrator/src/bin/interdict-suricata.rs | `MAX_POLL_LINES` | `256` | adapter-local | Maximum EVE lines drained per poll iteration |
| orchestrator/src/bin/interdict-suricata.rs | `OUTBOX_CAP` | `10_000` | adapter-local | Bounded IPC outbox capacity in Suricata adapter |
| orchestrator/src/bin/monitor.rs | `CORRECTION_HORIZON_MS` | `3_600_000` | adapter-local | Monitor regret lookahead window after source block emission |
| orchestrator/src/bin/monitor.rs | `FLUSH_WINDOW_MS` | `3000` | adapter-local | Monitor false-positive burst coalescing window |
| orchestrator/src/bin/monitor.rs | `MAX_ENDS` | `16` | adapter-local | Bounded tail window of recent ended-claim timestamps in monitor |
| orchestrator/src/bin/monitor.rs | `MAX_FLUSHES` | `4096` | adapter-local | Bounded ring of recent flush events tracked by monitor |
| orchestrator/src/bin/monitor.rs | `RELAPSE_MS` | `10 * 60 * 1000` | adapter-local | Monitor relapse classification horizon for re-blocked prefixes |
| orchestrator/src/bin/trident_trap.rs | `DEFAULT_TRAP_PORTS` | `[22, 80, 443, 3306, 6379, 8443]` | adapter-local | The ports the trap listens on when none are given; which ports, not how many |
| orchestrator/src/bin/trident_trap.rs | `MAX_CONCURRENT_CONNECTIONS` | `256` | adapter-local | Trident TCP trap simultaneous connection cap |
| orchestrator/src/bin/trident_trap.rs | `MAX_SESSION` | `Duration::from_secs(300)` | adapter-local | Trident TCP trap maximum lifetime per decoy session |
| orchestrator/src/bin/trident_trap.rs | `NODE` | `OnceLock::new()` | runtime-state | The trap's link to its node, set once at start |
| orchestrator/src/bin/trident_trap.rs | `OUTBOX_CAP` | `1024` | adapter-local | Trident trap adapter bounded IPC outbox capacity |
| orchestrator/src/bin/trident_trap.rs | `SUBMIT_QUEUE` | `1024` | adapter-local | Trident trap internal detection submission channel cap |
| orchestrator/src/block_table.rs | `ANCHOR` | `std::sync::OnceLock::new()` | runtime-state | The instant the node's monotonic clock counts from |
| orchestrator/src/block_table.rs | `DEFAULT_SOURCE` | `u8::MAX` | bit-layout | Numeric fallback source id for unclassified detections |
| orchestrator/src/block_table.rs | `MAX_SOURCE_NAMES` | `16` | protocol-format | Maximum source name registrations mapped into fixed u8 source ids |
| orchestrator/src/block_table.rs | `OFF` | `Quorum { k: 1, wide_v4: 0, wide_v6: 0, }` | internal-heuristic | The quorum rule switched off: one witness is enough; --quorum sets the rule in force |
| orchestrator/src/block_table.rs | `STATE_SCHEMA` | `1` | protocol-format | On-disk block_table state snapshot schema version |
| orchestrator/src/defense.rs | `STORM_FLAGS` | `common::storm::STORM_FLAGS` | bit-layout | Re-export of common::storm::STORM_FLAGS preset |
| orchestrator/src/delivery.rs | `ANSWER_READ_SLICE` | `Duration::from_millis(100)` | adapter-local | Non-blocking IPC read poll interval while awaiting answer line |
| orchestrator/src/detections.rs | `DETECTIONS` | `Mutex::new(Detections { sources: Vec::new(), other: [0; RESULTS.len()], })` | runtime-state | Detection counters, empty at start |
| orchestrator/src/detections.rs | `PEER_CLAIMS` | `Mutex::new(PeerClaims { issuers: Vec::new(), other: [0; PEER_RESULTS.len()], })` | runtime-state | Peer claim counters, empty at start |
| orchestrator/src/flowspec.rs | `CLEANUP_PAUSE` | `Duration::from_millis(500)` | adapter-local | Shutdown delay waiting for gobgp rule cleanup process exit |
| orchestrator/src/flowspec.rs | `DEFAULT_COMMUNITY_ASN` | `64512` | protocol-format | RFC 4360 / internal default AS number for FlowSpec traffic-rate communities |
| orchestrator/src/flowspec.rs | `MAX_COMMAND_OUTPUT_BYTES` | `64 * 1024` | adapter-local | Bounded stdout/stderr read capture per gobgp CLI invocation |
| orchestrator/src/flowspec.rs | `MAX_DIAGNOSTIC_BYTES` | `64 * 1024` | adapter-local | Bounded error diagnostic excerpt from gobgp stderr |
| orchestrator/src/heap_count.rs | `LIVE` | `const { Cell::new(0) }` | runtime-state | Live heap bytes of one thread, zero at start |
| orchestrator/src/kernel_events.rs | `MALFORMED` | `AtomicU64::new(0)` | runtime-state | Malformed kernel events counted so far |
| orchestrator/src/main.rs | `INSERT_FAILED` | `log_gate::LogGate::new(10_000)` | cli-display | At most one log line in 10 s about failed kernel inserts; the rest are counted in it |
| orchestrator/src/main.rs | `LIST_BANS_MAX` | `4096` | cli-display | Server cap matching NC / CTL list-bans query response size |
| orchestrator/src/main.rs | `PEER_SILENCE` | `Duration::from_millis(common::load::PEER_SILENCE_MS)` | internal-heuristic | common::load::PEER_SILENCE_MS as a Duration, the cluster view's TTL |
| orchestrator/src/main.rs | `REFUSED` | `log_gate::LogGate::new(10_000)` | cli-display | At most one log line in 10 s about refused detections; the rest are counted in it |
| orchestrator/src/main.rs | `REPLAY_FLOORS` | `std::sync::OnceLock::new()` | runtime-state | The node's replay floors, set once at start |
| orchestrator/src/main.rs | `TELEMETRY_INTERVAL` | `Duration::from_millis(common::load::TELEMETRY_INTERVAL_MS)` | internal-heuristic | Periodic telemetry summary broadcast interval |
| orchestrator/src/mesh_dispatch.rs | `REFUSED` | `LogGate::new(10_000)` | cli-display | At most one log line in 10 s about refused mesh blocks; the rest are counted in it |
| orchestrator/src/mesh_sync.rs | `AUDIT_HEAD_INTERVAL` | `std::time::Duration::from_secs(60)` | internal-heuristic | Periodic mesh broadcast cadence for signed audit log heads |
| orchestrator/src/p2p.rs | `ENVELOPE_HEADER_LEN` | `common::wire::HEADER_LEN` | protocol-format | Alias of common::wire::HEADER_LEN for P2P envelope parsing |
| orchestrator/src/p2p.rs | `KEY_FILE_MAGIC` | `b"SKK2"` | protocol-format | The bytes that begin a node's key file |
| orchestrator/src/p2p.rs | `LEGACY_KEY_FILE_LEN` | `1952 + 4000` | protocol-format | Exact byte length of legacy Dilithium3 keypair file rejected on load |
| orchestrator/src/p2p.rs | `NEXT_CONNECTION_ID` | `std::sync::atomic::AtomicU64::new(1)` | runtime-state | The next connection's number, counted from 1 |
| orchestrator/src/p2p.rs | `REPLAY_PER_SENDER` | `2 * (FRAME_BURST as usize + FRAMES_PER_SEC as usize * (REPLAY_WINDOW_MS / 1000) as usize)` | internal-heuristic | Per-peer bounded nonce ring capacity computed from frame rate and replay window |
| orchestrator/src/p2p.rs | `REPLAY_WINDOW_MS` | `common::replay::REPLAY_WINDOW_MS` | internal-heuristic | Local alias of contracted common::replay::REPLAY_WINDOW_MS (NC-REPLAY-WINDOW) |
| orchestrator/src/p2p.rs | `SIGNATURE_CONTEXT` | `b"sokol-mesh-envelope"` | protocol-format | The bytes signed before each mesh message, which keep its signature from serving elsewhere |
| orchestrator/src/p2p.rs | `VERIFY_SMALL_MICROS` | `25.0` | internal-heuristic | Calibration constant estimating small-frame ML-DSA verify CPU cost |
| orchestrator/src/p2p.rs | `WIRE_VERSION_MAX` | `common::wire::VERSION_MAX` | protocol-format | Alias of common::wire::VERSION_MAX |
| orchestrator/src/p2p.rs | `WIRE_VERSION_MIN` | `common::wire::VERSION_MIN` | protocol-format | Alias of common::wire::VERSION_MIN |
| orchestrator/src/replay.rs | `MAX_DIAGNOSTIC_BYTES` | `512` | internal-heuristic | Bounded replay mismatch diagnostic string width |
| orchestrator/src/replay.rs | `MAX_INSUFFICIENT_REASONS` | `32` | internal-heuristic | Maximum explanatory reasons collected per non-reproducible challenge |
| orchestrator/src/replay.rs | `MAX_MISMATCH_EXAMPLES` | `128` | internal-heuristic | Maximum divergence samples attached to a replay diagnostic |
| orchestrator/src/source_modes.rs | `MAX_CAUSE_BYTES` | `256` | protocol-format | Maximum UTF-8 byte length of a source-mode switch cause string |
| orchestrator/src/source_modes.rs | `MAX_FILE_BYTES` | `64 * 1024` | adapter-local | Maximum byte size of signed source-modes table file read at startup/reload |
| orchestrator/src/source_modes.rs | `MAX_NAME_BYTES` | `64` | protocol-format | Maximum UTF-8 byte length of a source identifier in source_modes |
| orchestrator/src/state_input.rs | `MAX_EVENT_BYTES` | `32` | protocol-format | Maximum UTF-8 byte length of an event id parsed from state JSON |
| orchestrator/src/state_input.rs | `MAX_ID_BYTES` | `64` | protocol-format | Maximum UTF-8 byte length of a generic record/node id in state JSON |
| orchestrator/src/state_input.rs | `MAX_JSON_ATOM_BYTES` | `32` | protocol-format | Maximum token length for scalar JSON numbers/atoms in streaming reader |
| orchestrator/src/state_input.rs | `MAX_JSON_STRING_BYTES` | `6 * block_table::MAX_REASON_BYTES` | protocol-format | JSON string cap derived from contracted MAX_REASON_BYTES |
| orchestrator/src/state_input.rs | `MAX_SOURCE_BYTES` | `64` | protocol-format | Maximum UTF-8 byte length of a source label in state JSON |
| orchestrator/src/state_input.rs | `MAX_TARGET_BYTES` | `43` | protocol-format | Maximum UTF-8 byte length of a canonical CIDR target in state JSON |
| orchestrator/src/state_input.rs | `READ_BUFFER_BYTES` | `65_536` | adapter-local | Internal 64 KiB BufReader prefetch size independent of admission bounds |
| orchestrator/src/state_store.rs | `STATE_WRITE_BUFFER` | `1 << 20` | internal-heuristic | Internal 1 MiB BufWriter chunk size for state snapshot serialization |
| orchestrator/src/bin/interdict-crowdsec.rs | `--max-signals-per-sec` | `#[arg(long, default_value = "200")]` | adapter-local | How fast the CrowdSec adapter sends signals; the node's own bound is NC-IPC-LINE-RATE |
| orchestrator/src/bin/interdict-crowdsec.rs | `--poll-secs` | `#[arg(long, default_value = "5")]` | adapter-local | How often the CrowdSec adapter asks the Local API for decisions |
| orchestrator/src/bin/interdict-suricata.rs | `--cooldown-secs` | `#[arg(long, default_value = "60")]` | adapter-local | How long the Suricata adapter does not repeat a signal for the same target |
| orchestrator/src/bin/interdict-suricata.rs | `--ignore-sid` | `#[arg(long, value_name = "SID")]` | identifier | A Suricata signature's number, not a bound |
| orchestrator/src/bin/interdict-suricata.rs | `--max-alert-age-secs` | `#[arg(long, default_value = "600", value_parser = forwarding_age_secs)]` | adapter-local | Which alerts the Suricata adapter still forwards; described in docs/INTEGRATIONS.md |
| orchestrator/src/bin/interdict-suricata.rs | `--max-severity` | `#[arg(long, default_value = "2")]` | adapter-local | Which alerts the Suricata adapter forwards; described in docs/INTEGRATIONS.md |
| orchestrator/src/bin/interdict-suricata.rs | `--max-signals-per-sec` | `#[arg(long, default_value = "50")]` | adapter-local | How fast the Suricata adapter sends signals; the node's own bound is NC-IPC-LINE-RATE |
| orchestrator/src/main.rs | `--node-id` | `#[arg(long, default_value = "1")]` | identifier | The node's identity, not a bound |
| orchestrator/src/main.rs | `--trap-port` | `#[arg(long, value_name = "PORT")]` | identifier | A port number, not a bound |
| orchestrator/src/main.rs | `--xdp-trap-port` | `#[arg(long, default_value_t = 44333)]` | identifier | A port number, not a bound; 0 turns the trap off |
| orchestrator/src/p2p.rs | `EnvelopeSpec.max_active` | read from the file | per-peer-override | That bound for one peer |
| orchestrator/src/p2p.rs | `EnvelopeSpec.max_known` | read from the file | per-peer-override | That bound for one peer |
| orchestrator/src/p2p.rs | `EnvelopeSpec.max_ttl_secs` | read from the file | per-peer-override | That bound for one peer |
| orchestrator/src/p2p.rs | `PeerEntry.node_id` | read from the file | identifier | Which node the entry pins |
| orchestrator/src/state_input.rs | `State.saved_ms` | read from the file | protocol-format | When the node's own state file was written |
| orchestrator/src/state_input.rs | `State.schema` | read from the file | protocol-format | Version of the node's own state file |
