# ADR-0035. Per-source enforcement: one detector in observe, another in drop

Status: PROPOSED; accepted by the owner's merge. Date: 2026-12-01. Serves goal G3 of the review
store's roadmap ("a source acts only on evidence"). It is that goal's first obligation: the
mechanism the shadow gate's verdict and the store's compiler will later switch.

## Context

ADR-0018 made observe a property of the **node**: `--enforce observe` lets every packet pass, and
counts what each block would have dropped. The shadow gate (`monitor --regret --shadow-gate`,
`common::shadow`) already judges each **source** apart: blocks, useful, regretted and unknown,
per detector. Its verdict cannot act, though. A node cannot run a new detector in observe while
its proven ones keep dropping, so one new rule set puts the whole node in the shadow or none of it.

The proposal of 2026-11-30 (now G3) wants the opposite order. A source starts in observe. It
drops once its record in the store is ELIGIBLE. A reproduced counterexample puts it back in
observe. That needs a mode per source in the node.

ADR-0018's own change of 2026-09-29 also bounds this decision. Its first version kept the local
XDP passive, yet the node's observe still took effect elsewhere, by four routes:
- FlowSpec announcements;
- claims shared over the mesh;
- the snapshot and digest;
- storm telemetry.

A per-source observe must close each of those routes for that source's blocks, or it is not
observe.

## Decision

- **Configuration.** `--source-mode NAME=observe|drop`, repeatable, at most
  `detections::MAX_SOURCES` names. `--source-mode-default observe|drop` (default `drop`, so a node
  configured as before behaves as before) covers a source no flag names. `--enforce observe`
  stays above both: a node in the shadow acts for no source. The node's own sources, `trap` and
  `telemetry`, follow `--source-mode-default` unless named.
- **A reason knows its source.** Each reason the table keeps for its own detector block (ADR-0019,
  `Support`) records the source that gave it: an index into a bounded table of source names,
  kept in the state file. A reason written before this change, which has no index, counts as
  the default source. A target **acts** while at least one live reason from a source in `drop`
  holds it, or while something other than a local detector holds it: an operator ban or a peer's
  claim, which follow the node's mode as before.
- **The kernel entry carries the mode.** The blocklist value stays the entry's hit slot, and bit
  31 (`common::OBSERVE_ENTRY`) marks an entry that does not act. XDP looks the entry up as
  before. For a marked entry it passes the packet and counts it as observed, both in the entry's
  slot and in `observed_by_reason`. So the shadow gate's per-block "would have dropped N" keeps
  working for an observe source. `BLOCK_HIT_SLOTS` stays below 2^31; a const assertion holds
  that. When a target's acting changes (a reason from a drop source arrives, or the last one
  ends), the entry is rewritten in place, its slot and counts kept.
- **Nothing an observe-only target holds acts elsewhere** (ADR-0018's four routes):
  - its own claim is not shared, not in the snapshot and not in the digest, until a reason from
    a drop source holds the target; then it is shared like any new claim;
  - no FlowSpec announcement is made for it;
  - its hits do not count as attack signal in storm telemetry.
- **At the bound.** An observing source's signal whose reason finds no room (MAX_SUPPORT_TARGETS
  or MAX_SUPPORT_REASONS reached) is refused (`NO_ROOM_FOR_OBSERVE`). Kept without its reason,
  the target would look held by nobody in particular and take the default mode: an observing
  source could then drop. A dropping source's block still stands without its reason, as before.
- **Visible:**
  - one audit record per configured source at start, and one for the rest,
    `SOURCE_MODE|Source:NAME|Mode:observe|drop` (`Source:*` for the default);
  - each block's outcome carries `Mode:observe|drop|mixed`, for what the entry did over its
    life, so the shadow gate can tell observed blocks of a source from dropping ones. On a node
    in `--enforce observe` it is `observe` whatever the sources' modes.
- **Replay (ADR-0016)** is unchanged. The decision (block or not, its end) does not depend on the
  mode; only the kernel effect does, and replay does not model the kernel.

## Limits

- The mode is set at start in this ADR. Switching a source at run time, which the store's
  compiler needs (G3's third obligation), is a control command and its own decision. The table
  already supports it: a reason knows its source, and an entry can be rewritten in place.
- An operator ban and a peer's claim have no per-source mode. A peer's claims follow this node's
  mode, and the peer's own per-source mode keeps its observe-only claims off the mesh.
- Source names are chosen by adapters. Past `MAX_SOURCES`, every later name shares the default
  source's entry, exactly as the detection metric's `other` label does.

## Verification

- **Unit tests** (`block_table::source_mode_tests`, `state_input::source_tests`, `main.rs`):
  - `a_target_only_an_observing_source_holds_observes_in_the_kernel`: also none of it is
    announced to FlowSpec;
  - `a_dropping_source_joining_makes_the_entry_drop_and_its_end_observe_again`: by the end of
    its reason, and by its retraction;
  - `an_operator_ban_on_an_observed_target_drops`;
  - `an_own_claim_only_observing_sources_hold_is_not_offered_to_the_mesh`: neither in the
    snapshot nor in the digest, until a dropping source joins;
  - `an_observing_sources_signal_that_finds_no_room_is_refused`;
  - `a_shared_slot_keeps_the_dropping_source`;
  - `reason_sources_survive_a_restart_and_unsourced_reasons_take_the_default`;
  - `source_names_are_bounded_and_later_ones_take_the_default_mode`;
  - `an_outcome_says_whether_its_entry_observed_dropped_or_both`;
  - `reason_sources_are_read_within_their_bounds` and
    `the_largest_file_with_reason_sources_fits_the_input_bound`;
  - `a_source_mode_names_a_source_and_observe_or_drop` and
    `each_configured_source_mode_is_recorded_then_the_default`.
- **Mutants** of the changed lines (`scripts/mutants-diff.sh`, CI job `mutants`): each is caught
  or excluded with its reason in the pull request.
- **XDP smoke** (`scripts/xdp-smoke.sh`, native on veth): a node with
  `--source-mode smoke-observe=observe` records the mode. A signal from that source on an
  address: the address is pinged, observed is at least 2, dropped is 0. Then a signal from a
  dropping source on the same address: it is dropped. XDP that ignored `OBSERVE_ENTRY` would
  fail the second and third checks, as ADR-0018's mutant did.
- **Not yet checked:** a peer in a running mesh never holding the observe-only claim (the unit
  test checks what the node offers; `bench/mesh.sh` has no per-source case yet).
