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
- **Visible:**
  - one audit record per configured source at start, `SOURCE_MODE|Source:NAME|Mode:observe|drop`;
  - each block's outcome carries `Mode:observe|drop|mixed`, for what the entry did over its life,
    so the shadow gate can count observe blocks per source;
  - the metric `interdict_source_mode{source,mode}`.
- **Replay (ADR-0016)** reads `SOURCE_MODE` records and decides as the node did. The decision
  (block or not, its end) does not depend on the mode; only the kernel effect does.

## Limits

- The mode is set at start in this ADR. Switching a source at run time, which the store's
  compiler needs (G3's third obligation), is a control command and its own decision. The table
  already supports it: a reason knows its source, and an entry can be rewritten in place.
- An operator ban and a peer's claim have no per-source mode. A peer's claims follow this node's
  mode, and the peer's own per-source mode keeps its observe-only claims off the mesh.
- Source names are chosen by adapters. Past `MAX_SOURCES`, every later name shares the default
  source's entry, exactly as the detection metric's `other` label does.

## Verification

- **Unit tests, each failing on its assertion first:**
  - a target held only by an observe source is an observe entry;
  - a drop reason on the same target makes it act, and its end makes it observe again;
  - an observe-only own claim is offered neither in the snapshot nor in the digest;
  - a reason read from a state file without a source index counts as the default source;
  - the source table is bounded at `MAX_SOURCES`.
- **Mutants:**
  - the acting predicate that ignores the reason's source;
  - XDP that ignores `OBSERVE_ENTRY`: the smoke's kernel checks must fail, as in ADR-0018.
- **XDP smoke:** a node with `--source-mode smoke-observe=observe`. A signal from that source on
  an address: the address is pinged, observed is at least 2, dropped is 0. Then a signal from a
  drop source on the same address: pings stop and dropped grows.
- **Mesh (bench):** a peer never holds the observe-only claim, and holds it once a drop source
  joins.
