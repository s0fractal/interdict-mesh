# ADR-0036. The shadow gate's verdicts as signed records

Status: PROPOSED; accepted by the owner's merge. Date: 2026-12-02. Serves goal G3 of the review
store's roadmap ("a source acts only on evidence"), its second obligation (`d849d4952187`): a
bridge outside the node's loop runs the shadow gate per source and files its verdict as a signed
record. The first obligation was ADR-0035 (a mode per source). The third, a compiler from these
records to source modes, is its own decision.

## Context

`monitor --regret --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN` already judges each source of
the audit chain (ADR-0014, `common::shadow::evaluate`). It prints a table for a person, and the
verdict ends there: "advisory only". A compiler that switches a source from observe to drop needs
the verdict as something it can check:
- who computed it;
- on which records;
- under which policy;
- whether it is still current.

Read off a terminal, the table carries none of that.

## Decision

- **The node computes, a script files.**
  - `monitor --shadow-verdicts [path] --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN` prints one
    JSON document (`format: interdict-shadow-verdicts/1`). For each source it holds the verdict and
    the counts `blocks`, `useful`, `regret`, `unknown` and `observed`, together with the policy and
    the chain it read (`audit`: `head`, `first_seq`, `next_seq`, `segments`).
  - The verdicts come from the same code as the `--regret` table: `regret_counted`, `gate_gaps` and
    `gate_verdict`.
  - `AUDIT_GAP` replaces every verdict while the chain declares lost records or holds records the
    gate cannot judge.
  - `observed` counts outcomes whose entry only observed (`Mode:observe`, ADR-0035). It is shown
    beside the verdict and is not part of it.
- **`scripts/shadow-bridge.py file`** runs `monitor --shadow-verdicts`. It files the result in a
  Warrant 3 store with the node's own key: `scripts/shadow-bridge.py file --store DIR` names a directory holding `.warrant/`. It
  runs from a timer or by hand, never in the node's loop.
- **Runs take turns.** A run holds an exclusive lock (`.shadow-bridge.lock` in the store's
  directory) from the monitor's read to its last filed version. Two overlapping runs would
  otherwise plan on the same newest version and fork the lineage, and a forked lineage refuses
  every later run. Holding it across the read also means the later run reads a chain no older
  than the earlier one's. A run that waits longer than `LOCK_SECONDS` (one whole run and a
  minute) files nothing.
- **The records.** Each local source has one `shadow-verdict@1` lineage. The fields are:
  - `state` = `judged`;
  - `source` and `verdict`;
  - the five counts;
  - `policy`, `audit` and an optional `node`.

  The schema has one state and no guard. A reader relies on a verdict as far as it trusts the
  actor that filed it, and nothing closes it.
- **Which sources.** Only the sources a node's per-source mode can name are filed. `operator`,
  `static`, `peer …` and `other` are left out.
- **When a version is filed:**
  - when what it says changed (`audit` aside: the same verdict on a longer chain says the same);
  - or when the newest version is `REFRESH_SECONDS` (one hour) old, so a reader can tell a current
    verdict from one nobody renews.

  A source the chain no longer holds gets one version with zero counts. Its verdict is
  `INSUFFICIENT_DECISIONS`, the gate's first refusal, since `min_decisions >= 1`. It is `AUDIT_GAP`
  instead when the chain declares a gap. An old `ELIGIBLE` never stays the newest word on a source
  whose evidence left the chain.
- **Unknown is unknown.** A run files nothing when:
  - the monitor fails, times out or prints more than `MAX_OUTPUT_BYTES`;
  - a field of its document does not read: an unknown verdict, a negative or non-integer count, a
    head that is not 64 hex digits, an extra member, another `format`;
  - it names a source twice, or more than `MAX_SOURCES` (64) local sources. This is asked before the schema
    is filed, so a refused run leaves a new store as it was;
  - another run holds the store past `LOCK_SECONDS`;
  - a lineage of the bridge's actor forks;
  - the store would not count the schema: it counts a schema only when a `schema/author` of its
    profile files it, and the bridge files it only when its actor holds that role;
  - the key is not the one the store's `.warrant/v3.json` binds to the actor, or the seed lies
    inside the store.
- **The node's store** is the operator's. It is the directory the bridge writes and the compiler
  will read, not the repository's `.warrant/`. Its `.warrant/v3.json` binds the bridge's key to its
  actor. Until the schema is in the store, the profile also gives that actor `schema/author`.

## Limits

- A verdict is what its filer computed from the chain it names. Nothing in the record proves the
  chain is the node's. Anyone holding the same chain recomputes the same document, so a reader that
  doubts it can replay: `monitor --shadow-verdicts` on that chain, checked against `audit.head`.
- The record does not grant authority. The compiler (G3's third obligation) decides:
  - under which trust it reads these verdicts;
  - how old one may be;
  - how long it waits before it switches a mode.
- The store keeps one lineage per source name ever judged. A name that left the chain is filed
  once more, then left as it is.
- There is no per-source policy: one gate per run, recorded in each verdict.

## Verification

- **Rust** (`orchestrator/src/bin/monitor.rs`, module `shadow_verdict_tests`):
  - `shadow_verdicts_name_each_sources_verdict_counts_and_the_chain_they_read`: the head and
    sequence numbers are those of `verify_chain` on the same file;
  - `an_outcome_whose_entry_only_observed_is_counted_as_observed`;
  - `a_chain_that_declares_lost_records_judges_no_source_in_shadow_verdicts`;
  - `shadow_verdicts_need_a_gate_and_a_chain_that_verifies`;
  - `the_monitor_binary_prints_shadow_verdicts_for_the_bridge` (`orchestrator/tests/shadow_verdicts_cli.rs`):
    the real binary, within `SV_CLI_SECONDS`.
- **The bridge** (`scripts/test_shadow_bridge.py`, against a real Warrant 3 store with
  warrant-graph, a stand-in monitor):
  - test_each_local_source_gets_a_signed_lineage_with_its_verdict_and_the_chain;
  - test_a_run_that_says_the_same_files_nothing_and_a_change_is_a_new_version;
  - test_a_verdict_that_says_the_same_is_renewed_once_its_newest_version_is_old;
  - test_a_source_the_chain_no_longer_holds_is_judged_on_no_decisions_once. This test found that
    a version must follow the lineage's leaf, not its root: a third version forked the lineage;
  - test_a_monitor_that_fails_or_prints_what_does_not_read_files_nothing;
  - test_a_store_that_would_not_count_the_schema_gets_nothing;
  - test_a_key_the_store_does_not_bind_to_the_actor_files_nothing;
  - test_a_refused_run_files_not_even_the_schema;
  - test_a_version_by_another_actor_changes_nothing_the_bridge_says.
- **Mutants** of the changed Rust lines (`scripts/mutants-diff.sh`): each is caught or excluded
  with its reason.
- **Not yet checked:**
  - the bridge on a running node's chain (the XDP smoke has no case for it);
  - a store another receiver reads.
