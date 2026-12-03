# ADR-0037. The store's compiler: shadow verdicts and reproduced challenges to source modes

Status: PROPOSED; accepted by the owner's merge. Date: 2026-12-03. Serves goal G3 of the review
store's roadmap ("a source acts only on evidence"), its third obligation (`4d1e6a17debe`): a
compiler from the store to the per-source mode table. It reads the store under the node's own
trust, waits a brake window and switches a source atomically. A reproduced challenge returns a
source to observe. Those challenges come from a bounded set of actors, are rate-limited, and the
switch is written to the audit log. ADR-0035 gave the node a mode per source, set at start.
ADR-0036 files the shadow gate's verdicts as signed records in the node's store. The fourth
obligation, a two-node stand, is its own work.

## Context

After ADR-0036 the node's store holds, per local source, a `shadow-verdict@1` lineage: what the
gate said, on which chain and under which policy. Nothing reads it. The node's modes come from
`--source-mode` at start and cannot change while it runs. A compiler needs two things:
- a way to switch a running node;
- a rule from records to modes that a filer cannot game and a flapping verdict cannot shake.

Warrant 3 already carries the counterexample:
- a `challenge` record against a version;
- an `attest` by an actor holding the store's `replayer` role, with `verdict: reproduces` and
  `on` naming that version (Warrant 3 §5).

## Decision

- **The node takes a table.**
  - `--source-modes-file PATH` names the table the compiler writes (`interdict-source-modes/1`):
    per source, its mode and a cause.
  - The node reads it at start, before the kernel is touched. A table that does not read refuses
    the start. No file yet means none.
  - The table's entries override `--source-mode` for the names they list. A name neither lists
    takes `--source-mode-default`.
  - The table is bounded and refused whole on any fault:
    - at most `MAX_SOURCE_NAMES` (16) sources, each listed once;
    - names as ADR-0035 reads them;
    - a cause of 1 to 256 bytes of printable ASCII without `|`;
    - at most 64 KiB in all;
    - no member the format does not name.
- **The control command `RELOAD_SOURCE_MODES`** re-reads the table and switches in one step under
  the block table's lock (`BlockTable::switch_source_modes`):
  - every applied kernel entry is reconciled at once, so a live block changes its effect now,
    not at its target's next change;
  - a rewrite the kernel refuses stays pending and is retried every second, and the reply says
    so (`OK N source modes changed; kernel update pending for M entries, ...`), as `BAN` does;
  - FlowSpec follows on its next sampling, and the mesh offer, the snapshot and the digest read
    the modes live;
  - each source whose mode changed gets `SOURCE_MODE|Source:NAME|Mode:observe|drop|Cause:...`.
    That includes a source the switch evicts from the names table (16 new names): its reasons
    fall to the default source, so it takes the default mode;
  - a table that does not read, or that with `--source-mode` names more than 16 sources, changes
    nothing, and the reply says the previous modes are kept.
- **`scripts/mode-compiler.py compile --store DIR --verdicts-by ACTOR`** writes the table and
  asks the node to switch. It reads the store under its own `.warrant/v3.json`: its trust binds
  the keys and its profile names the replayers. It is decided per `shadow-verdict@1` lineage of
  the actor the compiler names as the verdicts' filer (the bridge):
  - **Drop** when the newest versions say ELIGIBLE, one after another no more than two hours
    apart (the bridge renews hourly), the newest no older than that, for at least the brake
    (`scripts/mode-compiler.py compile --brake SECONDS`, 60 s to 30 days). Each of those
    versions must also:
    - be under the policy the compiler is given (`scripts/mode-compiler.py compile --gate`);
    - be of the node it is given (`scripts/mode-compiler.py compile --node`);
    - be filed after the last reproduced challenge against the lineage.
  - **Observe** otherwise, with a cause that says why:
    - not ELIGIBLE, stale, another policy or node, or a forked lineage;
    - waiting for the brake, naming when the source drops;
    - a reproduced challenge, naming it and its replayer.
  - **A challenge counts** only when:
    - a named challenger filed it (`scripts/mode-compiler.py compile --challenger ACTOR`,
      at most 8);
    - and a replayer attested that it reproduces on the version it targets.

    It counts from the first reproducing replay's time.
  - **Rate.** At most 4 of one challenger's challenges count in any 24 hours; the rest are
    reported (`rate_limited`) and do not count.
  - **Writes.** The table is written whole (a file beside it, then a rename) and only when it
    changes. With `scripts/mode-compiler.py compile --control-socket PATH` the compiler sends
    `RELOAD_SOURCE_MODES` and fails unless the node answers a whole line (at most 1 KiB, ending
    in a newline) saying `OK` with no kernel update pending. A pending answer still leaves the
    table written: the node retries its kernel.
  - **Refused, nothing written:** more than 16 judged sources, two lineages naming one source,
    a bad flag, or another run holding the store.
- **Where the decision lives.** The rule is the compiler's, from records anyone holding the store
  can read. The node only applies a table. Two compilers on one store write the same table: the
  rule reads only records and `now`.

### Departure from the obligation's wording

The obligation says a source returns to observe *only* on a reproduced challenge. This compiler
also returns it to observe when its newest verdict is not ELIGIBLE, is stale, or is under another
policy or node.

Goal G3 says a source "drops only once its record in the store is ELIGIBLE", and a stale or
regretted verdict is no longer that. The flapping that "only" guarded against is bounded by the
brake: a source drops again only after a whole brake of ELIGIBLE versions. So at most one
promotion happens per brake window, however the verdict flickers.

A reproduced challenge does more than a dip: the versions before it stop counting, so the brake
starts again from the first version after it.

## Limits

- **Claims already on the mesh.** A source switched to observe does not take back the claims it
  already shared; peers keep them until they end. A target that starts to act is offered to the
  mesh at its next signal or a peer's next sync.
- **Clocks.** Times are the filers' clocks (`at`) against the compiler's. A filer whose clock runs
  ahead could make its run look older; the brake and the two-hour freshness are measured in
  those clocks.
- **Challengers.** Only named challengers count. An open set (any key, rate-limited) would let a
  Sybil set of keys keep every source in observe, so it is left out.
- **The bridge files no challenges.** A regretted verdict returns a source to observe as a
  non-ELIGIBLE verdict, not as a challenge, so it does not reset the brake beyond its own versions.
- **Scheduling.** No timer unit ships: the operator runs the bridge, then the compiler. The
  two-node stand (G3's fourth obligation) runs them without a person.
- **Two halves, checked apart.** No smoke case yet runs the compiler against a running node; the
  two-node stand is the end-to-end check.

## Verification

- **Unit tests:**
  - in `block_table::source_mode_tests`:
    - `a_source_switched_at_run_time_rewrites_its_applied_entries_at_once`;
    - `a_source_the_switch_no_longer_names_takes_the_default_and_a_bad_switch_changes_nothing`;
  - `reload_source_modes_switches_a_source_at_once_and_a_bad_file_keeps_the_modes` (control):
    the reply, the table and the audit records;
  - `reload_source_modes_is_a_command_without_an_argument`;
  - from the review of #96:
    - `a_source_the_switch_evicts_from_the_names_table_takes_the_default_at_once`;
    - `reload_source_modes_says_when_the_kernel_has_not_followed`;
  - in `source_modes::tests`:
    - `a_source_modes_file_names_each_source_its_mode_and_why`;
    - `a_source_modes_file_that_does_not_read_is_refused_whole`;
    - `the_largest_source_modes_file_fits_its_read_bound`;
    - `the_file_overrides_the_flags_for_the_names_it_lists_and_says_why`.
- **The compiler**, `scripts/test_mode_compiler.py` (10 tests): a real Warrant 3 store with records
  filed at chosen times, read back through warrant-graph 3.0.0a10, and a stand-in control socket.
  The rules covered: the brake to the second, each way a verdict stops counting, a challenge
  before and after its replay, unnamed challengers and non-replayers, the rate, the whole write,
  a refused switch, a switch whose kernel update is pending, and a reply cut short. These tests
  were written after the compiler. Each rule was then broken by hand to see a test fail (18
  changes). Four survived at first and each got its case:
  - a replay of another version;
  - the first of several replays;
  - a challenge read before its replay;
  - a duplicated check, which was removed.
- **XDP smoke** (`scripts/xdp-smoke.sh`, native on veth):
  - a table saying observe at start is read and recorded with its cause;
  - an address held by that source passes;
  - the table rewritten to drop and `RELOAD_SOURCE_MODES` make the same live entry drop at once,
    recorded with the new cause;
  - a table that does not read is refused, and the address still drops;
  - a node started with that table refuses the start.
- **Mutants** of the changed lines (`scripts/mutants-diff.sh`, CI job `mutants`): each is caught
  or excluded with its reason in the pull request.
