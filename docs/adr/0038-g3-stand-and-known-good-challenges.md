# ADR-0038. G3's two-node stand, and known-good counterexamples as challenges

Status: PROPOSED; accepted by the owner's merge. Date: 2026-12-03. Serves goal G3 of the review
store's roadmap ("a source acts only on evidence"), its fourth obligation (`7df847d23d4a`): a stand
in sokol-lab where one source goes through observe, the shadow gate, ELIGIBLE, drop, injected false
positives, a reproduced challenge and back to observe, without a person.

## Context

ADR-0035 to ADR-0037 built the pieces, and each was checked apart:
- a mode per source;
- the shadow gate's verdicts as records in the node's store;
- a compiler from those records to the node's modes.

Two things were missing:
- **The challenge.** The compiler counts a challenge that a named challenger filed and a replayer
  reproduced (ADR-0037). Nothing filed one or replayed one.
- **The loop.** Nothing ran the pieces together against running nodes.

The gate also has a blind spot, and the stand had to show it. The gate judges a source by what its
blocks did. A block that dropped packets is useful, whoever sent them. A detector that signals a
client the operator knows is good passes the gate as long as that client keeps sending. Only
someone who knows the client can say the block was wrong, and a challenge is where they say it.

## Decision

- **`scripts/source-challenge.py file`** is the challenger's run.
  - It reads the node's audit chain: `monitor --verify` must pass, then `monitor --dump`.
  - It finds the `SIGNAL` records of source S whose target holds an address of one of its
    known-good networks (`source-challenge.py file --good`). A prefix target that covers a
    known-good client counts, however much else it covers: it blocks that client (review of #97,
    F1). A `SIGNAL` is a detection the node accepted. It is on the
    chain at once, while its block is still live, so the challenge need not wait for the block's
    outcome.
  - It cites at most `MAX_RECORDS` (16) of the records it has not cited before, each by its sequence
    number and exact text. They go in one `challenge` against the newest `shadow-verdict@1` version
    of S filed by the bridge's actor (`source-challenge.py file --verdicts-by`). The body also
    carries `source`, `statement` and `good`.
  - It files nothing when there is nothing new to cite.
- **`scripts/source-challenge.py replay`** is the replayer's run. Its actor must hold the store's
  `replayer` role, since the compiler counts no other replays. On each challenge of a named
  challenger (`source-challenge.py replay --challenger`, at most 8) that it has not replayed yet,
  it attests on the version the challenge targets (`on`). The verdict is one of:
  - `reproduces`: every cited record is on the replayer's own verified chain with the same text, is
    a `SIGNAL` of the challenged version's source, and its target holds an address of the
    replayer's own known-good networks (`source-challenge.py replay --good`);
  - `does_not_reproduce`: a cited record says otherwise;
  - `no_result`: a cited record is not in the chain's active file;
  - `does_not_apply`: the challenge does not read as one of these (from 1 to 16 records, each a
    sequence number and a text).

  It attests on at most `MAX_REPLAYS` (64) challenges per run; the next run takes the rest.
- **Two sets of known-good networks.** The challenger and the replayer each hold their own, at most
  16 networks each. A challenge reproduces only when the target is in the replayer's set. A
  challenger cannot return a source to observe on an address that the replayer, the operator's
  actor, does not know is good.
- **Runs take turns.** Each command holds its own lock in the store's directory, as the bridge and
  the compiler do.
- **The stand, `scripts/g3-stand.sh`**, runs in sokol-lab and in CI (the `demo` part, after the
  demo) and takes about two minutes. It is all one machine:
  - **Nodes:** a sensor node and a core node, each in its own network namespace. The sensor's
    detector is the script itself, signalling as `stand-ids`.
  - **Others:** an attacker namespace and a client namespace whose addresses are known-good
    (`10.251.0.40/29`), on one bridge.
  - **No route out:** no route leaves any namespace, IPv4 or IPv6, and the bridge has no address of
    the host.
  - **Beside the sensor:** its Warrant 3 store, the bridge (ADR-0036), the compiler (ADR-0037), and
    a challenger and a replayer with their own keys.
  - **The steps, in order:**
    - observe;
    - an ELIGIBLE verdict;
    - the brake (60 s, the compiler's least);
    - drop, with the claim reaching the core;
    - false positives on two good clients, which the gate still counts ELIGIBLE;
    - a challenge, its replay, and observe again, at once on the live block;
    - the brake again;
    - both audit chains verified.
- **A G3 node starts with `--source-mode-default observe`.** The compiler lists only the sources it
  has a verdict on. A source with no verdict takes the node's default, and that default is `drop`
  unless set (ADR-0035). The stand's first run found this: its source dropped before any verdict.
  A source starts in observe only on a node that sets the default to observe.

## Limits

- **Known-good is a list.** The replayer knows what the operator put in its known-good networks. A
  good client the operator did not list cannot be defended by a challenge.
- **The active file only.** `monitor --dump` reads the chain's active file, so a cited record that
  rotated away has no result.
- **One machine.** The stand's nodes are namespaces in one kernel with generic XDP, not two
  machines. Native XDP on a real interface is the smoke's (`scripts/xdp-smoke.sh`).
- **Claims already on the mesh.** The stand shows ADR-0037's limit without changing it: the core
  keeps its claim on the second client until the claim ends, six seconds in the stand. The released
  branch `31906713e6c5` (retract claims on a switch to observe) waits for a peer that holds a
  target for longer than the operator accepts. The stand measures the time-to-live only, so the
  branch stays released.
- **Flapping.** The stand shows no source flapping between regretted and ELIGIBLE versions within a
  brake, so the released branch `dc988d694a68` stays released.
- **Scheduling.** No timer unit ships. The stand runs the bridge, the challenger, the replayer and
  the compiler in turn, and a deployment needs its own timer.

## Verification

- **`scripts/test_source_challenge.py`** (8 tests) uses a real Warrant 3 store and a stand-in
  monitor; the compiler of ADR-0037 reads the store:
  - test_a_challenger_cites_the_sources_signals_on_known_good_addresses_against_its_newest_verdict;
  - test_a_challenge_cites_at_most_its_bound_and_the_next_run_cites_the_rest;
  - test_a_replayer_attests_reproduces_only_when_every_cited_record_holds_on_its_chain;
  - test_the_compiler_returns_the_source_to_observe_on_the_reproduced_challenge;
  - test_a_chain_that_does_not_verify_or_a_signer_without_its_role_files_nothing;
  - test_good_networks_and_challengers_are_bounded_and_must_read;
  - test_a_replay_run_attests_on_at_most_its_bound_and_the_next_run_on_the_rest;
  - from the review of #97 (Codex, F1 `1caf13af189c`):
    test_a_prefix_signal_covering_a_known_good_host_is_challenged_and_reproduced. A prefix signal
    covering one known-good host was neither filed nor reproduced, since the target had to lie
    inside a known-good network. The test failed on its assertion before the fix.

  The first six were written before the code and failed on their assertions against a stub. Each
  rule was then broken by hand to see a test fail (26 changes). Five survived at first, and each
  got its case:
  - a record of another kind that carries a `Target`;
  - a cited text that differs only in its reason;
  - the bound on known-good networks, whose test had no chain to read;
  - a challenge citing no records, or too many;
  - the bound on replays per run, which got the seventh test.
- **The stand** (`scripts/g3-stand.sh`, 34 checks) passed in sokol-lab. Its checks include:
  - no route out;
  - observe passes the attackers and keeps their claims off the mesh;
  - the verdict is ELIGIBLE, the source stays in observe inside the brake and drops after it, with
    `SOURCE_MODE` records naming the compiler's cause;
  - the core drops an attacker it never saw;
  - a false positive drops a good client at both nodes, and the gate stays ELIGIBLE;
  - one challenge cites both false positives and the replayer reproduces it;
  - observe returns at once on the live block, and a new signal stays off the mesh;
  - an ELIGIBLE verdict after the challenge does not drop before a new brake;
  - both audit chains verify.
