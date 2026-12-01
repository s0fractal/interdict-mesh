# interdict-mesh: roadmap

The roadmap is a set of records in the review store (`.warrant/records.jsonl`), not this file. Since 2026-12-01 its
goals are `goal@1` records and the work they need is `obligation@2` records, as in warrant and minds:

```shell
warrant roadmap view         # the goals and their obligations, with each one's state and reliance
```

`reconcile` (where the plan and the merged work parted: the items a sweep decides) is not in the warrant-graph
3.0.0a10 that CI pins; it comes with warrant pull request 663. Until a release carries it, a sweep runs it from a
warrant checkout of that change, `PYTHONPATH=<checkout> python3 -m warrant.roadmap reconcile`, and this repository
pins that release once it is published.

The rules come from the schema records and the roles in `.warrant/v3.json`:
- A pull request names the obligation it serves (the serves list of `warrant.review open`).
- An obligation is closed with evidence, and a `roadmap/acceptor` other than its closer accepts the closure.
- Part of the plan is dropped by `release`, with its reason and the condition for taking it up again, and a second
  actor accepts the release.
- What was put off is taken up again by `revise`.

A sweep (at least weekly and after a batch of merges) decides every item and files the decisions as
records in one pull request.

The narrative roadmap this file held until then, with the status of packages P0–P4, is at
`git show 8c069b2f36aa:ROADMAP.md` (`docs/RETIRED.md`, records of 2026-12-01).

## Release and responsibility

Merge, green CI and an artifact do not make an accepted release. Acceptance needs:
- the exact SHA;
- a fresh review;
- failure and recovery evidence;
- a support profile;
- a responsible operator;
- a tested rollback.

Native and generic XDP, ARM and x86, and each kernel qualify separately. The owner (`s0fractal`) is responsible for
releases and incidents. ADR-0031 sets SLO/RPO/RTO, false-positive harm, the RC admission rule and the support
horizon. The owner keeps three things: the first pilot's operator, the evidence and data policy, and accepting any
new power.
