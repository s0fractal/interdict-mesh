# Can a candidate be built again outside CI? (2026-12-16)

[Issue #61](https://github.com/s0fractal/interdict-mesh/issues/61): the same commit and the same pinned toolchain gave other bytes in CI
than on the lab VM. Commit `2612f8e`, aarch64, Ubuntu 24.04 on both sides. Every expectation was written before its run:
[PLAN.md](PLAN.md).

**Answer: yes, byte for byte, once two things are the same: the builder's paths and the order of CI's steps.** The order
was the finding: **every candidate so far was packed from the programs the test step left behind**, not from the product's own.

| Program | CI's candidate | A: plain build | B: CI's paths | C: B, then the tests built | D1: trimmed paths, VM's home | D2: trimmed, CI's home |
|---|---|---|---|---|---|---|
| `orchestrator` | `1c88b54b` | `449d440c` | `4f5c3ae4` | `1c88b54b` | `47e18caf` | `47e18caf` |
| `monitor` | `810eb746` | `41394c20` | `792eccac` | `810eb746` | `bd4db07c` | `bd4db07c` |
| `interdict-ctl` | `6571f3b5` | `42b1cf22` | `0313891f` | `6571f3b5` | `33c83e8a` | `33c83e8a` |
| `interdict-suricata` | `60242680` | `6cfba6ce` | `3013e465` | `60242680` | `704cc8e5` | `704cc8e5` |
| `interdict-crowdsec` | `a406034a` | `dec823c3` | `dbea8ac3` | `a406034a` | `5bedf6ae` | `5bedf6ae` |
| `interdict-fastnetmon-notify` | `66073f6d` | `1c0c2a32` | `079c6abf` | `66073f6d` | `40388253` | `40388253` |
| `trident_trap` | `95b0bbda` | `2eb43e11` | `2be66916` | `95b0bbda` | `1a2f840e` | `1a2f840e` |

- **A and B refuted the first guess** (paths alone). The kernel object was CI's in both; the seven programs were not, and CI's
  node was 1 MB larger.
- **C is CI's candidate in all seven.** `cargo test --release` builds the programs for the integration tests with the
  dev-dependencies' features on (`tokio/test-util`, `tower/util`) and writes them over `target/release`. CI packed after
  that step. The node of `2612f8e` and that of RC-1 (`ee16318`) hold the text of tokio's test clock; B's does not.
- **The way back is one command:** `cargo build --release --locked` after the tests gives A's bytes again.
- **D: with `trim-paths = "all"` in the release profile** two builds from nothing at two homes are equal in all seven, and no
  `/home` path is left in any.

## What it means

- Nothing in the node calls the test clock, and the candidates' measurements were made on the candidates' own bytes. No
  defect is known to come from it. But the tested product and the described one were not the same program.
- `scripts/candidate.py` now builds the product's programs itself before it packs.
- `scripts/reproduce-candidate.sh` repeats a candidate's build at CI's paths and compares. On the archive of `2612f8e` it says,
  as it must, that all seven differ.
- `trim-paths` is not adopted here: the workspace manifest is pinned and needs the owner's signature. With it anyone's
  plain build would do, with no mount namespace.

## What it does not establish

- x86_64: not tried. Other distributions or C toolchains: not tried.
- That CI's machine was honest about anything but these programs' bytes: the toolchain itself came from the same
  place on both sides.

Scripts: [run-ab.sh](run-ab.sh), [run-c.sh](run-c.sh), [run-d.sh](run-d.sh); checksums beside them. They name the lab VM's paths.
