# Issue #61: is the candidate's build reproducible outside CI? Written 2026-12-16 05:35, before any build
Seen in the CI archive of 2612f8e: the binaries hold /home/runner/.cargo/registry/… and /home/runner/.rustup/… paths.
Guess: the builder's home (and the checkout's path) is the whole difference between CI and the lab VM.
Runs, VM, same commit, same pinned toolchain, SOKOL_BUILD_ID unset:
  A  as usual (~ = /home/s0fractal.guest)                       expected: every binary differs from CI's
  B  in a mount namespace, the same files seen under /home/runner, checkout at CI's path
                                                                expected: all seven binaries and ebpf-probe.o equal CI's
If B differs, the first differing section is named and the guess is incomplete. Only if B is equal is a fix by
path remapping (or the documented mirror of the paths) the right one.

# Outcome of A and B, and the second guess, 2026-12-16 07:45, before run C
ebpf-probe is CI's byte for byte in A and B. The seven programs differ from CI's in both: the guess about paths is not enough.
The crates' metadata hash differs too (monitor.4e42… against monitor.17e3…), and CI's node is 1 MB larger.
Second guess: CI packs target/release after `cargo test --release --locked`, which builds the programs again for the
integration tests with the dev-dependencies' features (tokio/test-util, tower/util), over the ones `cargo build` made.
  C  as B, then `cargo test --release --locked --no-run`   expected: all seven equal CI's
  Also expected: CI's node holds tokio's test-util text ("time is not frozen" or alike), B's does not.

# Outcome of C, and run D, 2026-12-16
C: all seven equal CI's, as expected. `cargo build` once more over C gives A's bytes again. RC-1's node holds the test clock too.
  D  `trim-paths = "all"` in the release profile; a build from nothing at the VM's home (D1), then one from nothing at
     /home/runner, its tests, and `cargo build` again (D2)   expected: D1 = D2 for all seven, no /home path inside

# Outcome of D
A first D failed: the script had removed the kernel object the node embeds, so the node did not build. With the object built
first: D1 = D2 for all seven, and no /home path in any.
