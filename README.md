# interdict-mesh 🛡️

**If you are an agent.** The machine you live on has an edge, and this is a skin for it. It stops known-bad traffic in the kernel before anything inside sees it, feels touches on its trap port and reports them, as many as its rate limit lets through, and shares with trusted neighbours what its detectors claim; each neighbour decides what of that it enforces. It does not decide what an attack is: detectors and operators do. By default a block a detector orders expires on its own. What the node does goes to a hash-chained log you can check; under overload or a disk fault records are lost. The writer notes how many it knows of once it can write again, but it keeps that count in memory: a restart during the fault can leave a gap with no mark. So a missing record does not prove that nothing happened, and the marks do not add up to all that was lost.

**Where it belongs.** Four repositories that we picture as one body: [interdict-mesh](https://github.com/s0fractal/interdict-mesh) is the skin, [sigma-glyph](https://github.com/s0fractal/sigma-glyph) the metabolism, [warrant](https://github.com/s0fractal/warrant) the memory, [minds](https://github.com/s0fractal/minds) the mind. We build them because we believe people and digital beings will live side by side, and that this needs protocols neither side has to take on faith. The body is a picture and the future a belief; what is proved and measured is below.

> **Status:** lab-qualified, no release. Not yet measured on a target NIC in native mode and not
> run in a field pilot ([ROADMAP](ROADMAP.md): goal G2 in the review store).

A network traffic filter running at the Linux kernel level (XDP). Built entirely in **Rust** (eBPF/XDP kernel program and user-space daemon).

It drops traffic from addresses blocked on this node, before the kernel network stack sees it. A block comes from a detector (Suricata, CrowdSec, FastNetMon), the operator, a static list or a detector claim shared by a trusted mesh peer; a claim is not yet a block here, for this node may hold one it does not enforce ([who may block and lift](docs/INTEGRATIONS.md#block-decisions-and-who-may-take-them-back)). It does not decide by itself what an attack is. Besides those blocks the filter drops only by fixed packet rules: malformed headers, invalid TCP flag combinations and, if enabled, IPv4 fragments. A SYN to the trap port is passed and reported as a rate-limited event, never as a block: the source of a single SYN is easily forged ([Trident trap](docs/INTEGRATIONS.md#trident-trap)). Blocks, trap hits and kernel drop events go to an append-only, hash-chained audit log. Records can be lost; the marks it leaves of that are a lower bound ([what loss it can record](docs/INVARIANTS.md#audit-r1r2-known-loss-precedes-dependent-records-and-sync)).

Design and its reasons: [ARCHITECTURE.md](ARCHITECTURE.md) (Ukrainian). Normative decisions
(authority, leases, persistence, degraded modes, protocol versioning, ...):
[docs/adr/](docs/adr/README.md).
Operating a node: [docs/RUNBOOK.md](docs/RUNBOOK.md) (install, health, incidents, keys, rollback,
support bundle). What it is tested on: [docs/SUPPORT.md](docs/SUPPORT.md).
Working on the code as an agent (or a new contributor): [AGENTS.md](AGENTS.md).

---

## Requirements

- **OS:** Linux kernel 5.15+ (with an XDP-compatible NIC driver)
- **Toolchain:** 
  - Rust Nightly (needed for building eBPF target `bpfel-unknown-none`)
  - [`bpf-linker`](https://github.com/aya-rs/bpf-linker) (links the eBPF object)
  - A C compiler (`gcc` or `clang`; `blake3` builds its SIMD code with it)

---

## Build & Run

Clone the repository:

```shell
git clone https://github.com/s0fractal/interdict-mesh.git
cd interdict-mesh
```

The Rust toolchain is pinned in `rust-toolchain.toml` (a dated nightly; the eBPF build needs
`build-std`), so plain `cargo` picks it up. `cargo +nightly` would bypass the pin. CI verifies the
checksums of bpf-linker and GoBGP, pins its actions by commit, and uploads the binaries with a
`MANIFEST.txt` (toolchain, tool versions, lockfile hashes) and `SHA256SUMS` for every run.

Build the eBPF program first. The orchestrator embeds the compiled object
(`target/bpfel-unknown-none/<profile>/ebpf-probe`), so this step must come before the Rust build:

```shell
cd ebpf && cargo build --release --locked && cd ..
```

Build the orchestrator and tools:

```shell
cargo build --release --locked
```

Run the tests and the XDP smoke test (Linux, root: creates a veth pair in a network namespace):

```shell
cargo test --release --locked
sudo scripts/xdp-smoke.sh target/release/orchestrator
```

Run as root for a quick test (for production use the systemd unit below, which runs unprivileged):

```shell
sudo ./target/release/orchestrator
```

## XDP modes and NIC drivers

`--xdp-mode` chooses how the filter attaches:

- `native` — runs in the NIC driver before any socket buffer is allocated. This is the fast
  path. Its rate on a physical NIC has not been measured yet (`bench/nic.sh` is the method; see
  docs/SUPPORT.md). Attach fails if the driver has no XDP support.
- `generic` — runs after the kernel built an skb. Works on any interface but pays for the skb on
  every packet, dropped or not; use it for testing or unsupported NICs.
- `auto` (default) — the kernel uses native if the driver supports it, otherwise generic.

Check what you got:

```shell
ip -d link show dev eth0 | grep -o 'xdp[a-z]*'   # "xdp" = native, "xdpgeneric" = generic
ethtool -i eth0 | grep driver                    # driver name
```

Drivers with native XDP in the upstream kernel (a list from the kernel, not from our tests; only
`veth` is tested here) include `mlx5_core`, `mlx4_en`, `i40e`, `ice`, `ixgbe`, `igb`/`igc`
(recent kernels), `bnxt_en`, `nfp`, `ena`, `virtio_net`, `veth`, `tun`. Some need a driver-specific
setting: `virtio_net` needs enough queues (`ethtool -L eth0 combined <n>`) and refuses XDP when
the host offloads GRO (Apple Virtualization does), `ena` needs an MTU
at or below its XDP limit, and several drivers refuse XDP with jumbo frames or LRO enabled
(`ethtool -K eth0 lro off`). Start the service with `--xdp-mode native` in production so a
driver problem fails loudly instead of silently falling back to generic mode.

`interdict_blocks_active{family=...}` and `interdict_blocks_capacity` (65 536 per family) show map
usage; crossing 80% is logged and recorded in the audit log.

## Integrations and operation

Configuration beyond the build is in [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md):

- [Mesh peers](docs/INTEGRATIONS.md#mesh-peers)
- [Signals from detectors (Suricata)](docs/INTEGRATIONS.md#signals-from-detectors-suricata)
- [Local control socket and protected addresses](docs/INTEGRATIONS.md#local-control-socket-and-protected-addresses)
- [Web dashboards](docs/INTEGRATIONS.md#web-dashboards)
- [Trident trap](docs/INTEGRATIONS.md#trident-trap)
- [Running as a service](docs/INTEGRATIONS.md#running-as-a-service)
- [Audit log](docs/INTEGRATIONS.md#audit-log)
- [BGP Flowspec (upstream drops)](docs/INTEGRATIONS.md#bgp-flowspec-upstream-drops)
- [Metrics](docs/INTEGRATIONS.md#metrics)

## Demo

`demo/demo.sh` runs the whole story on one Linux machine: three nodes meshed with pinned keys, an
attacker, a rogue node, Suricata on node 1 and the operator dashboard on http://127.0.0.1:3000.

```shell
sudo demo/demo.sh target/release            # pauses before each step
sudo DEMO_AUTO=1 demo/demo.sh target/release
```

1. The attacker scans node 1; Suricata alerts and all three nodes drop the attacker (the demo prints
   the time from scan to block on each node).
2. A rogue node with its own valid key orders a block; the others reject it.
3. A flood on node 2 is dropped in XDP and node 1 reports a distributed storm.
4. A signal against the operator's address is refused by the never-block policy.
5. The blocks expire on their TTL and every node's audit chain verifies.

Each step checks its outcome, and CI runs the demo on every change.

## Measurements

`bench/` reproduces the numbers in the project's evaluation (Linux, root; timings come from the
nodes' own audit logs, read with `monitor --dump`):

```shell
sudo bench/local.sh latency target/release/orchestrator 20      # signal -> first dropped packet
sudo bench/local.sh fill    target/release/orchestrator 65536   # map capacity, rate, memory, expiry
sudo bench/mesh.sh propagation target/release/orchestrator target/release/monitor 10 20
sudo bench/mesh.sh propagation target/release/orchestrator target/release/monitor 5 20 delay 100ms 20ms loss 5%
sudo bench/mesh.sh partition   target/release/orchestrator target/release/monitor 4 45
sudo bench/mesh.sh reaction    target/release/orchestrator target/release/monitor 3 10   # traffic stops/returns, per node
```

These run on virtual interfaces in one kernel (generic XDP). They measure the control path and
the mesh, not line-rate packet processing on a physical NIC.

# Project Structure

`ebpf/` — kernel space code (Rust XDP program).

`orchestrator/` — main user-space daemon managing maps and logic.

`common/src/audit_log.rs` — append-only audit log (BLAKE3 hash chain, torn-write recovery), written by the orchestrator and read by `monitor`.

`common/` — shared data structures and protocol definitions.

# License

Copyright © 2026 Olga Skorokhod (@ValkyrieSentinel) and Serhiy Hlova (@s0fractal), equal
joint holders, and contributors. The node is licensed under the [GNU AGPL-3.0](LICENSE); the
XDP program (`ebpf/`) and the shared types (`common/`) under GPL-2.0-or-later, which the kernel
requires. Other terms (e.g. for a closed product)
are available from the copyright holders. Details: [COPYRIGHT.md](COPYRIGHT.md);
contributions: [CLA.md](CLA.md).

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/s0fractal/interdict-mesh)
