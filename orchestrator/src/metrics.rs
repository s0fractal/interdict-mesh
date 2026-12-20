//! Prometheus text exposition of the node's counters (served on `--metrics-bind`).
use std::fmt::Write;
use std::time::{Duration, Instant};

use common::{drop_reason, DROP_REASON_SLOTS};

/// What removed blocks did while in force (from the XDP hit counters).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OutcomeStats {
    /// Blocks that dropped at least one packet.
    pub effective: u64,
    /// Blocks that dropped nothing: nothing came, or the decision was not needed.
    pub idle: u64,
    /// Blocks whose counter could not be read.
    pub unknown: u64,
    /// Packets dropped by removed blocks.
    pub hits: u64,
    /// Outcomes lost before they were collected.
    pub dropped: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub sampled_at: Option<Instant>,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dropped_packets: u64,
    pub drops_by_reason: [u64; DROP_REASON_SLOTS],
    /// Observe mode: packets that would have been dropped, by reason.
    pub observed_by_reason: [u64; DROP_REASON_SLOTS],
    pub observe_only: bool,
    pub events_suppressed: u64,
    pub events_lost: u64,
    pub events_malformed: u64,
    /// Reads of the STATS map that failed; the XDP counters keep their last good values.
    pub xdp_stats_read_failures: u64,
    pub blocks_active_v4: usize,
    pub blocks_active_v6: usize,
    pub blocks_capacity: usize,
    pub blocks_pending: usize,
    pub event_ids_remembered: usize,
    pub event_ids_evicted: u64,
    /// Detector retractions by result (ADR-0019), in `block_table::RETRACTION_RESULTS` order.
    pub detector_retractions: [u64; crate::block_table::RETRACTION_RESULTS.len()],
    /// A peer's retractions with no room for their record, in
    /// `block_table::PEER_RETRACTION_OVERFLOW` order.
    pub peer_retraction_overflow: [u64; crate::block_table::PEER_RETRACTION_OVERFLOW.len()],
    /// Retained retraction records partitioned by whether this node participates (`own` vs `peer`).
    pub retraction_records_own: usize,
    /// Own retractions refused for want of a record below `OWN_RESERVE` own records: none expected.
    pub retractions_refused_below_reserve: u64,
    pub retraction_records_peer: usize,
    /// Retained claim lease records (`lease_ends`).
    pub lease_records: usize,
    /// Targets queued in the settle pacer waiting to be reconciled across subsequent ticks.
    pub settle_backlog: usize,
    /// Block decisions by source and result, `other` last (`detections::rows`).
    pub detections: Vec<(String, [u64; crate::detections::RESULTS.len()])>,
    /// Peer claims by issuer and result, `other` last (`detections::peer_rows`).
    pub peer_claims: Vec<(String, [u64; crate::detections::PEER_RESULTS.len()])>,
    pub strikes_remembered: usize,
    pub strikes_evicted: u64,
    pub claims_waiting: usize,
    pub p2p_peers: usize,
    pub p2p_expected: usize,
    pub mesh_worker: u8,
    pub kernel_worker: u8,
    pub audit_queue_overflow: u64,
    pub defense_strict: bool,
    pub audit_healthy: bool,
    pub state_healthy: bool,
    pub state_pending_secs: f64,
    /// Last and longest since start, in seconds.
    pub state_copy_secs: (f64, f64),
    pub state_write_secs: (f64, f64),
    pub state_restore_ok: bool,
    pub protected_refresh_ok: bool,
    pub blocks_pending_oldest_secs: f64,
    pub mesh_handshakes_refused: u64,
    pub mesh_handshake_timeouts: u64,
    pub mesh_wrong_address: u64,
    pub mesh_frames_delayed: u64,
    pub mesh_sync_requests_throttled: u64,
    pub mesh_digest_mismatches: u64,
    pub mesh_digest_matches: u64,
    pub mesh_snapshots_sent: u64,
    pub audit_witnesses_recorded: u64,
    pub audit_witnesses_refused: u64,
    pub audit_anchors_written: u64,
    pub audit_anchor_failures: u64,
    pub mesh_dropped_urgent: u64,
    /// Envelopes refused, in `p2p::EnvelopeError::LABELS` order.
    pub mesh_rejected: [u64; crate::p2p::EnvelopeError::LABELS.len()],
    pub clock_steps: u64,
    pub clock_last_step_ms: i64,
    pub mesh_dropped_bulk: u64,
    pub ipc_lines_delayed: u64,
    pub tick_secs: f64,
    pub xdp_native: bool,
    pub outcomes: OutcomeStats,
    pub tick_max_secs: f64,
    /// The longest tick's time by part.
    pub tick_max_parts: TickParts,
    pub audit_write_errors: u64,
    pub audit_lost: u64,
    pub audit_sync_age_ms: u64,
    pub flowspec_announced: usize,
    pub flowspec_discard_rules: usize,
    pub flowspec_enabled: bool,
    pub flowspec_readback_ok: bool,
    pub flowspec_round_converged: bool,
    pub flowspec_round_progress: Option<bool>,
    pub flowspec_read_started: Option<Instant>,
    pub external_attacks: usize,
    pub cluster_status: u8,
    pub cluster_nodes: usize,
    pub cluster_attacked: usize,
    pub cluster_storm_engaged: bool,
    pub shadow_load_enabled: bool,
    pub load_regime: u8,
    pub shadow_telemetry_interval_ms: u64,
    pub shadow_load_transitions: u64,
    pub shadow_load_rollbacks: u64,
    pub shadow_load_peak_rss_kb: u64,
}

/// Fixed worker inventory: unknown before admission, running after resource acquisition,
/// failed after a terminal error, stopped after an orderly exit.
#[derive(Clone, Default)]
pub struct WorkerHealth(std::sync::Arc<std::sync::atomic::AtomicU8>);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum WorkerState {
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the default 0 of WorkerHealth's atomic; only tests set it explicitly"
        )
    )]
    Unknown = 0,
    Running = 1,
    Failed = 2,
    Stopped = 3,
}

impl WorkerHealth {
    pub fn set(&self, state: WorkerState) {
        self.0
            .store(state as u8, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn get(&self) -> u8 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

pub fn status_at(s: &Snapshot, now: Instant) -> serde_json::Value {
    let age = s.sampled_at.and_then(|at| now.checked_duration_since(at));
    let freshness = match age {
        Some(age) if age <= std::time::Duration::from_secs(5) => "FRESH",
        Some(_) => "STALE",
        None => "UNKNOWN",
    };
    let worker = |state| match state {
        1 => "RUNNING",
        2 => "FAILED",
        3 => "STOPPED",
        _ => "UNKNOWN",
    };
    serde_json::json!({
        "profile": "sokol.node-status.v1", "authority": "READ_ONLY_OBSERVATION_NOT_ADMISSION",
        "build": env!("SOKOL_BUILD_ID"), "freshness": freshness,
        "age_ms": age.map(|age| age.as_millis().min(u64::MAX as u128) as u64),
        "configured": {"expected_mesh_peers": s.p2p_expected, "flowspec": s.flowspec_enabled,
                       "enforcement": if s.observe_only { "OBSERVE" } else { "DROP" }},
        "desired": {"pending_kernel_updates": s.blocks_pending},
        "applied": {"kernel_blocks_v4": s.blocks_active_v4, "kernel_blocks_v6": s.blocks_active_v6},
        "observed": {"connected_peers": s.p2p_peers, "audit_healthy": s.audit_healthy,
                     "state_healthy": s.state_healthy, "restore_ok": s.state_restore_ok,
                     "protected_refresh_ok": s.protected_refresh_ok},
        "workers": {"mesh_listener": worker(s.mesh_worker), "kernel_events": worker(s.kernel_worker)},
        "shadow_load": {
            "enabled": s.shadow_load_enabled,
            "regime": s.load_regime,
            "proposed_telemetry_interval_ms": s.shadow_telemetry_interval_ms,
            "peak_rss_kb": s.shadow_load_peak_rss_kb,
        },
        "limits": ["All values belong to the stated snapshot age; stale values are not current facts.",
                   "Counts and worker states do not establish hardware qualification or router enforcement."]
    })
}

/// This process's resident set in kB (`VmRSS` of `/proc/self/status`), 0 when it cannot be read:
/// what the load observer's samples carry, so its peak and the T5 memory stop see the live node.
pub fn resident_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| vm_rss_kb(&status))
        .unwrap_or(0)
}

fn vm_rss_kb(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {} {}", name, help);
    let _ = writeln!(out, "# TYPE {} {}", name, kind);
}

/// The parts of a maintenance tick, in `TickPart` order.
pub const TICK_PARTS: [&str; 8] = [
    "lock", "table", "kernel", "gauges", "events", "state", "digest", "rest",
];

#[derive(Clone, Copy)]
pub enum TickPart {
    Lock,
    Table,
    Kernel,
    Gauges,
    Events,
    State,
    Digest,
    Rest,
}

/// Seconds of one tick by part.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TickParts(pub [f64; TICK_PARTS.len()]);

impl TickParts {
    fn of(&mut self, part: TickPart) -> &mut f64 {
        let [lock, table, kernel, gauges, events, state, digest, rest] = &mut self.0;
        match part {
            TickPart::Lock => lock,
            TickPart::Table => table,
            TickPart::Kernel => kernel,
            TickPart::Gauges => gauges,
            TickPart::Events => events,
            TickPart::State => state,
            TickPart::Digest => digest,
            TickPart::Rest => rest,
        }
    }
}

/// Splits a running tick into its parts: each lap gives the time since the last one to a part.
pub struct TickLaps {
    last: std::time::Instant,
    pub parts: TickParts,
}

impl TickLaps {
    pub fn new(started: std::time::Instant) -> Self {
        Self {
            last: started,
            parts: TickParts::default(),
        }
    }

    pub fn to(&mut self, part: TickPart, now: std::time::Instant) {
        *self.parts.of(part) += now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
    }

    /// Gives `time` of the part `from` to the part `to`, at most all of it.
    pub fn shift(&mut self, from: TickPart, to: TickPart, time: Duration) {
        let moved = time.as_secs_f64().min(*self.parts.of(from));
        *self.parts.of(from) -= moved;
        *self.parts.of(to) += moved;
    }
}

/// Sample the worker at request time, independently of the main loop's last tick.
/// The XDP program's counters summed over CPUs, from the last read of the STATS map that
/// succeeded. A failed read is unknown, not zero: it keeps these sums and is counted.
#[derive(Clone, Debug, Default)]
pub struct XdpTotals {
    read_failures: u64,
    rx_packets: u64,
    rx_bytes: u64,
    dropped_packets: u64,
    events_suppressed: u64,
    events_lost: u64,
    drops_by_reason: [u64; DROP_REASON_SLOTS],
    observed_by_reason: [u64; DROP_REASON_SLOTS],
}

impl XdpTotals {
    /// Sums one read of the per-CPU values; `None` is a read that failed.
    pub fn read<'a>(&mut self, per_cpu: Option<impl IntoIterator<Item = &'a common::PacketStats>>) {
        let Some(per_cpu) = per_cpu else {
            self.read_failures = self.read_failures.saturating_add(1);
            return;
        };
        let mut sums = XdpTotals {
            read_failures: self.read_failures,
            ..XdpTotals::default()
        };
        for cpu in per_cpu {
            sums.rx_packets += cpu.rx_packets;
            sums.rx_bytes += cpu.rx_bytes;
            sums.dropped_packets += cpu.dropped_packets;
            sums.events_suppressed += cpu.events_suppressed;
            sums.events_lost += cpu.events_lost;
            for (sum, n) in sums
                .observed_by_reason
                .iter_mut()
                .zip(cpu.observed_by_reason)
            {
                *sum += n;
            }
            for (sum, n) in sums.drops_by_reason.iter_mut().zip(cpu.drops_by_reason) {
                *sum += n;
            }
        }
        *self = sums;
    }

    pub fn fill(&self, s: &mut Snapshot) {
        s.rx_packets = self.rx_packets;
        s.rx_bytes = self.rx_bytes;
        s.dropped_packets = self.dropped_packets;
        s.events_suppressed = self.events_suppressed;
        s.events_lost = self.events_lost;
        s.drops_by_reason = self.drops_by_reason;
        s.observed_by_reason = self.observed_by_reason;
        s.xdp_stats_read_failures = self.read_failures;
    }
}

pub fn render_with_flowspec(s: &Snapshot, readback: &crate::flowspec::Readback) -> String {
    let view = readback.snapshot();
    let mut snapshot = s.clone();
    snapshot.flowspec_announced = view.count;
    snapshot.flowspec_discard_rules = view.discard_count;
    snapshot.flowspec_enabled = view.enabled;
    snapshot.flowspec_readback_ok = view.ok;
    snapshot.flowspec_round_converged = view.converged;
    snapshot.flowspec_round_progress = view.progress;
    snapshot.flowspec_read_started = view.started;
    render(&snapshot)
}

pub fn render(s: &Snapshot) -> String {
    render_at(s, Instant::now())
}

fn render_at(s: &Snapshot, now: Instant) -> String {
    let mut out = String::new();
    family(
        &mut out,
        "interdict_build_info",
        "gauge",
        "Always 1; the labels name the running build (version and source commit).",
    );
    let _ = writeln!(
        out,
        "interdict_build_info{{version=\"{}\",build=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        env!("SOKOL_BUILD_ID")
    );

    family(
        &mut out,
        "interdict_xdp_observed_packets_total",
        "counter",
        "Observe mode (--enforce observe): packets XDP would have dropped and passed, by reason.",
    );
    for (code, count) in s.observed_by_reason.iter().enumerate() {
        if let Some(reason) = drop_reason::name(code as u16) {
            let _ = writeln!(
                out,
                "interdict_xdp_observed_packets_total{{reason=\"{}\"}} {}",
                reason, count
            );
        }
    }
    family(
        &mut out,
        "interdict_enforce_mode",
        "gauge",
        "1 for how decisions act: drop (enforced) or observe (recorded and counted, nothing dropped).",
    );
    let _ = writeln!(
        out,
        "interdict_enforce_mode{{mode=\"{}\"}} 1",
        if s.observe_only { "observe" } else { "drop" }
    );

    family(
        &mut out,
        "interdict_xdp_mode",
        "gauge",
        "1 for the mode the XDP program runs in: native (driver) or generic (slower fallback).",
    );
    let _ = writeln!(
        out,
        "interdict_xdp_mode{{mode=\"{}\"}} 1",
        if s.xdp_native { "native" } else { "generic" }
    );
    family(
        &mut out,
        "interdict_xdp_rx_packets_total",
        "counter",
        "Packets seen by the XDP program.",
    );
    let _ = writeln!(out, "interdict_xdp_rx_packets_total {}", s.rx_packets);
    family(
        &mut out,
        "interdict_xdp_rx_bytes_total",
        "counter",
        "Bytes seen by the XDP program.",
    );
    let _ = writeln!(out, "interdict_xdp_rx_bytes_total {}", s.rx_bytes);
    family(
        &mut out,
        "interdict_xdp_stats_read_failures_total",
        "counter",
        "Reads of the XDP STATS map that failed; the XDP counters keep their last good values.",
    );
    let _ = writeln!(
        out,
        "interdict_xdp_stats_read_failures_total {}",
        s.xdp_stats_read_failures
    );

    family(
        &mut out,
        "interdict_xdp_dropped_packets_total",
        "counter",
        "Packets dropped in XDP, by reason.",
    );
    for (code, count) in s.drops_by_reason.iter().enumerate() {
        if let Some(reason) = drop_reason::name(code as u16) {
            let _ = writeln!(
                out,
                "interdict_xdp_dropped_packets_total{{reason=\"{}\"}} {}",
                reason, count
            );
        }
    }

    family(
        &mut out,
        "interdict_xdp_events_suppressed_total",
        "counter",
        "Kernel events withheld by the per-CPU rate limit.",
    );
    let _ = writeln!(
        out,
        "interdict_xdp_events_suppressed_total {}",
        s.events_suppressed
    );
    family(
        &mut out,
        "interdict_xdp_events_lost_total",
        "counter",
        "Kernel events within the rate limit that found the ring buffer full (the reader was behind).",
    );
    let _ = writeln!(out, "interdict_xdp_events_lost_total {}", s.events_lost);
    family(
        &mut out,
        "interdict_xdp_events_malformed_total",
        "counter",
        "Ring-buffer records of the wrong size, refused: the XDP program and this build disagree on the event layout.",
    );
    let _ = writeln!(
        out,
        "interdict_xdp_events_malformed_total {}",
        s.events_malformed
    );
    family(
        &mut out,
        "interdict_blocks_active",
        "gauge",
        "Addresses currently blocked (static and dynamic), per blocklist map.",
    );
    let _ = writeln!(
        out,
        "interdict_blocks_active{{family=\"ipv4\"}} {}",
        s.blocks_active_v4
    );
    let _ = writeln!(
        out,
        "interdict_blocks_active{{family=\"ipv6\"}} {}",
        s.blocks_active_v6
    );
    family(
        &mut out,
        "interdict_blocks_capacity",
        "gauge",
        "Entries each blocklist map can hold.",
    );
    let _ = writeln!(out, "interdict_blocks_capacity {}", s.blocks_capacity);
    family(
        &mut out,
        "interdict_blocks_pending",
        "gauge",
        "Targets whose kernel entry does not match the block decisions yet (retried every second).",
    );
    let _ = writeln!(out, "interdict_blocks_pending {}", s.blocks_pending);
    family(
        &mut out,
        "interdict_event_ids_remembered",
        "gauge",
        "Detector event ids remembered to recognise resends.",
    );
    let _ = writeln!(
        out,
        "interdict_event_ids_remembered {}",
        s.event_ids_remembered
    );
    family(
        &mut out,
        "interdict_event_ids_evicted_total",
        "counter",
        "Event ids forgotten early because the memory was full (a resend of one adds a strike).",
    );
    let _ = writeln!(
        out,
        "interdict_event_ids_evicted_total {}",
        s.event_ids_evicted
    );
    family(
        &mut out,
        "interdict_detector_retractions_total",
        "counter",
        "Detector retractions (RETRACT, ADR-0019) by result: lifted, shortened, still_held (another reason holds), not_holding, before_signal, duplicate, refused (state capacity).",
    );
    for (label, n) in crate::block_table::RETRACTION_RESULTS
        .iter()
        .zip(s.detector_retractions)
    {
        let _ = writeln!(
            out,
            "interdict_detector_retractions_total{{result=\"{}\"}} {}",
            label, n
        );
    }
    family(
        &mut out,
        "interdict_mesh_retractions_unrecorded_total",
        "counter",
        "A peer's retractions with no room for their record (MAX_PEER_RETRACTIONS): lifted (a claim held here, lifted without one), dropped (an id not held here: never seen, refused for room, or a repeat of one already lifted; not remembered).",
    );
    for (label, n) in crate::block_table::PEER_RETRACTION_OVERFLOW
        .iter()
        .zip(s.peer_retraction_overflow)
    {
        let _ = writeln!(
            out,
            "interdict_mesh_retractions_unrecorded_total{{effect=\"{}\"}} {}",
            label, n
        );
    }
    family(
        &mut out,
        "interdict_tick_longest_part_seconds",
        "gauge",
        "The longest maintenance tick since start by part: lock (waiting for the table), table (what ended and what takes its place), kernel (its map operations), gauges (reading the table for these metrics), events (records of what ended, claims taken back), state (the copy handed to the writer), digest, rest.",
    );
    for (part, secs) in TICK_PARTS.iter().zip(s.tick_max_parts.0) {
        let _ = writeln!(
            out,
            "interdict_tick_longest_part_seconds{{part=\"{}\"}} {:.6}",
            part, secs
        );
    }
    family(
        &mut out,
        "interdict_own_retractions_refused_below_reserve_total",
        "counter",
        "This node's own retractions refused for want of a record while its own records still fitted their reserve (OWN_RESERVE). Expected 0: anything else says a peer holds room kept for this node.",
    );
    let _ = writeln!(
        out,
        "interdict_own_retractions_refused_below_reserve_total {}",
        s.retractions_refused_below_reserve
    );
    family(
        &mut out,
        "interdict_mesh_retraction_records",
        "gauge",
        "Retained retraction records by scope: own (operator or this node retracted) vs peer (peers only; capped by MAX_PEER_RETRACTIONS).",
    );
    let _ = writeln!(
        out,
        "interdict_mesh_retraction_records{{scope=\"own\"}} {}",
        s.retraction_records_own
    );
    let _ = writeln!(
        out,
        "interdict_mesh_retraction_records{{scope=\"peer\"}} {}",
        s.retraction_records_peer
    );
    family(
        &mut out,
        "interdict_mesh_lease_records",
        "gauge",
        "Retained claim lease records tracking peer-claim maximum enforcement ends.",
    );
    let _ = writeln!(out, "interdict_mesh_lease_records {}", s.lease_records);
    family(
        &mut out,
        "interdict_mesh_settle_backlog",
        "gauge",
        "Targets queued by the settle pacer waiting to be reconciled across ticks.",
    );
    let _ = writeln!(out, "interdict_mesh_settle_backlog {}", s.settle_backlog);
    family(
        &mut out,
        "interdict_detections_total",
        "counter",
        "Block decisions by who asked (a detector's name, trap, telemetry; the first 16 names, then other) and result: enforced, pending (map full), refused (protected), duplicate (event already acted on).",
    );
    for (source, counts) in &s.detections {
        for (result, n) in crate::detections::RESULTS.iter().zip(counts) {
            let _ = writeln!(
                out,
                "interdict_detections_total{{source=\"{}\",result=\"{}\"}} {}",
                source, result, n
            );
        }
    }
    family(
        &mut out,
        "interdict_mesh_claims_total",
        "counter",
        "Peer claims by issuer (a node id; the first 64, then other) and what this node did: enforced, held (known, not enforced), refused, known (a copy already held).",
    );
    for (issuer, counts) in &s.peer_claims {
        for (result, n) in crate::detections::PEER_RESULTS.iter().zip(counts) {
            let _ = writeln!(
                out,
                "interdict_mesh_claims_total{{issuer=\"{}\",result=\"{}\"}} {}",
                issuer, result, n
            );
        }
    }
    family(
        &mut out,
        "interdict_strikes_remembered",
        "gauge",
        "Targets whose detector strikes are remembered (bounded by MAX_STRIKES).",
    );
    let _ = writeln!(out, "interdict_strikes_remembered {}", s.strikes_remembered);
    family(
        &mut out,
        "interdict_strikes_evicted_total",
        "counter",
        "Targets whose strikes were forgotten early because the memory was full (they restart at the base TTL).",
    );
    let _ = writeln!(out, "interdict_strikes_evicted_total {}", s.strikes_evicted);
    family(
        &mut out,
        "interdict_claims_waiting",
        "gauge",
        "Peers' claims known here but waiting for a slot in their issuer's envelope (ADR-0007): not enforced yet.",
    );
    let _ = writeln!(out, "interdict_claims_waiting {}", s.claims_waiting);
    family(
        &mut out,
        "interdict_p2p_active_peers",
        "gauge",
        "Authenticated mesh nodes connected (a node with two connections counts once).",
    );
    let _ = writeln!(out, "interdict_p2p_active_peers {}", s.p2p_peers);
    family(
        &mut out,
        "interdict_p2p_expected_peers",
        "gauge",
        "Peers in the current trust configuration, not a historical high-water mark.",
    );
    let _ = writeln!(out, "interdict_p2p_expected_peers {}", s.p2p_expected);
    family(
        &mut out,
        "interdict_snapshot_age_seconds",
        "gauge",
        "Monotonic age of this snapshot, -1 before the first sample.",
    );
    let age = s
        .sampled_at
        .and_then(|at| now.checked_duration_since(at))
        .map(|age| age.as_secs_f64())
        .unwrap_or(-1.0);
    let _ = writeln!(out, "interdict_snapshot_age_seconds {}", age);
    family(
        &mut out,
        "interdict_worker_state",
        "gauge",
        "0 unknown, 1 running, 2 failed, 3 stopped; snapshot age applies.",
    );
    let _ = writeln!(
        out,
        "interdict_worker_state{{worker=\"mesh_listener\"}} {}",
        s.mesh_worker
    );
    let _ = writeln!(
        out,
        "interdict_worker_state{{worker=\"kernel_events\"}} {}",
        s.kernel_worker
    );
    family(
        &mut out,
        "interdict_audit_queue_overflow_total",
        "counter",
        "Audit records lost because the write queue was full.",
    );
    let _ = writeln!(
        out,
        "interdict_audit_queue_overflow_total {}",
        s.audit_queue_overflow
    );

    family(
        &mut out,
        "interdict_audit_healthy",
        "gauge",
        "1 while the audit log is written and fsynced; 0 while the node is DEGRADED (enforcement continues).",
    );
    let _ = writeln!(out, "interdict_audit_healthy {}", s.audit_healthy as u8);
    family(
        &mut out,
        "interdict_state_healthy",
        "gauge",
        "1 while --state-file is written; 0 while this node's decisions are not being persisted.",
    );
    let _ = writeln!(out, "interdict_state_healthy {}", s.state_healthy as u8);
    family(
        &mut out,
        "interdict_state_pending_seconds",
        "gauge",
        "How long the oldest change to this node's decisions has waited to reach --state-file.",
    );
    let _ = writeln!(
        out,
        "interdict_state_pending_seconds {:.3}",
        s.state_pending_secs
    );
    family(
        &mut out,
        "interdict_state_restore_ok",
        "gauge",
        "0 after a state file failed to restore, until ACCEPT_STATE_LOSS on the control socket.",
    );
    let _ = writeln!(
        out,
        "interdict_state_restore_ok {}",
        s.state_restore_ok as u8
    );
    family(
        &mut out,
        "interdict_protected_refresh_ok",
        "gauge",
        "0 while this host's addresses and gateways cannot be re-read (the last known ones stay protected).",
    );
    let _ = writeln!(
        out,
        "interdict_protected_refresh_ok {}",
        s.protected_refresh_ok as u8
    );
    let gauges: [(&str, &str, f64); 7] = [
        (
            "interdict_blocks_pending_oldest_seconds",
            "How long the oldest failing kernel map operation has been retried.",
            s.blocks_pending_oldest_secs,
        ),
        (
            "interdict_tick_seconds",
            "Time the last maintenance tick took (expiry, state hand-off, digest, heartbeat, stats).",
            s.tick_secs,
        ),
        (
            "interdict_tick_seconds_max",
            "Longest maintenance tick since start.",
            s.tick_max_secs,
        ),
        (
            "interdict_state_copy_seconds",
            "Time the last copy of the state for --state-file held the table.",
            s.state_copy_secs.0,
        ),
        (
            "interdict_state_copy_seconds_max",
            "Longest such copy since start.",
            s.state_copy_secs.1,
        ),
        (
            "interdict_state_write_seconds",
            "Time the last attempt to write --state-file took (sort, write, fsync), failed ones included.",
            s.state_write_secs.0,
        ),
        (
            "interdict_state_write_seconds_max",
            "Longest such attempt since start.",
            s.state_write_secs.1,
        ),
    ];
    for (name, help, value) in gauges {
        family(&mut out, name, "gauge", help);
        let _ = writeln!(out, "{} {:.6}", name, value);
    }
    let counters: [(&str, &str, u64); 12] = [
        (
            "interdict_mesh_handshakes_wrong_address_total",
            "Handshakes refused: a pinned node connected from an address its peers-file entry does not bind it to.",
            s.mesh_wrong_address,
        ),
        (
            "interdict_mesh_handshakes_refused_total",
            "Connections refused: too many not yet authenticated (in total or from one address).",
            s.mesh_handshakes_refused,
        ),
        (
            "interdict_mesh_handshake_timeouts_total",
            "Connections closed for not authenticating within the handshake timeout.",
            s.mesh_handshake_timeouts,
        ),
        (
            "interdict_mesh_frames_delayed_total",
            "Frames from an authenticated peer read late because it exceeded its rate.",
            s.mesh_frames_delayed,
        ),
        (
            "interdict_mesh_sync_requests_throttled_total",
            "Snapshot requests not answered because the peer got one less than 5 s ago.",
            s.mesh_sync_requests_throttled,
        ),
        (
            "interdict_mesh_digest_mismatches_total",
            "Peer digests that differed from this node's view of that peer's claims; each asks the peer for its whole table.",
            s.mesh_digest_mismatches,
        ),
        (
            "interdict_mesh_digest_matches_total",
            "Peer digests that equalled this node's view of that peer's claims.",
            s.mesh_digest_matches,
        ),
        (
            "interdict_mesh_snapshots_sent_total",
            "Whole tables (snapshots) sent to a peer, on its connection or its request.",
            s.mesh_snapshots_sent,
        ),
        (
            "interdict_audit_witnesses_recorded_total",
            "Peers' audit heads recorded in this node's audit log (ADR-0021).",
            s.audit_witnesses_recorded,
        ),
        (
            "interdict_audit_witnesses_refused_total",
            "Peers' audit heads not recorded: more than one per peer per 30 s, or malformed.",
            s.audit_witnesses_refused,
        ),
        (
            "interdict_audit_anchors_written_total",
            "Audit head statements written to --anchor-dir for an external stamp (ADR-0022).",
            s.audit_anchors_written,
        ),
        (
            "interdict_audit_anchor_failures_total",
            "Audit head statements that could not be written to --anchor-dir.",
            s.audit_anchor_failures,
        ),
    ];
    for (name, help, value) in counters {
        family(&mut out, name, "counter", help);
        let _ = writeln!(out, "{} {}", name, value);
    }
    family(
        &mut out,
        "interdict_block_outcomes_total",
        "counter",
        "Removed blocks by observed effect: dropped packets, dropped none, counter unreadable.",
    );
    for (effect, n) in [
        ("dropped", s.outcomes.effective),
        ("none", s.outcomes.idle),
        ("unknown", s.outcomes.unknown),
    ] {
        let _ = writeln!(
            out,
            "interdict_block_outcomes_total{{effect=\"{}\"}} {}",
            effect, n
        );
    }
    family(
        &mut out,
        "interdict_block_outcome_packets_total",
        "counter",
        "Packets dropped by blocks, counted when each block is removed.",
    );
    let _ = writeln!(
        out,
        "interdict_block_outcome_packets_total {}",
        s.outcomes.hits
    );
    family(
        &mut out,
        "interdict_block_outcomes_lost_total",
        "counter",
        "Block outcomes lost before they were collected.",
    );
    let _ = writeln!(
        out,
        "interdict_block_outcomes_lost_total {}",
        s.outcomes.dropped
    );
    family(
        &mut out,
        "interdict_mesh_broadcasts_dropped_total",
        "counter",
        "Broadcasts not queued because a peer's queue was full: urgent (block decisions) or bulk (reports).",
    );
    let _ = writeln!(
        out,
        "interdict_mesh_broadcasts_dropped_total{{class=\"urgent\"}} {}",
        s.mesh_dropped_urgent
    );
    let _ = writeln!(
        out,
        "interdict_mesh_broadcasts_dropped_total{{class=\"bulk\"}} {}",
        s.mesh_dropped_bulk
    );
    family(
        &mut out,
        "interdict_mesh_envelopes_rejected_total",
        "counter",
        "Mesh envelopes refused, by reason; stale_timestamp means a peer's clock is out of the 30 s window.",
    );
    for (label, n) in crate::p2p::EnvelopeError::LABELS
        .iter()
        .zip(s.mesh_rejected)
    {
        let _ = writeln!(
            out,
            "interdict_mesh_envelopes_rejected_total{{reason=\"{}\"}} {}",
            label, n
        );
    }
    family(
        &mut out,
        "interdict_clock_steps_total",
        "counter",
        "Wall-clock steps of 5 s or more against the monotonic clock (ADR-0017); blocks in force keep their length.",
    );
    let _ = writeln!(out, "interdict_clock_steps_total {}", s.clock_steps);
    family(
        &mut out,
        "interdict_clock_last_step_seconds",
        "gauge",
        "Size of the last wall-clock step: positive forward, negative back.",
    );
    let _ = writeln!(
        out,
        "interdict_clock_last_step_seconds {:.3}",
        s.clock_last_step_ms as f64 / 1000.0
    );
    family(
        &mut out,
        "interdict_ipc_lines_delayed_total",
        "counter",
        "Detector lines handled late because a connection or the IPC socket exceeded its rate.",
    );
    let _ = writeln!(
        out,
        "interdict_ipc_lines_delayed_total {}",
        s.ipc_lines_delayed
    );
    family(
        &mut out,
        "interdict_audit_write_errors_total",
        "counter",
        "Failed audit writes and fsyncs.",
    );
    let _ = writeln!(
        out,
        "interdict_audit_write_errors_total {}",
        s.audit_write_errors
    );
    family(
        &mut out,
        "interdict_audit_lost_total",
        "counter",
        "Audit records not written due to an unavailable log or oversized payload (queue overflow is counted separately).",
    );
    let _ = writeln!(out, "interdict_audit_lost_total {}", s.audit_lost);
    family(
        &mut out,
        "interdict_audit_last_sync_age_seconds",
        "gauge",
        "Time since the audit log was last fsynced successfully.",
    );
    let _ = writeln!(
        out,
        "interdict_audit_last_sync_age_seconds {:.3}",
        s.audit_sync_age_ms as f64 / 1000.0
    );
    family(
        &mut out,
        "interdict_defense_strict",
        "gauge",
        "1 while a distributed storm has XDP in strict mode (--storm-mode strict).",
    );
    let _ = writeln!(out, "interdict_defense_strict {}", s.defense_strict as u8);
    family(
        &mut out,
        "interdict_flowspec_announced",
        "gauge",
        "Owned source-prefix rules in the last successful local GoBGP RIB read; not router enforcement.",
    );
    let _ = writeln!(out, "interdict_flowspec_announced {}", s.flowspec_announced);
    family(
        &mut out,
        "interdict_flowspec_discard_rules",
        "gauge",
        "Owned full source-prefix paths with one verified zero traffic-rate action in the last successful local RIB read; not upstream enforcement.",
    );
    let _ = writeln!(
        out,
        "interdict_flowspec_discard_rules {}",
        s.flowspec_discard_rules
    );
    family(
        &mut out,
        "interdict_flowspec_enabled",
        "gauge",
        "1 when the local FlowSpec worker is enabled; 0 when disabled or in observe mode.",
    );
    let _ = writeln!(
        out,
        "interdict_flowspec_enabled {}",
        s.flowspec_enabled as u8
    );
    family(
        &mut out,
        "interdict_flowspec_readback_ok",
        "gauge",
        "1 after a successful full round; 0 before any success, during a round or after failure. Not convergence or router enforcement.",
    );
    let _ = writeln!(
        out,
        "interdict_flowspec_readback_ok {}",
        s.flowspec_readback_ok as u8
    );
    family(
        &mut out,
        "interdict_flowspec_round_converged",
        "gauge",
        "1 if the latest completed round observed owned and canonical-discard prefix sets equal to its sampled wanted set; 0 if not or unverified. Not latest-intent equality or upstream enforcement; check age.",
    );
    let converged = s.flowspec_round_converged
        && s.flowspec_enabled
        && s.flowspec_readback_ok
        && s.flowspec_read_started.is_some();
    let _ = writeln!(
        out,
        "interdict_flowspec_round_converged {}",
        converged as u8
    );
    family(
        &mut out,
        "interdict_flowspec_round_progress",
        "gauge",
        "1 if initial/final reads observed a strict reduction of sampled-target identity/action obligations without new ones; 0 if not; -1 if unverified. Not attributed to this round's commands, convergence, latest intent or upstream enforcement; check age.",
    );
    let progress =
        if s.flowspec_enabled && s.flowspec_readback_ok && s.flowspec_read_started.is_some() {
            s.flowspec_round_progress.map(|p| p as i8).unwrap_or(-1)
        } else {
            -1
        };
    let _ = writeln!(out, "interdict_flowspec_round_progress {}", progress);
    family(
        &mut out,
        "interdict_flowspec_readback_age_seconds",
        "gauge",
        "Monotonic age since the start of the last successful two-family RIB read, computed at scrape; -1 if none.",
    );
    let age = s
        .flowspec_read_started
        .map(|started| now.saturating_duration_since(started).as_secs_f64())
        .unwrap_or(-1.0);
    let _ = writeln!(out, "interdict_flowspec_readback_age_seconds {:.3}", age);
    family(
        &mut out,
        "interdict_external_attacks_active",
        "gauge",
        "Attack reports from flow detectors (FastNetMon) currently in force for this node.",
    );
    let _ = writeln!(
        out,
        "interdict_external_attacks_active {}",
        s.external_attacks
    );
    family(
        &mut out,
        "interdict_cluster_status",
        "gauge",
        "Cluster status: 0 unknown, 1 stable, 2 local incident, 3 distributed storm.",
    );
    let _ = writeln!(out, "interdict_cluster_status {}", s.cluster_status);
    family(
        &mut out,
        "interdict_cluster_nodes",
        "gauge",
        "Nodes (this one included) that reported telemetry recently.",
    );
    let _ = writeln!(out, "interdict_cluster_nodes {}", s.cluster_nodes);
    family(
        &mut out,
        "interdict_cluster_nodes_under_attack",
        "gauge",
        "Nodes reporting drops above their --attack-drops-per-sec.",
    );
    let _ = writeln!(
        out,
        "interdict_cluster_nodes_under_attack {}",
        s.cluster_attacked
    );
    family(
        &mut out,
        "interdict_cluster_storm_engaged",
        "gauge",
        "1 while the distributed-storm latch is engaged.",
    );
    let _ = writeln!(
        out,
        "interdict_cluster_storm_engaged {}",
        s.cluster_storm_engaged as u8
    );
    family(
        &mut out,
        "interdict_load_regime",
        "gauge",
        "Local load observer regime (ADR-0039): 0 CALM, 1 ELEVATED, 2 OVERLOADED, 3 BUDGET_EXCEEDED.",
    );
    let _ = writeln!(out, "interdict_load_regime {}", s.load_regime);
    family(
        &mut out,
        "interdict_shadow_telemetry_interval_ms",
        "gauge",
        "Opt-in shadow telemetry interval proposal in milliseconds (G4 T5); live telemetry cadence stays unchanged.",
    );
    let _ = writeln!(
        out,
        "interdict_shadow_telemetry_interval_ms {}",
        s.shadow_telemetry_interval_ms
    );
    family(
        &mut out,
        "interdict_shadow_load_transitions_total",
        "counter",
        "Observed transitions between local load regimes.",
    );
    let _ = writeln!(
        out,
        "interdict_shadow_load_transitions_total {}",
        s.shadow_load_transitions
    );
    family(
        &mut out,
        "interdict_shadow_load_rollbacks_total",
        "counter",
        "Automatic shadow telemetry interval rollbacks to baseline on tick budget overrun.",
    );
    let _ = writeln!(
        out,
        "interdict_shadow_load_rollbacks_total {}",
        s.shadow_load_rollbacks
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resident_kb_reads_this_process_and_vm_rss_parses_only_its_own_line() {
        // A test process holds well over 1 MB resident; 0 or 1 would be a reader that read nothing.
        assert!(resident_kb() > 1_000);
        assert_eq!(
            vm_rss_kb("Name:\torchestrator\nVmHWM:\t  99 kB\nVmRSS:\t   12345 kB\n"),
            Some(12_345)
        );
        assert_eq!(vm_rss_kb("Name:\torchestrator\nVmHWM:\t  99 kB\n"), None);
        assert_eq!(vm_rss_kb("VmRSS:\t kB\n"), None);
        assert_eq!(vm_rss_kb("VmRSS:\t -5 kB\n"), None);
        let snap = Snapshot {
            shadow_load_peak_rss_kb: 4_321,
            ..Default::default()
        };
        assert_eq!(
            status_at(&snap, Instant::now())["shadow_load"]["peak_rss_kb"],
            4_321
        );
    }

    #[test]
    fn progress_distinguishes_unmeasured_from_zero_and_requires_health() {
        for (enabled, ok, observed, progress, expected) in [
            (true, true, true, Some(true), 1),
            (true, true, true, Some(false), 0),
            (true, true, true, None, -1),
            (false, true, true, Some(true), -1),
            (true, false, true, Some(true), -1),
            (true, true, false, Some(true), -1),
        ] {
            let snap = Snapshot {
                flowspec_enabled: enabled,
                flowspec_readback_ok: ok,
                flowspec_read_started: observed.then(Instant::now),
                flowspec_round_progress: progress,
                ..Default::default()
            };
            assert!(
                render(&snap).contains(&format!("interdict_flowspec_round_progress {expected}\n"))
            );
        }
    }

    #[test]
    fn readback_age_advances_without_another_publication() {
        let started = Instant::now();
        for ok in [true, false] {
            let snapshot = Snapshot {
                flowspec_enabled: true,
                flowspec_readback_ok: ok,
                flowspec_announced: 1,
                flowspec_read_started: Some(started),
                ..Default::default()
            };
            let first = render_at(&snapshot, started + std::time::Duration::from_secs(2));
            let later = render_at(&snapshot, started + std::time::Duration::from_secs(12));
            assert!(first.contains("interdict_flowspec_readback_age_seconds 2.000\n"));
            assert!(later.contains("interdict_flowspec_readback_age_seconds 12.000\n"));
            assert!(later.contains("interdict_flowspec_announced 1\n"));
        }
    }

    #[test]
    fn an_unverified_count_has_explicit_unknown_readback() {
        // The existing count cannot distinguish startup or failed readback from
        // an observed empty RIB. Unknown must not masquerade as verified zero.
        let text = render(&Snapshot::default());
        assert!(text.contains("interdict_flowspec_announced 0\n"));
        assert!(text.contains("interdict_flowspec_readback_ok 0\n"));
        assert!(text.contains("interdict_flowspec_readback_age_seconds -1.000\n"));
    }

    #[test]
    fn convergence_requires_a_completed_enabled_observation() {
        for (enabled, ok, observed, converged, expected) in [
            (true, true, true, true, 1),
            (true, true, true, false, 0),
            (false, true, true, true, 0),
            (true, false, true, true, 0),
            (true, true, false, true, 0),
        ] {
            let snap = Snapshot {
                flowspec_enabled: enabled,
                flowspec_readback_ok: ok,
                flowspec_round_converged: converged,
                flowspec_read_started: observed.then(Instant::now),
                ..Default::default()
            };
            assert!(
                render(&snap).contains(&format!("interdict_flowspec_round_converged {expected}\n"))
            );
        }
    }

    #[test]
    fn the_copy_and_the_write_of_the_state_are_told_apart() {
        let out = render(&Snapshot {
            state_copy_secs: (0.01, 0.02),
            state_write_secs: (0.03, 0.04),
            ..Default::default()
        });
        for line in [
            "interdict_state_copy_seconds 0.010000\n",
            "interdict_state_copy_seconds_max 0.020000\n",
            "interdict_state_write_seconds 0.030000\n",
            "interdict_state_write_seconds_max 0.040000\n",
        ] {
            assert!(out.contains(line), "{line}");
        }
    }

    #[test]
    fn renders_every_family_with_reason_labels() {
        let mut snap = Snapshot {
            rx_packets: 10,
            rx_bytes: 1000,
            dropped_packets: 3,
            events_suppressed: 7,
            events_lost: 6,
            mesh_rejected: [0, 0, 3, 0, 0, 4],
            clock_steps: 2,
            clock_last_step_ms: -3_600_000,
            claims_waiting: 5,
            events_malformed: 2,
            strikes_remembered: 3,
            strikes_evicted: 4,
            blocks_active_v4: 2,
            blocks_active_v6: 1,
            blocks_capacity: 65536,
            p2p_peers: 1,
            audit_queue_overflow: 0,
            detections: vec![
                ("suricata".into(), [4, 1, 0, 2]),
                ("other".into(), [0, 0, 3, 0]),
            ],
            ..Default::default()
        };
        snap.drops_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize] = 2;
        snap.drops_by_reason[drop_reason::FRAGMENT_BLOCKED as usize] = 1;
        snap.observed_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize] = 4;
        snap.observe_only = true;
        snap.retraction_records_own = 7;
        snap.retractions_refused_below_reserve = 3;
        *snap.tick_max_parts.of(TickPart::Kernel) = 0.25;
        snap.retraction_records_peer = 11;
        snap.lease_records = 13;
        snap.settle_backlog = 17;
        let text = render(&snap);

        assert!(text.contains("interdict_xdp_rx_packets_total 10\n"));
        assert!(text.contains("interdict_xdp_dropped_packets_total{reason=\"blocklist\"} 2\n"));
        assert!(
            text.contains("interdict_xdp_dropped_packets_total{reason=\"fragment_blocked\"} 1\n")
        );
        assert!(text.contains("interdict_xdp_observed_packets_total{reason=\"blocklist\"} 4\n"));
        assert!(text.contains("interdict_enforce_mode{mode=\"observe\"} 1\n"));
        assert!(text.contains("interdict_xdp_events_suppressed_total 7\n"));
        assert!(text.contains("interdict_xdp_events_lost_total 6\n"));
        assert!(text
            .contains("interdict_mesh_envelopes_rejected_total{reason=\"stale_timestamp\"} 3\n"));
        assert!(
            text.contains("interdict_mesh_envelopes_rejected_total{reason=\"before_window\"} 4\n")
        );
        assert!(text.contains("interdict_clock_steps_total 2\n"));
        assert!(text.contains("interdict_clock_last_step_seconds -3600.000\n"));
        assert!(text.contains("interdict_claims_waiting 5\n"));
        assert!(text.contains("interdict_xdp_events_malformed_total 2\n"));
        assert!(text.contains("interdict_strikes_remembered 3\n"));
        assert!(text
            .contains("interdict_detections_total{source=\"suricata\",result=\"enforced\"} 4\n"));
        assert!(text
            .contains("interdict_detections_total{source=\"suricata\",result=\"duplicate\"} 2\n"));
        assert!(
            text.contains("interdict_detections_total{source=\"other\",result=\"refused\"} 3\n")
        );
        assert!(text.contains("interdict_strikes_evicted_total 4\n"));
        assert!(text.contains("interdict_blocks_active{family=\"ipv4\"} 2\n"));
        assert!(text.contains("interdict_blocks_capacity 65536\n"));
        assert!(text.contains("interdict_p2p_active_peers 1\n"));
        assert!(text.contains("interdict_mesh_retraction_records{scope=\"own\"} 7\n"));
        assert!(text.contains("interdict_own_retractions_refused_below_reserve_total 3\n"));
        assert!(text.contains("interdict_tick_longest_part_seconds{part=\"kernel\"} 0.250000\n"));
        assert!(text.contains("interdict_mesh_retraction_records{scope=\"peer\"} 11\n"));
        assert!(text.contains("interdict_mesh_lease_records 13\n"));
        assert!(text.contains("interdict_mesh_settle_backlog 17\n"));
        // Every sample line belongs to a declared family.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(
                text.contains(&format!("# TYPE {} ", name)),
                "{} has no TYPE line",
                name
            );
        }
    }

    /// A tick's parts are the whole tick: each lap goes to one part, and time moved to another
    /// (the kernel's, inside the table's) is moved, not counted twice.
    #[test]
    fn the_parts_of_a_tick_add_up_to_it() {
        let start = std::time::Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut lap = TickLaps::new(start);
        lap.to(TickPart::Lock, at(1));
        lap.to(TickPart::Table, at(11));
        lap.shift(TickPart::Table, TickPart::Kernel, Duration::from_millis(4));
        lap.to(TickPart::State, at(31));
        lap.to(TickPart::Rest, at(32));
        let ms = lap.parts.0.map(|s| (s * 1000.0).round() as u64);
        assert_eq!(ms, [1, 6, 4, 0, 0, 20, 0, 1]);
        // More than the part holds is not taken from it.
        lap.shift(TickPart::Lock, TickPart::Kernel, Duration::from_secs(1));
        assert!((lap.parts.0.iter().sum::<f64>() - 0.032).abs() < 1e-9);
    }

    /// A failed read of the STATS map is unknown, not zero (ROADMAP item 10). Zeros read as a
    /// counter reset to Prometheus, and the next good read then looks like the whole history
    /// arriving in one tick: to the rate check and the storm latch (`defense::under_attack`)
    /// as much as to `rate()`. The last good sums stay and the failure is counted.
    #[test]
    fn a_failed_stats_read_keeps_the_last_counters_and_is_counted() {
        let mut cpu = common::PacketStats {
            rx_packets: 0,
            rx_bytes: 0,
            dropped_packets: 0,
            drops_by_reason: [0; DROP_REASON_SLOTS],
            events_suppressed: 0,
            event_window_start_ns: 0,
            events_in_window: 0,
            events_lost: 0,
            observed_packets: 0,
            observed_by_reason: [0; DROP_REASON_SLOTS],
        };
        cpu.rx_packets = 1_000;
        cpu.rx_bytes = 64_000;
        cpu.dropped_packets = 40;
        cpu.drops_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize] = 40;
        cpu.observed_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize] = 6;
        cpu.events_suppressed = 3;
        cpu.events_lost = 5;
        let mut totals = XdpTotals::default();
        totals.read(Some([cpu, cpu].iter()));
        totals.read(None::<std::slice::Iter<'_, common::PacketStats>>);
        let mut snap = Snapshot::default();
        totals.fill(&mut snap);
        assert_eq!(
            (snap.rx_packets, snap.rx_bytes, snap.dropped_packets),
            (2_000, 128_000, 80),
            "a failed read published other counters than the last good ones"
        );
        assert_eq!(
            snap.drops_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize],
            80
        );
        assert_eq!(
            snap.observed_by_reason[drop_reason::SLOW_PATH_LPM_HIT as usize],
            12
        );
        assert_eq!((snap.events_suppressed, snap.events_lost), (6, 10));
        let text = render(&snap);
        assert!(
            text.contains("interdict_xdp_stats_read_failures_total 1\n"),
            "the failed read is not counted"
        );
        // A good read after it takes the new sums and keeps the count of failures.
        totals.read(Some([cpu].iter()));
        totals.fill(&mut snap);
        assert_eq!((snap.rx_packets, snap.xdp_stats_read_failures), (1_000, 1));
    }

    #[test]
    fn peer_claims_are_rendered_by_issuer_and_result() {
        let snap = Snapshot {
            peer_claims: vec![("2".into(), [5, 1, 0, 3]), ("other".into(), [0, 0, 2, 0])],
            ..Default::default()
        };
        let text = render(&snap);
        for line in [
            "interdict_mesh_claims_total{issuer=\"2\",result=\"enforced\"} 5\n",
            "interdict_mesh_claims_total{issuer=\"2\",result=\"held\"} 1\n",
            "interdict_mesh_claims_total{issuer=\"2\",result=\"known\"} 3\n",
            "interdict_mesh_claims_total{issuer=\"other\",result=\"refused\"} 2\n",
        ] {
            assert!(text.contains(line), "missing {line}");
        }
    }
}
