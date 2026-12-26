// Release builds abort on panic (panic = "abort"), so a panic reachable from input (a peer's
// frame, an IPC line, a trap connection, a file) stops the node. Outside tests, code must not
// be able to panic: no unwrap/expect, no unchecked indexing or slicing, no panic!-family macros.
// A provably safe exception is allowed locally, with its reason.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]
#[cfg(test)]
#[global_allocator]
static HEAP: heap_count::Counting = heap_count::Counting;
pub use mesh_sync::{AlertLevel, MeshCommand, MeshOrchestrator};
mod attack_reports;
mod audit_anchor;
mod audit_witness;
mod block_policy;
mod block_table;
mod clock_watch;
pub mod cluster_state;
mod control;
mod control_exec;
mod defense;
mod detections;
mod flowspec;
#[cfg(test)]
mod heap_count;
mod ipc;
mod kernel_events;
mod log_gate;
mod mesh_dispatch;
mod mesh_sync;
mod metrics;
#[cfg(test)]
mod numeric_contracts_tests;
mod p2p;
mod protection;
mod replay;
mod shutdown;
mod signal;
mod sokol;
mod source_modes;
mod state_input;
mod state_store;
#[cfg(test)]
mod status_tests;

use aya::maps::{Array, LpmTrie, MapData, PerCpuArray, RingBuf};
use aya::programs::Xdp;
use aya::{Ebpf, Pod};
use clap::Parser;
use sokol::SokolEngine;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};

use common::audit_log::{AuditLog, Rotation};
use common::canonical::CanonicalParser;
use common::NodeTelemetry;

use crate::block_policy::{BlockPolicy, HostView, PolicyHandle};
use crate::block_table::{
    family_tag, host, parse_target, show, BlockTable, ClaimKind, Envelope, LiftError, Quorum,
    TtlPolicy, Watermark,
};
use crate::cluster_state::BirdEyeView;
use crate::control_exec::*;
use crate::ipc::*;
use crate::p2p::{
    maintain_peer_connection, now_ms, NodeCrypto, P2PNetwork, PeerRegistry, TrustStore,
};
use crate::protection::ProtectionReason;
use ipnet::IpNet;

/// Audit trail writer. Records are queued (bounded, so a flood cannot exhaust memory) and
/// written by one thread. A record is fsynced at most `SYNC_INTERVAL` after the last successful
/// sync (or after `SYNC_BATCH` records), whatever the pace of events.
///
/// ADR-5: enforcement never waits for the audit. When the log cannot be written the node keeps
/// blocking, counts what it could not record, reports itself DEGRADED (metrics, heartbeat) and
/// reopens the log, which drops a torn tail, until it can write again.
enum AuditMsg {
    Record(String),
    /// Acked after processing preceding records and syncing the log plus pending loss notices.
    Flush(std::sync::mpsc::SyncSender<bool>),
}

/// What the audit writer last managed; read by metrics and the heartbeat.
#[derive(Default)]
pub struct AuditHealth {
    write_errors: std::sync::atomic::AtomicU64,
    sync_errors: std::sync::atomic::AtomicU64,
    /// Records not written (including oversize rejection), besides queue overflow.
    lost: std::sync::atomic::AtomicU64,
    last_sync_ok_ms: std::sync::atomic::AtomicU64,
    failing: std::sync::atomic::AtomicBool,
    /// (records, chain head) as of the last successful fsync: what peers may witness
    /// (ADR-0021). A head not yet synced could still be lost to a crash.
    durable_head: std::sync::Mutex<Option<(u64, [u8; common::audit_log::CHAIN_LEN])>>,
}

/// A point-in-time view of [`AuditHealth`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditStatus {
    pub healthy: bool,
    pub write_errors: u64,
    pub sync_errors: u64,
    pub lost: u64,
    pub last_sync_age_ms: u64,
}

pub struct SentinelDb {
    tx: std::sync::mpsc::SyncSender<AuditMsg>,
    dropped: Arc<std::sync::atomic::AtomicU64>,
    overflow_total: std::sync::atomic::AtomicU64,
    health: Arc<AuditHealth>,
}

struct AuditWriter {
    log: Option<AuditLog>,
    path: std::path::PathBuf,
    rotation: Option<Rotation>,
    health: Arc<AuditHealth>,
    last_sync: std::time::Instant,
    /// Known failed records not yet covered by an appended loss notice.
    lost_pending: u64,
}

impl AuditWriter {
    fn fail(&self, what: &str, e: &dyn std::fmt::Display) {
        use std::sync::atomic::Ordering;
        if !self.health.failing.swap(true, Ordering::Relaxed) {
            log::error!(
                "[Audit] {} failed: {}; node is DEGRADED until the log recovers",
                what,
                e
            );
        }
    }

    /// Reopens after failure and writes pending loss before any following record or sync.
    fn ensure_open(&mut self) -> bool {
        if self.log.is_none() {
            match AuditLog::open_with(&self.path, self.rotation) {
                Ok(log) => self.log = Some(log),
                Err(e) => {
                    self.fail("reopen", &e);
                    return false;
                }
            }
        }
        if self.lost_pending > 0 {
            let note = format!("AUDIT_LOST|Records:{}", self.lost_pending);
            if self.write(note).is_err() {
                return false;
            }
            self.lost_pending = 0;
        }
        true
    }

    /// Queue losses are separate from failed records. Retain the count if the notice
    /// cannot be appended; a failed notice is not another lost user record.
    fn note_queue_overflow(&mut self, dropped: &std::sync::atomic::AtomicU64) -> bool {
        use std::sync::atomic::Ordering;
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost == 0 {
            return true;
        }
        if !self.ensure_open()
            || self
                .write(format!("AUDIT_QUEUE_OVERFLOW|Dropped:{}", lost))
                .is_err()
        {
            dropped.fetch_add(lost, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn write(&mut self, payload: String) -> Result<(), ()> {
        use std::sync::atomic::Ordering;
        let Some(log) = self.log.as_mut() else {
            return Err(());
        };
        match log.append(payload.as_bytes()) {
            Ok(_) => Ok(()),
            Err(common::audit_log::AuditError::PayloadTooLarge(n)) => {
                log::error!("[Audit] Record of {} bytes dropped: too large", n);
                Err(())
            }
            Err(e) => {
                self.health.write_errors.fetch_add(1, Ordering::Relaxed);
                self.fail("write", &e);
                self.log = None;
                Err(())
            }
        }
    }

    fn record(&mut self, payload: String, dropped: &std::sync::atomic::AtomicU64) {
        use std::sync::atomic::Ordering;
        if !self.note_queue_overflow(dropped) || !self.ensure_open() || self.write(payload).is_err()
        {
            self.lost_pending += 1;
            self.health.lost.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn sync(&mut self, dropped: &std::sync::atomic::AtomicU64) -> bool {
        use std::sync::atomic::Ordering;
        self.last_sync = std::time::Instant::now();
        if !self.note_queue_overflow(dropped) || !self.ensure_open() {
            return false;
        }
        let result = self.log.as_mut().map(|l| l.sync());
        match result {
            Some(Ok(())) => {
                self.health
                    .last_sync_ok_ms
                    .store(now_ms(), Ordering::Relaxed);
                if let Some(log) = self.log.as_ref() {
                    *self
                        .health
                        .durable_head
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = Some((log.len(), log.head()));
                }
                if self.lost_pending == 0 && self.health.failing.swap(false, Ordering::Relaxed) {
                    log::warn!("[Audit] Log writable again; node no longer DEGRADED");
                }
                true
            }
            Some(Err(e)) => {
                self.health.sync_errors.fetch_add(1, Ordering::Relaxed);
                self.fail("fsync", &e);
                self.log = None;
                false
            }
            None => false,
        }
    }

    fn run(
        mut self,
        rx: std::sync::mpsc::Receiver<AuditMsg>,
        dropped: Arc<std::sync::atomic::AtomicU64>,
    ) {
        use std::sync::mpsc::RecvTimeoutError;
        loop {
            let wait = SentinelDb::SYNC_INTERVAL.saturating_sub(self.last_sync.elapsed());
            match rx.recv_timeout(wait) {
                Ok(AuditMsg::Flush(ack)) => {
                    let ok = self.sync(&dropped);
                    let _ = ack.send(ok);
                }
                Ok(AuditMsg::Record(payload)) => {
                    self.record(payload, &dropped);
                    let unsynced = self.log.as_ref().map_or(0, |l| l.unsynced());
                    if unsynced >= SentinelDb::SYNC_BATCH
                        || self.last_sync.elapsed() >= SentinelDb::SYNC_INTERVAL
                    {
                        self.sync(&dropped);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.sync(&dropped);
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.sync(&dropped);
        log::info!("SentinelDb persistence thread terminated.");
    }
}

impl SentinelDb {
    const QUEUE_CAPACITY: usize = 10_000;
    const SYNC_INTERVAL: Duration = Duration::from_millis(100);
    const SYNC_BATCH: usize = 64;

    pub fn init(path: &str, rotation: Option<Rotation>) -> anyhow::Result<Self> {
        let log = AuditLog::open_with(std::path::Path::new(path), rotation)
            .map_err(|e| anyhow::anyhow!("{} ({})", e, path))?;
        log::info!("Audit log {} opened: {} records verified", path, log.len());

        let (tx, rx) = std::sync::mpsc::sync_channel::<AuditMsg>(Self::QUEUE_CAPACITY);
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dropped_writer = dropped.clone();
        let health = Arc::new(AuditHealth::default());
        health
            .last_sync_ok_ms
            .store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        let writer = AuditWriter {
            log: Some(log),
            path: std::path::PathBuf::from(path),
            rotation,
            health: health.clone(),
            last_sync: std::time::Instant::now(),
            lost_pending: 0,
        };

        std::thread::spawn(move || writer.run(rx, dropped_writer));

        Ok(Self {
            tx,
            dropped,
            overflow_total: std::sync::atomic::AtomicU64::new(0),
            health,
        })
    }

    pub fn overflow_total(&self) -> u64 {
        self.overflow_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// (records, chain head) of the audit log as of its last successful fsync.
    pub fn durable_head(&self) -> Option<(u64, [u8; common::audit_log::CHAIN_LEN])> {
        *self
            .health
            .durable_head
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub fn status(&self) -> AuditStatus {
        use std::sync::atomic::Ordering;
        let h = &self.health;
        AuditStatus {
            healthy: !h.failing.load(Ordering::Relaxed),
            write_errors: h.write_errors.load(Ordering::Relaxed),
            sync_errors: h.sync_errors.load(Ordering::Relaxed),
            lost: h.lost.load(Ordering::Relaxed),
            last_sync_age_ms: now_ms().saturating_sub(h.last_sync_ok_ms.load(Ordering::Relaxed)),
        }
    }

    /// Processes preceding queued records, emits pending known loss notices and fsyncs
    /// the audit within `wait` (used on shutdown). A true result confirms this barrier,
    /// not a complete history: discarded records remain losses reported by replay/metrics.
    /// Quiesce producers first to include all their completed submissions; this is not a
    /// snapshot or an acknowledgement for concurrent submissions after the barrier.
    pub fn flush(&self, wait: Duration) -> bool {
        let deadline = std::time::Instant::now() + wait;
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let mut msg = AuditMsg::Flush(ack_tx);
        loop {
            match self.tx.try_send(msg) {
                Ok(()) => break,
                Err(std::sync::mpsc::TrySendError::Full(back)) => {
                    if std::time::Instant::now() >= deadline {
                        log::error!("[Audit] Flush could not be queued within {:?}", wait);
                        return false;
                    }
                    msg = back;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match ack_rx.recv_timeout(left) {
            Ok(true) => true,
            Ok(false) => {
                log::error!("[Audit] Flush failed: the log could not be written or synced");
                false
            }
            Err(_) => {
                log::error!("[Audit] Flush did not complete within {:?}", wait);
                false
            }
        }
    }

    /// Client text is separate from node-authored audit records.
    pub fn append_client_log(&self, text: &str) {
        self.append(format!("CLIENT_LOG|Message:{}", text.trim()));
    }

    pub fn append(&self, data: String) {
        match self.tx.try_send(AuditMsg::Record(data)) {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.overflow_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                log::error!("Audit writer thread is gone; record lost");
            }
        }
    }
}

#[repr(transparent)]
#[derive(Copy, Clone)]
struct BpfPacketStats(common::PacketStats);

unsafe impl Pod for BpfPacketStats {}

/// The XDP program in the eBPF object (`ebpf/src/main.rs`), as `bpftool prog` and
/// `ip link` show it. Before 2026-11-30 it was `sentinel_vfr_filter`, a name from before the
/// product had one (ADR-0034).
const XDP_PROGRAM: &str = "xdp_interdict";

/// The audit record of block outcomes the table dropped past its bound, if any: a reader of
/// the chain must know they are missing, not judge a source on the rest (monitor's gate).
fn outcomes_lost_record(dropped: u64) -> Option<String> {
    (dropped > 0).then(|| format!("OUTCOMES_LOST|Dropped:{dropped}"))
}

#[derive(Parser, Debug)]
#[command(
    author,
    version = env!("SOKOL_VERSION"),
    about = "interdictd: the interdict-mesh node (XDP enforcement, signed mesh of claims)"
)]
struct Args {
    #[arg(short, long, default_value = "eth0")]
    interface: String,

    #[arg(long, value_name = "IP")]
    block: Vec<String>,

    #[arg(long, value_name = "PORT")]
    trap_port: Vec<u16>,

    #[arg(long, default_value = "/var/lib/interdict/audit.log")]
    db_path: String,

    /// This node's own block decisions and operator lifts, restored on start
    /// (default: <db-path>.blocks.json). Peers' blocks come back through the mesh.
    #[arg(long)]
    state_file: Option<std::path::PathBuf>,

    /// While a distributed storm is engaged: `strict` drops packets whose headers do not parse
    /// and IPv4 fragments (restored when it ends); `observe` only logs it.
    #[arg(long, value_enum, default_value = "strict")]
    storm_mode: defense::StormMode,
    /// A peer's claims enforced here at once (ADR-7); further ones wait for a free slot.
    /// A peer can be given its own limits in the peers file: "envelope": {"max_active": ..,
    /// "max_known": .., "max_ttl_secs": .., "min_prefix_v4": .., "min_prefix_v6": ..}.
    #[arg(long, default_value = "16384")]
    peer_max_active: usize,

    /// A peer's claims known here at once, enforced or waiting (ADR-0025); further ones are
    /// refused. Peers together never take the room kept for this node's own decisions.
    #[arg(long, default_value = "65536")]
    peer_max_known: usize,

    /// Longest a peer's claim is enforced here, in seconds (default: --block-ttl-max).
    #[arg(long)]
    peer_max_ttl: Option<u64>,

    /// Distinct nodes that must claim a wide prefix before a peer's claim on it is enforced
    /// here (this node's own claim counts); 1 disables it.
    #[arg(long, default_value = "2")]
    quorum: usize,

    /// IPv4 prefixes shorter than this are "wide" for --quorum.
    #[arg(long, default_value = "24")]
    quorum_prefix_v4: u8,

    /// IPv6 prefixes shorter than this are "wide" for --quorum.
    #[arg(long, default_value = "64")]
    quorum_prefix_v6: u8,

    #[arg(long, default_value = "1")]
    node_id: u64,

    /// Mesh listener. The default avoids 8080, which the CrowdSec Local API and many local
    /// services use.
    #[arg(long, default_value = "[::]:7946")]
    p2p_bind: String,

    #[arg(long, value_name = "PEER")]
    seed_peer: Vec<String>,

    /// Node identity key (ML-DSA/Dilithium3). Created with mode 0600 on first start.
    #[arg(long, default_value = "/var/lib/interdict/node.key")]
    key_file: std::path::PathBuf,

    /// JSON list of pinned mesh peers: [{"node_id": 2, "public_key": "<hex>"}].
    /// Without it the mesh accepts no peers.
    #[arg(long)]
    peers_file: Option<std::path::PathBuf>,

    /// Print this node's public key (hex) for other nodes' peers files, then exit.
    #[arg(long)]
    print_public_key: bool,

    /// Replay this node's detector decisions from an audit log with this build's code, report
    /// what is reproduced, mismatched or lacks context, then exit (ADR-0016). Exit status:
    /// 0 nonempty replay without mismatches, insufficient context or audit gaps, 1 a mismatch,
    /// 2 incomplete/empty replay or invalid audit chain. Protected-set refusals are excluded.
    #[arg(long, value_name = "AUDIT_LOG")]
    replay: Option<std::path::PathBuf>,

    /// Check this node's audit log (--db-path) against the heads a peer recorded for it in the
    /// peer's audit log (ADR-0021), then exit. Exit status: 0 every checkable witness confirmed
    /// (at least one), 1 a witness contradicted or records missing, 2 nothing checkable or a
    /// log that does not verify.
    #[arg(long, value_name = "PEER_AUDIT_LOG")]
    verify_witnesses: Option<std::path::PathBuf>,

    /// Seconds between offers of this node's audit head to peers (ADR-0021; at least 1).
    #[arg(long, default_value_t = mesh_sync::AUDIT_HEAD_INTERVAL.as_secs())]
    audit_head_secs: u64,

    /// Opt-in external anchor (ADR-0022): write this node's fsynced audit head as a statement
    /// file into this directory, for a separate process to stamp with OpenTimestamps
    /// (scripts/anchor-ots.sh). The node itself contacts nothing. Off unless given.
    #[arg(long, value_name = "DIR")]
    anchor_dir: Option<std::path::PathBuf>,

    /// Seconds between head statements in --anchor-dir, written only when the log grew.
    #[arg(long, default_value_t = 3600)]
    anchor_secs: u64,

    /// Check this node's audit log (--db-path) against the head statements in this directory
    /// (ADR-0022), then exit; exit status as for --verify-witnesses. Bitcoin attestation of the
    /// stamps themselves is checked with `ots verify`.
    #[arg(long, value_name = "DIR")]
    verify_anchors: Option<std::path::PathBuf>,

    /// Address or CIDR that must never be blocked (operator/bastion networks, mesh peers).
    /// Loopback, this node's addresses, default gateways and seed peers are always protected.
    #[arg(long, value_name = "CIDR")]
    never_block: Vec<String>,

    /// Network behind this node (a gateway's inside, a sensor's monitored LAN). Never blocked,
    /// and a detector's alert whose source lies in it blocks the destination instead, as for
    /// this node's own addresses: an alert on an inside host's outbound traffic names the remote
    /// side. Without it every reported source is taken as the remote party.
    #[arg(long, value_name = "CIDR")]
    home_net: Vec<String>,

    /// Group allowed to send commands on the control socket (mode 0660).
    /// Without it the socket is root-only (0600).
    #[arg(long)]
    ipc_group: Option<String>,

    /// Drop all IPv4 fragments in XDP (default: fragments pass, subject to the blocklist).
    #[arg(long)]
    drop_ipv4_fragments: bool,

    /// TCP port whose connection attempts (SYN without ACK) XDP records as trap hits
    /// (`KERNEL_DROP_NOTIFY|…|Reason:6`, never a block); 0: none. 80, 443 and the operator SSH
    /// port pass before the trap is looked at.
    #[arg(long, default_value_t = 44333)]
    xdp_trap_port: u16,

    /// Control socket for local tools (trident_trap uses INTERDICT_IPC_SOCKET to find it).
    /// Under systemd use a RuntimeDirectory, e.g. /run/interdict/interdict.sock.
    #[arg(long, default_value = "/run/interdict.sock")]
    ipc_socket: String,

    /// Lifetime of a first dynamic block (trap, IPC, mesh) in seconds; repeats within 24 h
    /// double it up to --block-ttl-max. 0 makes dynamic blocks permanent. --block is always permanent.
    #[arg(long, default_value = "900")]
    block_ttl: u64,

    #[arg(long, default_value = "86400")]
    block_ttl_max: u64,

    /// Serve Prometheus metrics at http://<addr>/metrics (e.g. 127.0.0.1:9469). Off by default.
    #[arg(long, value_name = "ADDR")]
    metrics_bind: Option<std::net::SocketAddr>,

    /// Operator control socket (BAN_IP, UNBAN_IP, FLUSH_BANS) used by interdict-ctl.
    /// Kept apart from --ipc-socket so traps cannot lift bans.
    #[arg(long, default_value = "/run/interdict-control.sock")]
    control_socket: String,

    /// Group allowed to use the control socket (0660); without it root-only (0600).
    #[arg(long)]
    control_group: Option<String>,

    /// XDP attach mode: `native` (driver, fastest; fails if the NIC driver lacks XDP),
    /// `generic` (SKB mode, works everywhere, much slower), or `auto` (kernel's choice).
    #[arg(long, value_enum, default_value = "auto")]
    xdp_mode: XdpMode,

    /// `drop` enforces decisions. `observe` (pilot phase 0) makes every decision, writes the
    /// audit and counts what XDP would drop (`interdict_xdp_observed_packets_total`, and each
    /// block's outcome), but drops nothing.
    #[arg(long, value_enum, default_value = "drop")]
    enforce: Enforce,

    /// One detector source's mode, `NAME=observe` or `NAME=drop` (ADR-0035), repeatable, at
    /// most 16 names. A block only observing sources hold lets its packets pass and counts
    /// them, and stays off the mesh and FlowSpec. `--enforce observe` overrides every source.
    #[arg(long = "source-mode", value_parser = parse_source_mode)]
    source_mode: Vec<(String, Enforce)>,

    /// The mode of every source `--source-mode` does not name (ADR-0035).
    #[arg(long, value_enum, default_value = "drop")]
    source_mode_default: Enforce,

    /// The per-source mode table the store's compiler writes (ADR-0037), read at start and on
    /// `RELOAD_SOURCE_MODES`. Its entries override `--source-mode` for the names they list. No
    /// file at start means none yet; a file that does not read refuses the start. Needs
    /// `--source-mode-default` beside it: the table lists only sources with a verdict, and
    /// whether one without may drop (`observe`: it may not, ADR-0038) is not left to a default.
    #[arg(long, value_name = "PATH", requires = "source_mode_default")]
    source_modes_file: Option<std::path::PathBuf>,

    /// Rotate the audit log when it reaches this size (bytes); 0 disables rotation.
    #[arg(long, default_value = "104857600")]
    audit_max_bytes: u64,

    /// Rotated audit segments to keep (older ones are deleted).
    #[arg(long, default_value = "10")]
    audit_keep: usize,

    /// Announce every block upstream as a BGP Flowspec "discard source" rule through this
    /// GoBGP CLI binary (the gobgpd it talks to must peer with the upstream routers).
    #[arg(long, value_name = "PATH")]
    flowspec_gobgp: Option<std::path::PathBuf>,

    /// Argument passed to the GoBGP CLI before the command (repeatable), e.g.
    /// --flowspec-gobgp-arg=-p --flowspec-gobgp-arg=50051
    #[arg(long, value_name = "ARG", allow_hyphen_values = true)]
    flowspec_gobgp_arg: Vec<String>,

    /// BGP community `asn:value` marking this node's Flowspec rules (default 64512:<node-id>).
    /// Only rules with it are withdrawn; give every node sharing a gobgpd its own.
    #[arg(long, value_name = "ASN:VALUE")]
    flowspec_community: Option<String>,

    /// Drops per second at which this node reports itself under attack to the mesh.
    #[arg(long, default_value = "1000")]
    attack_drops_per_sec: u64,

    /// Received packets per second above which the node logs (once per crossing) that its
    /// traffic rate is high. A fixed rate threshold, not an anomaly model; it blocks nothing.
    #[arg(long, default_value = "500")]
    rx_rate_alert_pps: f64,

    /// How long an attack report (ATTACK:, e.g. from FastNetMon) keeps this node "under attack"
    /// if the detector never clears it.
    #[arg(long, default_value = "600")]
    attack_report_ttl_secs: u64,

    /// Shortest IPv4 prefix a block may have (wider ones are refused).
    #[arg(long, default_value = "16")]
    min_block_prefix_v4: u8,

    /// Shortest IPv6 prefix a block may have.
    #[arg(long, default_value = "48")]
    min_block_prefix_v6: u8,

    /// Share of live nodes under attack above which the cluster is in a distributed storm;
    /// finite and in [0, 1), anything else is refused at startup.
    #[arg(long, default_value = "0.5", value_parser = cluster_state::parse_storm_threshold)]
    storm_threshold: f64,

    /// Opt-in shadow load observer and telemetry-interval proposal tracking (G4 T4/T5, ADR-0039);
    /// makes no block decision and mutates no live cadence.
    #[arg(long)]
    shadow_load_adapt: bool,
}

/// How often each node reports its load to itself and its mesh peers.
const TELEMETRY_INTERVAL: Duration = Duration::from_millis(common::load::TELEMETRY_INTERVAL_MS);
/// A node silent for longer leaves the cluster view.
const PEER_SILENCE: Duration = Duration::from_millis(common::load::PEER_SILENCE_MS);
/// A peer gets at most one snapshot (answer to SyncRequest) per this long.
const SYNC_COOLDOWN: Duration = Duration::from_secs(5);
/// How often the host's addresses and default gateways are re-read for the never-block policy.
const PROTECTED_REFRESH: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Enforce {
    Drop,
    Observe,
}

/// Whether `--enforce` makes every block only observe (ADR-0018).
fn observes_everything(enforce: Enforce) -> bool {
    enforce == Enforce::Observe
}

impl Enforce {
    fn source_mode(self) -> block_table::SourceMode {
        match self {
            Self::Drop => block_table::SourceMode::Drop,
            Self::Observe => block_table::SourceMode::Observe,
        }
    }
}

/// `NAME=observe|drop` (ADR-0035): NAME is a source as an adapter names it (1 to 64 bytes of
/// letters, digits, `.`, `_`, `-`), and not `other`, the label of sources past the bound.
fn parse_source_mode(text: &str) -> Result<(String, Enforce), String> {
    let (name, mode) = text
        .split_once('=')
        .ok_or_else(|| format!("{text:?}: expected NAME=observe or NAME=drop"))?;
    if !source_modes::is_source_name(name) {
        return Err(format!("{name:?} is not a source name"));
    }
    let mode = match mode {
        "observe" => Enforce::Observe,
        "drop" => Enforce::Drop,
        _ => return Err(format!("{mode:?}: the mode is observe or drop")),
    };
    Ok((name.to_string(), mode))
}

/// What a removed block did, for its BLOCK_OUTCOME (ADR-0035): a node in observe dropped
/// nothing, whatever its sources' modes.
fn outcome_mode(observe_node: bool, modes: block_table::EntryModes) -> &'static str {
    if observe_node {
        "observe"
    } else {
        modes.label()
    }
}

/// The audit records of the configured source modes (ADR-0035), the default last.
fn source_mode_records(named: &[(String, Enforce)], default: Enforce) -> Vec<String> {
    let label = |m: Enforce| m.source_mode().label();
    named
        .iter()
        .map(|(name, mode)| format!("SOURCE_MODE|Source:{}|Mode:{}", name, label(*mode)))
        .chain(std::iter::once(format!(
            "SOURCE_MODE|Source:*|Mode:{}",
            label(default)
        )))
        .collect()
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum XdpMode {
    Auto,
    Native,
    Generic,
}

impl XdpMode {
    /// The attach mode (aya 0.14 `XdpMode`; the same flags as before: 0, DRV, SKB).
    fn flags(self) -> aya::programs::XdpMode {
        match self {
            XdpMode::Auto => aya::programs::XdpMode::Default,
            XdpMode::Native => aya::programs::XdpMode::Driver,
            XdpMode::Generic => aya::programs::XdpMode::Skb,
        }
    }
}

const MAX_IPC_LINE: u64 = 4096;

fn build_block_policy(args: &Args) -> anyhow::Result<BlockPolicy> {
    let mut policy = BlockPolicy::builtin();
    policy.set_min_prefix(args.min_block_prefix_v4, args.min_block_prefix_v6);
    for seed in &args.seed_peer {
        if let Ok(addr) = seed.trim().parse::<std::net::SocketAddr>() {
            policy.protect_ip(addr.ip(), ProtectionReason::MeshSeedPeer);
        }
    }
    let cidr = |flag: &str, raw: &str| -> anyhow::Result<ipnet::IpNet> {
        let raw = raw.trim();
        raw.parse::<ipnet::IpNet>().or_else(|_| {
            raw.parse::<IpAddr>()
                .map(ipnet::IpNet::from)
                .map_err(|_| anyhow::anyhow!("{} '{}' is not an IP address or CIDR", flag, raw))
        })
    };
    for raw in &args.never_block {
        policy.protect(
            cidr("--never-block", raw)?,
            ProtectionReason::OperatorNeverBlock,
        );
    }
    for raw in &args.home_net {
        policy.protect(cidr("--home-net", raw)?, ProtectionReason::HomeNetwork);
    }
    Ok(policy)
}

/// Binds a Unix socket that only root, or members of `gid`, can connect to.
fn bind_private_socket(path: &str, gid: Option<u32>) -> anyhow::Result<tokio::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|e| anyhow::anyhow!("Failed to bind Unix socket at {}: {}", path, e))?;
    match gid {
        Some(gid) => {
            std::os::unix::fs::chown(path, None, Some(gid))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        }
        None => std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?,
    }
    Ok(listener)
}

/// What peers may impose, from the command line; per-peer overrides come from the peers file.
#[derive(Clone, Copy)]
struct PeerLimits {
    default: Envelope,
    quorum: Quorum,
}

/// The lifetimes the table runs with. A ceiling below --block-ttl is raised to it, for this
/// node's own decisions and for what it enforces of a peer's.
fn ttl_policy(args: &Args) -> TtlPolicy {
    TtlPolicy {
        base: Duration::from_secs(args.block_ttl),
        max: Duration::from_secs(args.block_ttl_max.max(args.block_ttl)),
    }
}

impl PeerLimits {
    fn from_args(args: &Args) -> Self {
        Self {
            default: Envelope {
                max_active: args.peer_max_active,
                max_known: args.peer_max_known,
                max_ttl: Duration::from_secs(args.peer_max_ttl.unwrap_or(args.block_ttl_max)),
                min_prefix_v4: 0,
                min_prefix_v6: 0,
            },
            quorum: Quorum {
                k: args.quorum.max(1),
                wide_v4: args.quorum_prefix_v4,
                wide_v6: args.quorum_prefix_v6,
            },
        }
    }

    fn per_peer(&self, trust: &TrustStore) -> std::collections::HashMap<u64, Envelope> {
        trust
            .envelopes()
            .iter()
            .map(|(id, spec)| {
                (
                    *id,
                    Envelope {
                        max_active: spec.max_active.unwrap_or(self.default.max_active),
                        max_known: spec.max_known.unwrap_or(self.default.max_known),
                        max_ttl: spec
                            .max_ttl_secs
                            .map_or(self.default.max_ttl, Duration::from_secs),
                        min_prefix_v4: spec.min_prefix_v4.unwrap_or(self.default.min_prefix_v4),
                        min_prefix_v6: spec.min_prefix_v6.unwrap_or(self.default.min_prefix_v6),
                    },
                )
            })
            .collect()
    }
}

fn resolve_group(name: &str) -> anyhow::Result<u32> {
    let c_name = std::ffi::CString::new(name)?;
    // SAFETY: getgrnam returns a pointer into static storage; we only read gr_gid before any
    // other call could overwrite it.
    let group = unsafe { libc::getgrnam(c_name.as_ptr()) };
    if group.is_null() {
        anyhow::bail!("--ipc-group '{}' does not exist", name);
    }
    Ok(unsafe { (*group).gr_gid })
}

/// Sends this node's shared mesh state to one peer (catch-up on connect, anti-entropy).
async fn send_snapshot<B: block_table::Blocklist>(
    addr: std::net::SocketAddr,
    blocks: &SharedBlockTable<B>,
    registry: &PeerRegistry,
    node_id: u64,
    crypto: &Arc<NodeCrypto>,
) {
    let (claims, retracted) = blocks.lock().await.snapshot(block_table::local_ms());
    let total = claims.len();
    for cmd in mesh_sync::pack_snapshot(node_id, claims, retracted) {
        if let Err(e) = registry.send_to(addr, &cmd, node_id, crypto).await {
            log::warn!("[Mesh] Block sync to {} failed: {:#}", addr, e);
            return;
        }
    }
    registry
        .stats
        .snapshots_sent
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log::info!("[Mesh] Sent {} shared blocks to {}", total, addr);
}

/// Writes the durable part of the table atomically (temp file + rename, mode 0600).
use state_store::{Restore, StateStore};

/// The mesh registry whose replay floors are saved with each state write (MESH-N2); set once
/// the registry exists. Read after the table's durable part is taken, so the floors cover
/// every envelope whose effect that part records.
static REPLAY_FLOORS: std::sync::OnceLock<p2p::PeerRegistry> = std::sync::OnceLock::new();

/// Hands the table's durable part to the state writer if it changed; never waits for the disk.
///
/// The caller's lock comes back still held, for what must follow the copy without another wait.
fn submit_state_of<B: block_table::Blocklist>(
    store: &StateStore,
    table: tokio::sync::OwnedMutexGuard<BlockTable<B>>,
) -> (tokio::sync::OwnedMutexGuard<BlockTable<B>>, Option<u64>) {
    if !table.dirty() {
        return (table, None);
    }
    // RC-2 (ROADMAP 0a): while the writer has not taken the snapshot handed over, a new copy
    // would only replace it unwritten, and copies are spaced (`COPY_SPACING`). The table stays
    // dirty; the next copy covers it, and health counts its wait meanwhile.
    if store.handoff_waiting()
        || store.releasing()
        || !store.copy_due_in(std::time::Instant::now()).is_zero()
    {
        store.left_uncopied(now_ms());
        return (table, None);
    }
    let (table, mut state) = take_copy(store, table);
    if let Some(registry) = REPLAY_FLOORS.get() {
        state.mesh_floors = registry.replay_floors();
    }
    // Clearing dirty, capturing the snapshot and assigning its generation are
    // one ordered handoff. Neither a newer capture nor a clean caller may pass
    // between them. submit does no filesystem work; wait_durable runs after unlock.
    let generation = store.submit(state, now_ms());
    (table, Some(generation))
}

/// [`submit_state_of`] under a lock of its own.
#[cfg(test)]
async fn submit_state<B: block_table::Blocklist>(
    store: &StateStore,
    blocks: &SharedBlockTable<B>,
) -> Option<u64> {
    submit_state_of(store, blocks.clone().lock_owned().await).1
}

/// The durable part copied under the table lock for the writer, its start and length recorded.
/// The store's one copy thread makes it ([`StateStore::copy_for_writer`]), so the lock goes there
/// and comes back still held: what follows the copy is ordered with it as before.
fn take_copy<B: block_table::Blocklist>(
    store: &StateStore,
    mut table: tokio::sync::OwnedMutexGuard<BlockTable<B>>,
) -> (
    tokio::sync::OwnedMutexGuard<BlockTable<B>>,
    block_table::Persisted,
) {
    store.copy_for_writer(move || {
        let state = table.take_persisted_unsorted(block_table::local_ms());
        (table, state)
    })
}

/// Waits (at most `wait`) until this caller's change, made before the call, is on disk.
///
/// One copy per write (RC-2, ROADMAP 0a): a copy is taken only into a free handoff slot, and a
/// generation handed over after the call began covers the change, since a copy is taken and
/// numbered under the table lock the change was made under. Callers waiting together are
/// covered by the first copy after the writer takes the previous one.
async fn persist_now<B: block_table::Blocklist>(
    store: &StateStore,
    blocks: &SharedBlockTable<B>,
    wait: Duration,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let seen = store.submitted();
    store.wait_handoff(wait).await;
    // Spaced copies (`COPY_SPACING`); another caller's or the tick's copy may cover this meanwhile.
    let due = store.copy_due_in(std::time::Instant::now());
    if !due.is_zero() && store.submitted() == seen {
        tokio::time::sleep(due.min(wait.saturating_sub(started.elapsed()))).await;
        store
            .wait_handoff(wait.saturating_sub(started.elapsed()))
            .await;
    }
    let generation = {
        let table = blocks.clone().lock_owned().await;
        let submitted = store.submitted();
        if submitted > seen || !table.dirty() {
            // Covered by a later copy, or by the copy that left the table clean.
            submitted
        } else if !store.copy_due_in(std::time::Instant::now()).is_zero() {
            // The spacing outlasts `wait` (Codex finding 273bcf5d on #83): copying now would
            // break it. Unknown, not durable; the table stays dirty for the next copy.
            store.left_uncopied(now_ms());
            return Err(format!(
                "not yet durable after {} ms (the next copy is not due yet)",
                wait.as_millis()
            ));
        } else if !store.handoff_waiting() {
            let (_table, mut state) = take_copy(store, table);
            if let Some(registry) = REPLAY_FLOORS.get() {
                state.mesh_floors = registry.replay_floors();
            }
            store.submit(state, now_ms())
        } else {
            // The writer has not taken the last handoff within `wait`: unknown, not durable.
            store.left_uncopied(now_ms());
            return Err(format!(
                "not yet durable after {} ms (the state writer is behind)",
                wait.as_millis()
            ));
        }
    };
    if generation == 0 {
        return Ok(());
    }
    store
        .wait_durable(generation, wait.saturating_sub(started.elapsed()))
        .await
}

/// [`persist_now`] for a node that stops: the file is written again with the times as of now.
async fn persist_last<B: block_table::Blocklist>(
    store: &StateStore,
    blocks: &SharedBlockTable<B>,
    wait: Duration,
) -> Result<(), String> {
    blocks.lock().await.renew_times();
    persist_now(store, blocks, wait).await
}

async fn push_telemetry(msg: &str) {
    let telemetry_socket = "/run/interdict_telemetry.sock";
    if let Ok(mut stream) = tokio::net::UnixStream::connect(telemetry_socket).await {
        let _ = stream.write_all(msg.as_bytes()).await;
        let _ = stream.flush().await;
    }
}

type SharedBlockTable<B = block_table::KernelBlocklist> = Arc<tokio::sync::Mutex<BlockTable<B>>>;

/// Open connections per local socket (F11): a local producer cannot make the node spawn tasks
/// without bound, and idle connections are closed.
const IPC_MAX_CONNS: usize = 64;
const IPC_IDLE: Duration = Duration::from_secs(300);
/// Lines a detector connection may send per second (and as a burst), and all of them together.
/// A new block costs a signature and a broadcast (~0.2 ms); past the budget the reader waits,
/// so a flooding adapter is slowed by its socket, and every line is still handled (ADR-0013).
const IPC_LINES_PER_SEC: f64 = 1_000.0;
const IPC_LINE_BURST: f64 = 5_000.0;
const IPC_TOTAL_PER_SEC: f64 = 2_000.0;
const IPC_TOTAL_BURST: f64 = 20_000.0;
/// Operator commands per second (and burst) per control connection.
const CONTROL_LINES_PER_SEC: f64 = 50.0;
const CONTROL_LINE_BURST: f64 = 500.0;
const CONTROL_MAX_CONNS: usize = 16;
/// Targets listed per LIST_BANS reply.
const LIST_BANS_MAX: usize = 4096;
const CONTROL_IDLE: Duration = Duration::from_secs(60);

fn ip_tag(net: IpNet) -> &'static str {
    family_tag(&net)
}

fn ttl_label(ttl: Option<Duration>) -> String {
    match ttl {
        Some(d) => format!("{}s", d.as_secs()),
        None => "permanent".to_string(),
    }
}

/// What became of a local block request; each outcome has its own audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enforcement {
    Enforced,
    Refused,
    /// Recorded, but the kernel map refused it for now; retried every second.
    Pending,
    /// The same detector event was already acted on (a replay): nothing changed.
    Duplicate,
}

impl Enforcement {
    /// Index into `detections::RESULTS`.
    fn result_index(&self) -> usize {
        match self {
            Enforcement::Enforced => 0,
            Enforcement::Pending => 1,
            Enforcement::Refused => 2,
            Enforcement::Duplicate => 3,
        }
    }

    /// The `Action:` a trap hit records.
    fn trap_action(self) -> &'static str {
        match self {
            Enforcement::Enforced => "EnforcedDrop",
            Enforcement::Refused => "Refused",
            Enforcement::Pending => "Pending",
            Enforcement::Duplicate => "Duplicate",
        }
    }
}

/// The node-wide mesh envelope for this peers file (ADR-0013): no limit caps the sum of the
/// per-connection limits, so the operator sees what the peers file allows.
fn log_inbound_budget(peers: usize) {
    let (frames, bytes, cpu) = p2p::inbound_worst_case(peers);
    log::info!(
        "[Resources] {} pinned peers at their full limits: {:.0} frames/s, {:.0} MiB/s inbound, {:.2} core verifying",
        peers,
        frames,
        bytes / (1024.0 * 1024.0),
        cpu
    );
}

/// What a decoy port needs to act on a connection.
struct TrapCtx<B: block_table::Blocklist = block_table::KernelBlocklist> {
    blocks: SharedBlockTable<B>,
    db: Arc<SentinelDb>,
    registry: PeerRegistry,
    node_id: u64,
    crypto: Arc<NodeCrypto>,
    policy: PolicyHandle,
}

/// A connection to a decoy port: the address is blocked under the source `trap`, and recorded.
async fn trap_hit<B: block_table::Blocklist>(port: u16, ip: std::net::IpAddr, c: &TrapCtx<B>) {
    log::warn!(
        "[TRAP HIT] Unauthorized connection on port {} from {}",
        port,
        ip
    );
    let reason = format!("Decoy TCP trap hit on port {}", port);
    let outcome = enforce_block_local(
        host(ip),
        &reason,
        &c.blocks,
        &c.db,
        &c.registry,
        c.node_id,
        &c.crypto,
        &c.policy,
        Detection {
            source: detections::TRAP,
            ..Detection::default()
        },
    )
    .await;
    c.db.append(format!(
        "TRAP_HIT|Port:{}|IP:{}|Action:{}",
        port,
        ip,
        outcome.trap_action()
    ));
    let telemetry_msg = format!(
        "DB_LOG:NODE={}|TIER=Tier1BotTarpit|IP={}|VEC={}\n",
        c.node_id, ip, reason
    );
    push_telemetry(&telemetry_msg).await;
}

/// What a detector said about its decision, beyond the target (ADR-0009, ADR-0019).
#[derive(Clone, Copy, Default)]
struct Detection<'a> {
    /// Who asked, for `interdict_detections_total` (a detector's name, `trap`, `telemetry`).
    source: &'a str,
    /// (source, event id): acted on once; the source can take it back.
    event: Option<(&'a str, &'a str)>,
    /// The source's own duration (`;ttl=`).
    requested: Option<Duration>,
}

/// Decides and enforces a local block. The decision is counted under its source as soon as it
/// is made, before any network await: a cancelled publication does not uncount it.
#[allow(clippy::too_many_arguments)]
async fn enforce_block_local<B: block_table::Blocklist>(
    target: IpNet,
    reason: &str,
    blocks: &SharedBlockTable<B>,
    sntl_db: &Arc<SentinelDb>,
    registry: &PeerRegistry,
    node_id: u64,
    node_crypto: &Arc<NodeCrypto>,
    policy: &PolicyHandle,
    detection: Detection<'_>,
) -> Enforcement {
    let Detection {
        source,
        event,
        requested,
    } = detection;
    let counted = |outcome: Enforcement| {
        detections::record(source, outcome.result_index());
        outcome
    };
    let ip = block_table::canonical(target);
    let shown = show(&ip);
    // The decision time is read, and the decision record submitted, under the
    // table lock, so audit order is lock order and no tick applied a later time first.
    let mut table = blocks.lock().await;
    // The policy too: the host refresh replaces it and rechecks the table under this lock, so
    // a check before the lock could add an address that has been protected since.
    if let Err(why) = policy.current().check_net(ip) {
        log::error!(
            "[Local Security] Refusing to block {} ({}) | Requested for: {}",
            shown,
            why,
            reason
        );
        sntl_db.append(format!(
            "BLOCK_REFUSED|IP:{}|Protected:{}|Reason:{}",
            shown, why, reason
        ));
        return counted(Enforcement::Refused);
    }
    let now = block_table::local_ms();
    // Replay context (ADR-0016): the exact decision time and the event id go into every
    // decision record; the audit record's own timestamp is when it was written.
    let mut context = format!(
        "At:{}|Event:{}",
        now,
        event
            .map(|(source, id)| format!("{}/{}", source, id))
            .unwrap_or_else(|| "-".into())
    );
    if let Some(r) = requested {
        context.push_str(&format!("|Ttl:{}", r.as_secs()));
    }
    // One step under the table lock (event, strike and claim together, so no state save sees
    // one without the others); the same step audit replay takes (ADR-0016).
    let was_withheld = table.withholds(ip);
    let detected = table.detect_from(ip, reason, now, Some(source), event, requested);
    // An own claim only observing sources hold stays off the mesh (ADR-0035); one a dropping
    // source joins now is offered then, though it is not new.
    let shares_own = table.offers_own(ip, now);
    let added = match detected {
        block_table::Detected::Duplicate => {
            // The exact wording is an operator-facing contract (xdp-smoke greps it).
            let (source, id) = event.unwrap_or_default();
            log::info!(
                "[Local Security] {} event {} for {} already handled",
                source,
                id,
                shown
            );
            sntl_db.append(format!("SIGNAL_DUPLICATE|IP:{}|{}", shown, context));
            return counted(Enforcement::Duplicate);
        }
        block_table::Detected::Added(added) => added,
        block_table::Detected::Refused(why) => {
            static REFUSED: log_gate::LogGate = log_gate::LogGate::new(10_000);
            if let Some(held) = REFUSED.pass_refusal(why, now) {
                log::error!(
                    "[Local Security] Not blocking {}: {} ({} more like it since the last line, each in the event log as BLOCK_REFUSED)",
                    shown,
                    why,
                    held
                );
            }
            sntl_db.append(format!(
                "BLOCK_REFUSED|IP:{}|Why:{}|Reason:{}|{}",
                shown, why, reason, context
            ));
            return counted(Enforcement::Refused);
        }
    };
    let ttl = added.ttl;
    let claim = if added.new { "new" } else { "merged" };
    // A new claim is shared either way: peers can enforce it even if this node's map is full.
    // A repeat merged into the running claim is not signed and sent again (peers have it).
    // Observe mode keeps own claims off the mesh (ADR-0018): peers in drop mode would enforce.
    let outcome = counted(match added.applied {
        Ok(()) => {
            log::warn!(
                "[Local Security] Dynamic block enforced in XDP: {} for {} | Reason: {}",
                shown,
                ttl_label(ttl),
                reason
            );
            sntl_db.append(format!(
                "DYNAMIC_BLOCK_{}|IP:{}|TTL:{}|Reason:{}|Enforced|Claim:{}|{}",
                ip_tag(ip),
                shown,
                ttl_label(ttl),
                reason,
                claim,
                context
            ));

            Enforcement::Enforced
        }
        Err(e) => {
            static INSERT_FAILED: log_gate::LogGate = log_gate::LogGate::new(10_000);
            if let Some(held) = INSERT_FAILED.pass(block_table::local_ms()) {
                log::error!(
                    "[Local Security] Failed to insert {} into eBPF: {:?}; retried every second ({} more like it since the last line, each in the event log as BLOCK_PENDING)",
                    shown,
                    e,
                    held
                );
            }
            sntl_db.append(format!(
                "BLOCK_PENDING|IP:{}|TTL:{}|Error:{:?}|Reason:{}|Claim:{}|{}",
                shown,
                ttl_label(ttl),
                e,
                reason,
                claim,
                context
            ));
            Enforcement::Pending
        }
    });
    // In flight from here until it is queued: no digest goes ahead of it (review of #99, F1).
    let publication =
        ((added.new || was_withheld) && shares_own).then(|| table.begin_publication());
    drop(table);
    // Mutation and audit submission share one poll. Shutdown may cancel publication or
    // the reply afterwards; a missing ACK is not evidence that the decision was refused.
    if let Some(publication) = publication {
        let broadcast_cmd = MeshCommand::Claim { claim: added.claim };
        let _ = registry
            .broadcast(&broadcast_cmd, node_id, node_crypto)
            .await;
        drop(publication);
    }
    if outcome == Enforcement::Enforced {
        push_telemetry(&enforced_telemetry(node_id, &shown, reason)).await;
    }
    outcome
}

/// Queues this node's digest (ADR-3) in the urgent queue, hashed and queued under the table lock
/// (RC-2 finding 4, ADR-0013 amendment 2026-12-04). Not while a publication of its own claims or
/// retractions is in flight: that change is in the hash but not yet queued, and a peer reading
/// the digest first would ask for a whole table (review of #99, F1). Returns whether it was
/// queued; the tick tries again at its next turn. Peers that announced `settled-digest` get a
/// [`MeshCommand::SettledDigest`], the others a `Digest`; each is hashed only if someone reads it.
async fn queue_digest_of<B: block_table::Blocklist>(
    table: &BlockTable<B>,
    registry: &PeerRegistry,
    node_id: u64,
    crypto: &NodeCrypto,
) -> bool {
    if table.publication_in_flight() {
        return false;
    }
    let now = block_table::local_ms();
    let (settled, plain) = registry.announced(p2p::FEATURE_SETTLED_DIGEST).await;
    if settled {
        let (at_ms, digest) = table.settled_digest(now);
        let cmd = MeshCommand::SettledDigest {
            issuer: node_id,
            at_ms,
            digest,
        };
        let _ = registry.broadcast(&cmd, node_id, crypto).await;
    }
    if plain {
        let digest = table.digest(now);
        let cmd = MeshCommand::Digest {
            issuer: node_id,
            digest,
        };
        let _ = registry.broadcast(&cmd, node_id, crypto).await;
    }
    true
}

/// [`queue_digest_of`] under a lock of its own.
#[cfg(test)]
pub(crate) async fn queue_own_digest<B: block_table::Blocklist>(
    blocks: &SharedBlockTable<B>,
    registry: &PeerRegistry,
    node_id: u64,
    crypto: &NodeCrypto,
) -> bool {
    let table = blocks.lock().await;
    queue_digest_of(&table, registry, node_id, crypto).await
}

/// What the metrics say about the table, read in one pass under the caller's lock.
fn read_table<B: block_table::Blocklist>(table: &BlockTable<B>, snapshot: &mut metrics::Snapshot) {
    let now = block_table::local_ms();
    (snapshot.blocks_active_v4, snapshot.blocks_active_v6) = table.active_by_family();
    snapshot.blocks_capacity = common::BLOCKLIST_CAPACITY as usize;
    snapshot.blocks_pending = table.pending();
    snapshot.blocks_pending_oldest_secs = table.oldest_pending(now).as_secs_f64();
    (snapshot.event_ids_remembered, snapshot.event_ids_evicted) = table.event_memory();
    snapshot.detector_retractions = table.detector_retractions();
    snapshot.peer_retraction_overflow = table.peer_retraction_overflow();
    snapshot.retractions_refused_below_reserve = table.retractions_refused_below_reserve();
    (
        snapshot.retraction_records_own,
        snapshot.retraction_records_peer,
    ) = table.retraction_records_by_scope();
    snapshot.lease_records = table.lease_records();
    snapshot.settle_backlog = table.settle_backlog();
    snapshot.detections = detections::rows();
    snapshot.peer_claims = detections::peer_rows();
    (snapshot.strikes_remembered, snapshot.strikes_evicted) = table.strike_memory();
    snapshot.claims_waiting = table.waiting_claims(now);
}

/// The startup warning naming pinned peers the peers file binds to no address (ADR-0027).
fn unbound_peers_warning(trust: &TrustStore) -> Option<String> {
    let unbound = trust.unbound();
    (!unbound.is_empty()).then(|| {
        format!(
            "[P2P] Peers {:?} have no \"address\" in the peers file: a handshake relayed by another \
             peer can authenticate as them (ADR-0027). Bind each to its WireGuard tunnel address.",
            unbound
        )
    })
}

/// What an enforced local block tells the operator: the ban (`DROP_IMMEDIATE`) and an alert.
/// A block is not a trap hit: its tier is `LocalBlock`, which no trap tier counter takes
/// (OPERATOR-T1: an unknown tier stays alert-visible). A trap hit reports its own tier.
fn enforced_telemetry(node_id: u64, shown: &str, reason: &str) -> String {
    format!(
        "DROP_IMMEDIATE:{}\nDB_LOG:NODE={}|TIER=LocalBlock|IP={}|VEC={}\n",
        shown, node_id, shown, reason
    )
}

/// Build the first FlowSpec intent before its worker can run. Called after static
/// blocks and state restoration; later publications use the same applied set.
fn flowspec_channel<B: block_table::Blocklist>(
    blocks: &BlockTable<B>,
) -> (
    watch::Sender<std::collections::HashSet<IpNet>>,
    watch::Receiver<std::collections::HashSet<IpNet>>,
) {
    watch::channel(blocks.acting_ips())
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    log::info!("interdictd {}", env!("SOKOL_VERSION"));

    if let Some(path) = &args.replay {
        std::process::exit(replay::print_report(path, env!("SOKOL_BUILD_ID")));
    }
    if let Some(dir) = &args.verify_anchors {
        std::process::exit(audit_anchor::print_report(
            std::path::Path::new(&args.db_path),
            dir,
            args.node_id,
        ));
    }
    if let Some(peer_log) = &args.verify_witnesses {
        std::process::exit(audit_witness::print_report(
            std::path::Path::new(&args.db_path),
            peer_log,
            args.node_id,
        ));
    }

    let node_crypto = Arc::new(NodeCrypto::load_or_create(&args.key_file)?);
    if args.print_public_key {
        println!("{}", node_crypto.public_key_hex());
        return Ok(());
    }

    // ADR-0037: the compiler's table, read once here, before the kernel is touched; its entries override --source-mode.
    let file_modes: Vec<source_modes::Entry> = match &args.source_modes_file {
        None => Vec::new(),
        Some(path) => match source_modes::read(path) {
            Ok(Some(entries)) => entries,
            Ok(None) => {
                log::warn!(
                    "[Startup] --source-modes-file {} does not exist yet: --source-mode alone sets the modes",
                    path.display()
                );
                Vec::new()
            }
            Err(e) => anyhow::bail!("--source-modes-file: {e}"),
        },
    };
    let trust_store = match &args.peers_file {
        Some(path) => TrustStore::load(path)?,
        None => {
            log::warn!(
                "[P2P] No --peers-file given: mesh messages from all peers will be rejected."
            );
            TrustStore::default()
        }
    };
    log_inbound_budget(trust_store.len());
    if let Some(warning) = unbound_peers_warning(&trust_store) {
        log::warn!("{}", warning);
    }

    // The static part (built-in ranges, seeds, --never-block) plus the host's own addresses and
    // gateways, which are re-read while the node runs (the protected set follows the host).
    let base_policy = build_block_policy(&args)?;
    let (host_view, host_read) = match HostView::discover() {
        Ok(view) => (view, true),
        Err(e) => {
            log::error!(
                "[BlockPolicy] Cannot read this host's addresses ({}); they are not protected \
                 until a read succeeds; node is DEGRADED",
                e
            );
            (HostView::default(), false)
        }
    };
    let block_policy = PolicyHandle::new(base_policy.with_host(&host_view));
    let host_read_ok = Arc::new(std::sync::atomic::AtomicBool::new(host_read));
    let attack_reports = Arc::new(std::sync::Mutex::new(attack_reports::AttackReports::new(
        Duration::from_secs(args.attack_report_ttl_secs),
    )));
    let ipc_gid = args.ipc_group.as_deref().map(resolve_group).transpose()?;
    let control_gid = args
        .control_group
        .as_deref()
        .map(resolve_group)
        .transpose()?;

    log::info!(
        "Initializing interdictd on interface: {} [Node ID: {}]",
        args.interface,
        args.node_id
    );

    let rotation = (args.audit_max_bytes > 0).then_some(Rotation {
        max_bytes: args.audit_max_bytes,
        keep: args.audit_keep,
    });
    let sntl_db = Arc::new(SentinelDb::init(&args.db_path, rotation)?);
    let ttl_policy = ttl_policy(&args);
    // Opens this run in the audit log with what its decisions depend on (ADR-0016).
    sntl_db.append(
        replay::StartContext {
            build: env!("SOKOL_BUILD_ID").to_string(),
            node: args.node_id,
            ttl_base_secs: ttl_policy.base.as_secs(),
            ttl_max_secs: ttl_policy.max.as_secs(),
        }
        .record(),
    );

    // The node embeds the compiled XDP object and cannot be built without it. Unit tests never
    // load it, so they build without bpf-linker (`cargo test --bins`; review 2026-10-05 W4.3).
    #[cfg(test)]
    let mut bpf = Ebpf::load(&[])?;

    #[cfg(all(debug_assertions, not(test)))]
    let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/bpfel-unknown-none/debug/ebpf-probe"
    )))?;

    #[cfg(all(not(debug_assertions), not(test)))]
    let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/bpfel-unknown-none/release/ebpf-probe"
    )))?;

    let prog_mut = bpf
        .program_mut(XDP_PROGRAM)
        .ok_or_else(|| anyhow::anyhow!("Critical: program {XDP_PROGRAM} not found in ELF"))?;
    let program: &mut Xdp = prog_mut.try_into()?;
    program.load()?;

    let mut config_flags = 0u32;
    if args.drop_ipv4_fragments {
        config_flags |= common::config_flags::DROP_IPV4_FRAGMENTS;
    }
    if args.enforce == Enforce::Observe {
        config_flags |= common::config_flags::OBSERVE_ONLY;
        log::warn!(
            "[Enforce] OBSERVE mode: decisions are made and recorded, nothing is dropped; \
             interdict_xdp_observed_packets_total counts what would have been"
        );
    }
    sntl_db.append(format!(
        "ENFORCE_MODE|Mode:{}",
        if args.enforce == Enforce::Observe {
            "observe"
        } else {
            "drop"
        }
    ));
    for record in source_mode_records(&args.source_mode, args.source_mode_default) {
        sntl_db.append(record);
    }
    for record in source_modes::start_records(&file_modes) {
        sntl_db.append(record);
    }
    {
        let map = bpf
            .take_map("TRAP_PORT")
            .ok_or_else(|| anyhow::anyhow!("TRAP_PORT map missing"))?;
        let mut trap = Array::<MapData, u32>::try_from(map)?;
        trap.set(0, u32::from(args.xdp_trap_port), 0)?;
    }
    let defense = {
        let config_map = bpf
            .take_map("CONFIG")
            .ok_or_else(|| anyhow::anyhow!("CONFIG map missing"))?;
        let config = Array::<MapData, u32>::try_from(config_map)?;
        let defense = Arc::new(defense::Defense::new(config, config_flags, args.storm_mode));
        defense.set(false)?;
        defense
    };

    let prog_mut = bpf
        .program_mut(XDP_PROGRAM)
        .ok_or_else(|| anyhow::anyhow!("Critical: program {XDP_PROGRAM} not found in ELF"))?;
    let program: &mut Xdp = prog_mut.try_into()?;
    // `auto` means: driver (native) mode where the driver takes it, otherwise generic. A driver
    // can support XDP and still refuse it on a given device (virtio_net whose host enforces
    // checksum/GRO offloads, e.g. Apple Virtualization): without the fallback the node would not
    // start at all there.
    let attach = |program: &mut Xdp, mode: XdpMode| {
        program.attach(&args.interface, mode.flags()).map_err(|e| {
            anyhow::anyhow!(
                "XDP attach to {} in {:?} mode failed: {}",
                args.interface,
                mode,
                e
            )
        })
    };
    let (_link, xdp_mode) = match args.xdp_mode {
        XdpMode::Auto => match attach(program, XdpMode::Native) {
            Ok(link) => (link, XdpMode::Native),
            Err(e) => {
                log::warn!(
                    "{:#}; falling back to generic mode (slower: packets reach XDP after the \
                     kernel has built its buffers). The kernel log names the driver's reason.",
                    e
                );
                (attach(program, XdpMode::Generic)?, XdpMode::Generic)
            }
        },
        mode => (attach(program, mode)?, mode),
    };
    log::info!(
        "XDP program successfully locked and attached to interface: {} (mode: {:?})",
        args.interface,
        xdp_mode
    );

    let blocklist_v4_data = bpf
        .take_map("BLOCKLIST_V4")
        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST_V4 missing"))?;
    let blocklist_v4_trie = LpmTrie::<MapData, [u8; 4], u32>::try_from(blocklist_v4_data)?;

    let blocklist_v6_data = bpf
        .take_map("BLOCKLIST_V6")
        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST_V6 missing"))?;
    let blocklist_v6_trie = LpmTrie::<MapData, [u8; 16], u32>::try_from(blocklist_v6_data)?;
    let block_hits = PerCpuArray::<MapData, u64>::try_from(
        bpf.take_map("BLOCK_HITS")
            .ok_or_else(|| anyhow::anyhow!("BLOCK_HITS missing"))?,
    )?;
    // N03: the per-CPU numbers multiply with this machine's CPU count.
    let possible_cpus =
        aya::util::nr_cpus().map_err(|(what, e)| anyhow::anyhow!("{}: {}", what, e))?;
    let online_cpus = aya::util::online_cpus()
        .map(|c| c.len())
        .unwrap_or(possible_cpus);
    log::info!(
        "[Resources] {} possible / {} online CPUs: {}",
        possible_cpus,
        online_cpus,
        common::resource_estimate(possible_cpus, online_cpus)
            .iter()
            .map(|(what, n)| format!("{} {}", what, n))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let blocks: SharedBlockTable = Arc::new(tokio::sync::Mutex::new(BlockTable::new(
        blocklist_v4_trie,
        blocklist_v6_trie,
        block_hits,
        aya::util::nr_cpus().map_err(|(what, e)| anyhow::anyhow!("{}: {}", what, e))?,
        ttl_policy,
        args.node_id,
    )));
    let peer_limits = PeerLimits::from_args(&args);
    {
        let mut table = blocks.lock().await;
        table.configure_peers(
            peer_limits.default,
            peer_limits.per_peer(&trust_store),
            peer_limits.quorum,
            block_table::local_ms(),
        );
        table.set_pinned(trust_store.node_ids(), block_table::local_ms());
        // ADR-0018: an observing node keeps its own decisions off the mesh.
        table.set_share_own(args.enforce == Enforce::Drop);
        // ADR-0035: each source's mode, set before the restore so saved reasons take theirs.
        let cli: Vec<(String, block_table::SourceMode)> = args
            .source_mode
            .iter()
            .map(|(name, mode)| (name.clone(), mode.source_mode()))
            .collect();
        let named = source_modes::merged(&cli, &file_modes);
        table
            .set_source_modes(&named, args.source_mode_default.source_mode())
            .map_err(|e| anyhow::anyhow!("--source-mode and --source-modes-file: {e}"))?;
        if let Some(file) = &args.source_modes_file {
            table.set_modes_config(source_modes::Config {
                file: file.clone(),
                cli,
            });
        }
    }
    let state_file = args
        .state_file
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(format!("{}.blocks.json", args.db_path)));
    let state_store = Arc::new(StateStore::new(state_file.clone()));
    let mut producers = shutdown::Producers::new();
    let mesh_worker_health = metrics::WorkerHealth::default();
    let kernel_worker_health = metrics::WorkerHealth::default();

    let stats_map_data = bpf
        .take_map("STATS")
        .ok_or_else(|| anyhow::anyhow!("STATS map missing"))?;
    let stats_map = PerCpuArray::<MapData, BpfPacketStats>::try_from(stats_map_data)?;

    if let Some(events_map_data) = bpf.take_map("EVENTS") {
        match RingBuf::try_from(events_map_data) {
            // SAFETY: the RingBuf owns its MapData, whose fd is an OwnedFd that is never replaced, so
            // `as_raw_fd()` names the same open descriptor until the AsyncFd drops the RingBuf
            // (RUSTSEC-2026-0386: `AsyncFd::new` no longer states this obligation).
            Ok(ring_buf) => match unsafe { AsyncFd::register(ring_buf) } {
                Ok(mut async_fd) => {
                    let worker = kernel_worker_health.clone();
                    worker.set(metrics::WorkerState::Running);
                    let db_events = sntl_db.clone();
                    let node_id_ev = args.node_id;
                    producers.spawn(async move {
                        log::info!(
                            "[eBPF RingBuf] Active consumer loop attached for kernel drop events."
                        );
                        loop {
                            match async_fd.readable_mut().await {
                                Ok(mut guard) => {
                                    let rb = guard.get_inner_mut();

                                    while let Some(item) = rb.next() {
                                        if let Some(log_msg) = kernel_events::audit_line(&item) {
                                            db_events.append(log_msg.clone());

                                            let telemetry_msg =
                                                kernel_events::telemetry_line(node_id_ev, &log_msg);
                                            push_telemetry(&telemetry_msg).await;
                                        }
                                    }
                                    guard.clear_ready();
                                }
                                Err(e) => {
                                    worker.set(metrics::WorkerState::Failed);
                                    log::error!(
                                        "[eBPF RingBuf] Failed to get readable guard: {}",
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    kernel_worker_health.set(metrics::WorkerState::Failed);
                    log::error!(
                        "[eBPF RingBuf] Failed to wrap ring buffer in AsyncFd: {}",
                        e
                    );
                }
            },
            Err(e) => {
                kernel_worker_health.set(metrics::WorkerState::Failed);
                log::error!(
                    "[eBPF RingBuf] Failed to create RingBuf from map data: {}",
                    e
                );
            }
        }
    } else {
        kernel_worker_health.set(metrics::WorkerState::Failed);
    }

    for ip_str in &args.block {
        let clean_str = ip_str.trim();
        if let Some(ip) = parse_target(clean_str) {
            if let Err(why) = block_policy.current().check_net(ip) {
                anyhow::bail!("--block {} refused ({})", show(&ip), why);
            }
            blocks
                .lock()
                .await
                .add_local(ip, ClaimKind::Static, "--block", block_table::local_ms())
                .map_err(|why| anyhow::anyhow!("--block {}: {}", show(&ip), why))?
                .applied?;
            sntl_db.append(format!(
                "STATIC_BLOCK_{}|IP:{}|Action:XDP_DROP",
                ip_tag(ip),
                show(&ip)
            ));
            log::info!(
                "[STATIC BLOCK] Enforced permanent block for CLI IP: {}",
                show(&ip)
            );
        } else {
            log::error!(
                "[STATIC BLOCK] Invalid CLI --block IP argument: '{}'",
                ip_str
            );
        }
    }

    // R27-04: a state file that cannot be restored is not a first start. Its bytes are kept, and
    // the node stays DEGRADED until the operator accepts the loss (ACCEPT_STATE_LOSS).
    let mut saved_floors = Vec::new();
    let restore = match state_store.read() {
        Ok(None) => Restore::Fresh,
        Ok(Some(mut state)) => {
            saved_floors = std::mem::take(&mut state.mesh_floors);
            let (restored, refused) = blocks.lock().await.restore(
                state,
                |net| block_policy.current().check_net(net).is_ok(),
                block_table::local_ms(),
            );
            log::warn!(
                "[State] Restored {} of this node's blocks from {} ({} refused)",
                restored,
                state_file.display(),
                refused
            );
            sntl_db.append(format!(
                "STATE_RESTORED|Blocks:{}|Refused:{}",
                restored, refused
            ));
            Restore::Restored { restored, refused }
        }
        Err(failed) => {
            if let Restore::Failed { why, kept } = &failed {
                log::error!(
                    "[State] Restore failed: {}; bytes kept at {}. Running without this node's \
                     earlier decisions and lifts; node is DEGRADED until ACCEPT_STATE_LOSS",
                    why,
                    kept.as_ref()
                        .map(|k| k.display().to_string())
                        .unwrap_or_else(|| "(not kept)".into())
                );
                sntl_db.append(format!("STATE_RESTORE_FAILED|Why:{}", why));
            }
            failed
        }
    };
    state_store.set_restore(restore);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shutdown_tx_ctrlc = shutdown_tx.clone();

    ctrlc::set_handler(move || {
        log::warn!("SIGINT/SIGTERM received. Teardown initiated...");
        let _ = shutdown_tx_ctrlc.send(true);
    })?;

    // Envelopes stamped before this start are refused: the previous process may have accepted
    // them and its nonces are gone (MESH-N1); an honest peer whose clock is behind can be
    // refused for up to MAX_CLOCK_SKEW_MS. The floors it saved refuse, per sender, what it
    // accepted with a later stamp, up to its last state write (MESH-N2).
    let peer_registry = PeerRegistry::new(trust_store)
        .with_startup_fence(p2p::now_ms())
        .with_saved_floors(&saved_floors);
    let _ = REPLAY_FLOORS.set(peer_registry.clone());
    let (mesh_cmd_tx, mesh_cmd_rx) = mpsc::channel::<MeshCommand>(1000);
    // This node's own detections and storm latch; never on the wire (review 2026-10-05 W3.2).
    let (local_cmd_tx, local_cmd_rx) = mpsc::channel::<mesh_sync::LocalCommand>(1000);

    let p2p_bind_addr: std::net::SocketAddr = args
        .p2p_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid --p2p-bind address '{}': {}", args.p2p_bind, e))?;

    let p2p_network = P2PNetwork::new(
        p2p_bind_addr,
        args.node_id,
        node_crypto.clone(),
        mesh_cmd_tx.clone(),
        100,
        shutdown_rx.clone(),
        peer_registry.clone(),
    )
    .with_health(mesh_worker_health.clone());

    producers.spawn(async move {
        if let Err(e) = p2p_network.run().await {
            log::error!("[P2P] Network listener failed: {:?}", e);
        }
    });

    for seed in &args.seed_peer {
        if let Ok(seed_addr) = seed.trim().parse::<std::net::SocketAddr>() {
            let reg_clone = peer_registry.clone();
            let tx_clone = mesh_cmd_tx.clone();
            let crypto_clone = node_crypto.clone();
            let node_id = args.node_id;

            log::info!("[P2P] Maintaining connection to seed peer: {}", seed_addr);
            producers.spawn(maintain_peer_connection(
                seed_addr,
                node_id,
                crypto_clone,
                reg_clone,
                tx_clone,
            ));
        }
    }

    // Nodes report every TELEMETRY_INTERVAL; one missed report is tolerated, three are not.
    let bird_eye = BirdEyeView::new(args.storm_threshold, PEER_SILENCE);
    let (telemetry_tx, telemetry_rx) = mpsc::channel::<NodeTelemetry>(1000);
    let telemetry_tx_mesh = telemetry_tx.clone();
    let cluster_summary = Arc::new(std::sync::RwLock::new(mesh_sync::ClusterSummary::default()));

    let blocks_mesh = blocks.clone();

    // Catch-up for peers that (re)connect: send them our running dynamic blocks.
    let (peer_up_tx, mut peer_up_rx) = mpsc::unbounded_channel::<std::net::SocketAddr>();
    peer_registry.on_peer_up(peer_up_tx);
    {
        let (blocks, registry, crypto) =
            (blocks.clone(), peer_registry.clone(), node_crypto.clone());
        let node_id = args.node_id;
        producers.spawn(async move {
            while let Some(addr) = peer_up_rx.recv().await {
                send_snapshot(addr, &blocks, &registry, node_id, &crypto).await;
            }
        });
    }
    let sntl_db_mesh = sntl_db.clone();
    let node_id_mesh = args.node_id;
    let policy_mesh = block_policy.clone();
    let defense_mesh = defense.clone();
    let (registry_mesh, crypto_mesh) = (peer_registry.clone(), node_crypto.clone());
    let sync_throttled = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sync_throttled_mesh = sync_throttled.clone();
    let witness_stats = Arc::new(mesh_dispatch::WitnessStats::default());

    producers.spawn(
        mesh_dispatch::MeshDispatch {
            blocks: blocks_mesh,
            policy: policy_mesh,
            db: sntl_db_mesh,
            registry: registry_mesh,
            crypto: crypto_mesh,
            node_id: node_id_mesh,
            defense: defense_mesh,
            snapshots: mesh_sync::Cooldown::new(SYNC_COOLDOWN),
            sync_throttled: sync_throttled_mesh,
            telemetry_tx: telemetry_tx_mesh,
            witnesses: mesh_sync::Cooldown::new(mesh_sync::WITNESS_MIN_INTERVAL),
            witness_stats: witness_stats.clone(),
        }
        .run(mesh_cmd_rx, local_cmd_rx),
    );

    let mesh_orchestrator = MeshOrchestrator::new(
        bird_eye,
        telemetry_rx,
        local_cmd_tx,
        sntl_db.clone(),
        shutdown_rx.clone(),
        Duration::from_secs(30),
        cluster_summary.clone(),
    );

    let mut orchestrator_task = mesh_orchestrator;
    producers.spawn(async move {
        if let Err(e) = orchestrator_task.run_telemetry_processor().await {
            log::error!("[Mesh] Orchestrator telemetry processor failed: {}", e);
        }
    });

    for &port in &args.trap_port {
        let ctx = TrapCtx {
            blocks: blocks.clone(),
            db: sntl_db.clone(),
            registry: peer_registry.clone(),
            node_id: args.node_id,
            crypto: node_crypto.clone(),
            policy: block_policy.clone(),
        };

        let bind_addr = format!("0.0.0.0:{}", port);

        producers.spawn(async move {
            match tokio::net::TcpListener::bind(&bind_addr).await {
                Ok(listener) => {
                    log::info!("[TRAP] Decoy TCP trap listening on port {}", port);
                    loop {
                        match listener.accept().await {
                            Ok((_stream, peer)) => {
                                trap_hit(port, peer.ip(), &ctx).await;
                            }
                            Err(e) => {
                                log::error!(
                                    "[TRAP] Accept error on port {}: {}. Retrying...",
                                    port,
                                    e
                                );
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
                Err(e) => {
                    log::error!("[TRAP] Failed to bind decoy trap on port {}: {}", port, e);
                }
            }
        });
    }

    // Anyone who can write to this socket can make the node drop arbitrary sources and push
    // the block to the whole mesh, so it is root-only unless an operator group is named.
    let socket_path = args.ipc_socket.as_str();
    let unix_listener = bind_private_socket(socket_path, ipc_gid)?;

    let control_listener = bind_private_socket(&args.control_socket, control_gid)?;
    let control_slots = Arc::new(tokio::sync::Semaphore::new(CONTROL_MAX_CONNS));
    let ctl_ctx = Arc::new(ControlCtx {
        state: state_store.clone(),
        peer_limits,
        blocks: blocks.clone(),
        policy: block_policy.clone(),
        sntl_db: sntl_db.clone(),
        registry: peer_registry.clone(),
        peers_file: args.peers_file.clone(),
        node_id: args.node_id,
        crypto: node_crypto.clone(),
    });
    let control_tasks = producers.spawner();
    producers.spawn(async move {
        loop {
            let (stream, _) = match control_listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    log::error!("[Control] Accept error: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = control_slots.clone().try_acquire_owned() else {
                log::warn!(
                    "[Control] {} connections open; refusing another",
                    CONTROL_MAX_CONNS
                );
                continue;
            };
            let ctx = ctl_ctx.clone();
            control_tasks.spawn(async move {
                let _permit = permit;
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                let mut budget = p2p::Bucket::new(CONTROL_LINES_PER_SEC, CONTROL_LINE_BURST);
                loop {
                    let next =
                        tokio::time::timeout(CONTROL_IDLE, control::next(&mut reader, &mut line));
                    let parsed = match next.await {
                        Ok(control::Next::Line(parsed)) => parsed,
                        Ok(control::Next::Refuse(e)) => {
                            log::warn!("[Control] {}", e);
                            let _ = write_half
                                .write_all(format!("ERR {}\n", e).as_bytes())
                                .await;
                            break;
                        }
                        Ok(control::Next::Close) | Err(_) => break,
                    };
                    let wait = budget.take(1.0, std::time::Instant::now());
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                    let reply = match parsed {
                        Ok(cmd) => {
                            use control::ControlCommand as C;
                            let mutating = matches!(
                                cmd,
                                C::Ban(_) | C::Unban(_) | C::FlushDynamic | C::FlushAll
                            );
                            let mut reply = execute_control(cmd, &ctx).await;
                            // R26-04: an operator decision is on disk before it is answered OK.
                            if mutating && reply.starts_with("OK") {
                                if let Err(e) =
                                    persist_now(&ctx.state, &ctx.blocks, state_store::DURABLE_WAIT)
                                        .await
                                {
                                    reply = format!("{}; WARNING: {}", reply, e);
                                }
                            }
                            reply
                        }
                        Err(e) => format!("ERR {}", e),
                    };
                    if write_half
                        .write_all(format!("{}\n", reply).as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let blocks_unix = blocks.clone();
    let db_unix = sntl_db.clone();
    let registry_unix = peer_registry.clone();

    let crypto_unix = node_crypto.clone();
    let node_id_unix = args.node_id;
    let policy_unix = block_policy.clone();
    let ipc_total = Arc::new(std::sync::Mutex::new(p2p::Bucket::new(
        IPC_TOTAL_PER_SEC,
        IPC_TOTAL_BURST,
    )));
    let ipc_delayed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ipc_delayed_metrics = ipc_delayed.clone();
    let reports_unix = attack_reports.clone();
    let state_unix = state_store.clone();

    let socket_path_log = socket_path.to_string();
    let ipc_tasks = producers.spawner();
    producers.spawn(async move {
        log::info!(
            "[UNIX SOCKET] Listening for trap events on {}",
            socket_path_log
        );
        let ipc_slots = Arc::new(tokio::sync::Semaphore::new(IPC_MAX_CONNS));
        loop {
            match unix_listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(permit) = ipc_slots.clone().try_acquire_owned() else {
                        log::warn!(
                            "[UNIX IPC] {} connections open; refusing another (uid {:?})",
                            IPC_MAX_CONNS,
                            stream.peer_cred().map(|c| c.uid()).ok()
                        );
                        continue;
                    };
                    let blocks_stream = blocks_unix.clone();
                    let db = db_unix.clone();
                    let registry = registry_unix.clone();

                    let crypto_stream = crypto_unix.clone();
                    let policy_stream = policy_unix.clone();
                    let reports_stream = reports_unix.clone();
                    let state_stream = state_unix.clone();
                    let peer_uid = stream.peer_cred().map(|c| c.uid()).ok();

                    let ipc = IpcCtx {
                        blocks: blocks_stream,
                        db,
                        registry,
                        node_id: node_id_unix,
                        crypto: crypto_stream,
                        policy: policy_stream,
                        reports: reports_stream,
                        state: Some(state_stream),
                    };
                    let (total, delayed) = (ipc_total.clone(), ipc_delayed.clone());
                    ipc_tasks.spawn(async move {
                        let _permit = permit;
                        let (read_half, mut writer) = stream.into_split();
                        let mut reader = BufReader::new(read_half);
                        let mut line = String::new();
                        let mut ack = false;
                        let mut own = p2p::Bucket::new(IPC_LINES_PER_SEC, IPC_LINE_BURST);

                        loop {
                            line.clear();
                            let mut limited = (&mut reader).take(MAX_IPC_LINE);
                            let Ok(read) =
                                tokio::time::timeout(IPC_IDLE, limited.read_line(&mut line)).await
                            else {
                                log::info!(
                                    "[UNIX IPC] Closing idle connection from uid {:?}",
                                    peer_uid
                                );
                                break;
                            };
                            match read {
                                Ok(0) => break,
                                Ok(_)
                                    if !line.ends_with('\n')
                                        && line.len() as u64 >= MAX_IPC_LINE =>
                                {
                                    log::error!("[UNIX IPC FAULT] Line over {} bytes from uid {:?}; closing connection", MAX_IPC_LINE, peer_uid);
                                    break;
                                }
                                Ok(_) => {
                                    log::debug!(
                                        "[UNIX IPC] command from uid {:?}: {}",
                                        peer_uid,
                                        line.trim()
                                    );
                                    let content = line.trim();
                                    if content.is_empty() {
                                        continue;
                                    }
                                    if content == "ACK" {
                                        // The client wants a reply per command (F09).
                                        ack = true;
                                        if writer.write_all(b"OK ack\n").await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                    let now = std::time::Instant::now();
                                    let wait = own.take(1.0, now).max(
                                        total
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner())
                                            .take(1.0, now),
                                    );
                                    if !wait.is_zero() {
                                        delayed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        tokio::time::sleep(wait).await;
                                    }
                                    let reply = handle_ipc_line(content, &ipc).await;
                                    if ack
                                        && writer
                                            .write_all(format!("{}\n", reply).as_bytes())
                                            .await
                                            .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    log::error!("[UNIX SOCKET] Error reading IPC stream: {}", e);
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    log::error!("[UNIX SOCKET] Accept error: {}. Retrying...", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    let sokol_engine = SokolEngine::new(args.rx_rate_alert_pps);
    let mut rate_alert = sokol::RateAlert::default();
    let mut prev_packets = 0;
    let mut prev_bytes = 0;
    let mut prev_dropped = 0;
    // Counters are cumulative; the first tick only establishes the baseline.
    let mut have_baseline = false;

    let flowspec_readback = Arc::new(flowspec::Readback::default());
    let metrics_snapshot = Arc::new(std::sync::RwLock::new(metrics::Snapshot::default()));
    if let Some(addr) = args.metrics_bind {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to bind metrics endpoint {}: {}", addr, e))?;
        let snapshot = metrics_snapshot.clone();
        let status_snapshot = metrics_snapshot.clone();
        let readback = flowspec_readback.clone();
        let app = axum::Router::new()
            .route(
                "/metrics",
                axum::routing::get(move || {
                    let snapshot = snapshot.clone();
                    let readback = readback.clone();
                    async move {
                        let snapshot = snapshot.read().unwrap_or_else(|p| p.into_inner()).clone();
                        let body = metrics::render_with_flowspec(&snapshot, &readback);
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "text/plain; version=0.0.4",
                            )],
                            body,
                        )
                    }
                }),
            )
            .route(
                "/status",
                axum::routing::get(move || {
                    let snapshot = status_snapshot.clone();
                    async move {
                        let snapshot = snapshot.read().unwrap_or_else(|p| p.into_inner()).clone();
                        axum::Json(metrics::status_at(&snapshot, std::time::Instant::now()))
                    }
                }),
            );
        log::info!("[Metrics] Prometheus endpoint on http://{}/metrics", addr);
        producers.spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                log::error!("[Metrics] server stopped: {}", e);
            }
        });
    }

    log::info!("interdictd running.");

    // The protected set follows the host: addresses and default gateways are re-read every
    // PROTECTED_REFRESH; a change replaces the policy and re-checks every claim, so a target that
    // became protected is released now, not only refused in the future.
    {
        let (policy, blocks, db, read_ok) = (
            block_policy.clone(),
            blocks.clone(),
            sntl_db.clone(),
            host_read_ok.clone(),
        );
        let mut last = host_view.clone();
        producers.spawn(async move {
            use std::sync::atomic::Ordering;
            let mut interval = tokio::time::interval(PROTECTED_REFRESH);
            loop {
                interval.tick().await;
                let view = match tokio::task::spawn_blocking(HostView::discover).await {
                    Ok(Ok(view)) => view,
                    Ok(Err(e)) => {
                        if read_ok.swap(false, Ordering::Relaxed) {
                            log::error!(
                                "[BlockPolicy] Cannot re-read this host's addresses ({}); keeping \
                                 the last known ones; node is DEGRADED",
                                e
                            );
                        }
                        continue;
                    }
                    Err(_) => continue,
                };
                if !read_ok.swap(true, Ordering::Relaxed) {
                    log::warn!("[BlockPolicy] This host's addresses are readable again");
                }
                if view == last {
                    continue;
                }
                let (added, removed) = view.diff(&last);
                let mut table = blocks.lock().await;
                policy.replace(base_policy.with_host(&view));
                log::warn!(
                    "[BlockPolicy] Protected host addresses changed: +{:?} -{:?}",
                    added,
                    removed
                );
                db.append(format!(
                    "PROTECTED_CHANGED|Added:{:?}|Removed:{:?}",
                    added, removed
                ));
                let current = policy.current();
                let at = block_table::local_ms();
                let (released, suspended) =
                    table.recheck_suspending(|net| current.check_net(net).is_ok(), at);
                for net in suspended {
                    // `At:` on the table's clock, as every operator correction: monitor's gate
                    // dates it against the outcome's Applied..Removed. A kernel entry that could
                    // not be removed yet is retried; the claims stopped counting either way.
                    let kernel = if released.contains(&net) {
                        "removed"
                    } else {
                        "pending"
                    };
                    log::warn!(
                        "[BlockPolicy] Block of {} released: it is protected now (kernel {})",
                        show(&net),
                        kernel
                    );
                    db.append(format!(
                        "BLOCK_RELEASED_PROTECTED|IP:{}|At:{}|Kernel:{}",
                        show(&net),
                        at,
                        kernel
                    ));
                }
                drop(table);
                last = view;
            }
        });
    }

    let mut ticker = tokio::time::interval(Duration::from_millis(common::load::REPORT_TICK_MS));
    let mut tick_max_secs = 0.0f64;
    let mut digest_put_off = 0u64; // ticks in a row that left a due digest to the next
    let mut tick_max_parts = metrics::TickParts::default();
    let mut load_shadow =
        common::load::LoadShadowRuntime::default_with_enabled(args.shadow_load_adapt);
    let mut outcome_stats = metrics::OutcomeStats::default();
    let mut shutdown_rx_loop = shutdown_rx.clone();
    let node_id_hb = args.node_id;
    let p2p_bind_hb = args.p2p_bind.clone();
    let control_socket_hb = args.control_socket.clone();
    let mut watermark = Watermark::default();
    let mut xdp_totals = metrics::XdpTotals::default();
    let (registry_tick, crypto_tick) = (peer_registry.clone(), node_crypto.clone());
    let node_id_tick = args.node_id;
    let mut last_digest = std::time::Instant::now();
    let mut last_audit_head = std::time::Instant::now();
    let audit_head_every = Duration::from_secs(args.audit_head_secs.max(1));
    let mut audit_head_sent: Option<u64> = None;
    let mut anchorer = args.anchor_dir.clone().map(|dir| {
        audit_anchor::Anchorer::new(
            dir,
            args.node_id,
            Duration::from_secs(args.anchor_secs.max(1)),
        )
    });
    let mut telemetry_window_start = std::time::Instant::now();
    let mut window_rx = 0u64;
    let mut window_dropped = 0u64;
    let mut window_drops_by_reason = [0u64; common::DROP_REASON_SLOTS];
    let (flowspec_tx, flowspec_rx) = flowspec_channel(&*blocks.lock().await);
    let flowspec_gobgp = match (args.flowspec_gobgp.clone(), args.enforce) {
        (Some(_), Enforce::Observe) => {
            // Upstream rules would drop traffic elsewhere: not in observe mode (ADR-0018).
            log::warn!("[Flowspec] OBSERVE mode: --flowspec-gobgp given, no rule is announced");
            sntl_db.append("FLOWSPEC_DISABLED|Why:observe".to_string());
            None
        }
        (bin, _) => bin,
    };
    let flowspec_worker = match flowspec_gobgp {
        Some(bin) => {
            let community = match &args.flowspec_community {
                Some(raw) => {
                    let parsed = raw
                        .split_once(':')
                        .and_then(|(a, v)| Some((a.parse::<u16>().ok()?, v.parse::<u16>().ok()?)));
                    parsed.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--flowspec-community {} is not <asn>:<value> (16-bit each)",
                            raw
                        )
                    })?
                }
                None => {
                    flowspec::default_community(args.node_id).map_err(|e| anyhow::anyhow!(e))?
                }
            };
            let cli = flowspec::GobgpCli {
                bin,
                args: args.flowspec_gobgp_arg.clone(),
                community,
            };
            log::info!(
                "[Flowspec] Mirroring blocks upstream with community {}:{}",
                community.0,
                community.1
            );
            flowspec_readback.enable();
            Some(tokio::spawn(flowspec::run_worker(
                cli,
                flowspec_rx,
                shutdown_rx.clone(),
                sntl_db.clone(),
                flowspec_readback.clone(),
            )))
        }
        None => None,
    };
    let mut last_tick = std::time::Instant::now();
    let mut clock_watch = clock_watch::ClockWatch::default();
    let observe_node = observes_everything(args.enforce);

    loop {
        tokio::select! {
            _ = shutdown_rx_loop.changed() => {
                if *shutdown_rx_loop.borrow() {
                    log::info!("Initiating main loop shutdown sequence...");
                    break;
                }
            }

            _ = ticker.tick() => {
                let tick_started = std::time::Instant::now();
                let mut laps = metrics::TickLaps::new(tick_started);
                if let Some(step) = clock_watch.observe(now_ms(), tick_started) {
                    log::warn!(
                        "[Clock] Wall clock stepped {:+.1} s against the monotonic clock; blocks in force keep their length (ADR-0017), peers' envelopes and claims are now judged by the new time",
                        step as f64 / 1000.0
                    );
                    sntl_db.append(format!("CLOCK_STEP|By:{}ms|At:{}", step, now_ms()));
                }

                let mut snapshot = metrics::Snapshot::default();
                let (released, (outcomes, outcomes_dropped), withdrawn, acting) = {
                    let mut table = blocks.lock().await;
                    laps.to(metrics::TickPart::Lock, std::time::Instant::now());
                    let _ = table.take_kernel_time(); // of the work between the ticks
                    // ADR-0017: held blocks keep their length in real time across wall-clock steps;
                    // the offset only converts what enters or leaves the table from now on.
                    table.set_clock_offset(block_table::wall_offset_ms());
                    let released = table.tick(block_table::local_ms());
                    let withdrawn = table.take_withdrawn();
                    // In flight until queued: no digest goes ahead of it (review of #99, F1).
                    let publication = (!withdrawn.is_empty()).then(|| table.begin_publication());
                    laps.to(metrics::TickPart::Table, std::time::Instant::now());
                    laps.shift(metrics::TickPart::Table, metrics::TickPart::Kernel, table.take_kernel_time());
                    // Read here, not under a lock of their own: the lock is fair, so each time
                    // the tick asks for it again it waits for everyone who asked meanwhile.
                    read_table(&table, &mut snapshot);
                    let acting = flowspec_worker.is_some().then(|| table.acting_ips());
                    laps.to(metrics::TickPart::Gauges, std::time::Instant::now());
                    (released, table.take_outcomes(), (withdrawn, publication), acting)
                };
                // ADR-0035: claims only observing sources hold now are taken back from the mesh.
                let (withdrawn, publication) = withdrawn;
                if !withdrawn.is_empty() {
                    log::warn!(
                        "[Mesh] Taking back {} claims only observing sources hold now",
                        withdrawn.len()
                    );
                    for cmd in mesh_sync::pack_retraction(args.node_id, withdrawn) {
                        if let Err(e) = peer_registry.broadcast(&cmd, args.node_id, &node_crypto).await {
                            log::warn!("[Mesh] Retraction broadcast failed: {:#}", e);
                        }
                    }
                }
                drop(publication);
                for ip in released {
                    log::info!("[BlockTable] Block for {} expired; traffic allowed again", show(&ip));
                    sntl_db.append(format!("BLOCK_EXPIRED_{}|IP:{}", ip_tag(ip), show(&ip)));
                }
                // The node's memory of consequences: what every removed block actually did.
                for o in outcomes {
                    let seconds = o.removed_ms.saturating_sub(o.applied_ms) / 1000;
                    let hits = o.hits.map_or_else(|| "unknown".to_string(), |h| h.to_string());
                    log::info!(
                        "[BlockTable] Outcome of the block of {}: {} packets dropped in {} s",
                        show(&o.net),
                        hits,
                        seconds
                    );
                    // Cause last: it is free text (with any '|' replaced, the field separator).
                    sntl_db.append(format!(
                        "BLOCK_OUTCOME|IP:{}|Dropped:{}|Seconds:{}|Applied:{}|Removed:{}|Mode:{}|Cause:{}",
                        show(&o.net),
                        hits,
                        seconds,
                        o.applied_ms,
                        o.removed_ms,
                        outcome_mode(observe_node, o.modes),
                        o.cause.replace('|', "/")
                    ));
                    match o.hits {
                        Some(0) => outcome_stats.idle += 1,
                        Some(h) => {
                            outcome_stats.effective += 1;
                            outcome_stats.hits += h;
                        }
                        None => outcome_stats.unknown += 1,
                    }
                }
                outcome_stats.dropped += outcomes_dropped;
                if let Some(record) = outcomes_lost_record(outcomes_dropped) {
                    sntl_db.append(record);
                }

                // ADR-4: this node's decisions and lifts survive a restart (<= 1 tick plus two
                // writes for detector decisions; operator decisions are written before they are
                // answered). Never waits for the disk (R27-03): a slow write must not hold up
                // expiry; while the writer has not taken the last handoff this skips (RC-2).
                laps.to(metrics::TickPart::Events, std::time::Instant::now());
                // The copy and the digest are made under one lock: one wait for it, not two.
                let table = blocks.clone().lock_owned().await;
                laps.to(metrics::TickPart::Lock, std::time::Instant::now());
                let (table, _) = submit_state_of(&state_store, table);
                laps.to(metrics::TickPart::State, std::time::Instant::now());

                // ADR-3 anti-entropy: a peer whose digest differs answers with its state. The
                // digest is hashed and queued under the table lock, in the urgent queue with
                // this node's live claims (RC-2 finding 4, ADR-0013 amendment 2026-12-04): a
                // claim changed before it was queued reached the peer first, and the peer's
                // view differed from it (docs/measurements/2026-12-04-resend-behind-live, r14
                // queued after the lock, r15 under it). The registry lock comes after the table
                // lock here as in a reload (CONTROL-R1), and `broadcast` never waits for a queue.
                let since = last_digest.elapsed();
                if !mesh_sync::digest_due(since, tick_started.elapsed(), digest_put_off) {
                    digest_put_off += u64::from(since >= mesh_sync::DIGEST_INTERVAL);
                } else if queue_digest_of(&table, &registry_tick, node_id_tick, &crypto_tick).await
                {
                    (last_digest, digest_put_off) = (std::time::Instant::now(), 0);
                }
                drop(table);
                laps.to(metrics::TickPart::Digest, std::time::Instant::now());

                // ADR-0022 (opt-in): the durable head as a statement for an external stamp.
                // The write runs off the tick; its audit record is made here (or at shutdown).
                if let Some(anchorer) = anchorer.as_mut() {
                    anchorer
                        .tick(sntl_db.durable_head(), &sntl_db, std::time::Instant::now())
                        .await;
                }

                // ADR-0021: peers keep this node's durable audit head in their own logs, so a
                // rewrite of this log is contradicted by records this node cannot change.
                if last_audit_head.elapsed() >= audit_head_every {
                    last_audit_head = std::time::Instant::now();
                    if let Some((records, head)) = sntl_db.durable_head() {
                        if audit_head_sent != Some(records) {
                            audit_head_sent = Some(records);
                            let cmd = MeshCommand::AuditHead {
                                issuer: node_id_tick,
                                records,
                                head: p2p::to_hex(&head),
                            };
                            let _ = registry_tick.broadcast(&cmd, node_id_tick, &crypto_tick).await;
                        }
                    }
                }

                let mode = if sntl_db.status().healthy
                    && state_store.healthy(now_ms())
                    && host_read_ok.load(std::sync::atomic::Ordering::Relaxed)
                {
                    "NORMAL"
                } else {
                    "DEGRADED"
                };
                let hb_msg = format!("HEARTBEAT:ID={}|NAME=interdict-node-{}|EP={}|MODE={}|CTL={}\n", node_id_hb, node_id_hb, p2p_bind_hb, mode, control_socket_hb);
                push_telemetry(&hb_msg).await;


                snapshot.events_malformed =
                    kernel_events::MALFORMED.load(std::sync::atomic::Ordering::Relaxed);
                let per_cpu = stats_map.get(&0u32, 0).ok();
                xdp_totals.read(per_cpu.as_ref().map(|v| v.iter().map(|s| &s.0)));
                xdp_totals.fill(&mut snapshot);
                let (total_rx_packets, total_rx_bytes, total_dropped) =
                    (snapshot.rx_packets, snapshot.rx_bytes, snapshot.dropped_packets);
                let (v4_active, v6_active) = (snapshot.blocks_active_v4, snapshot.blocks_active_v6);
                for message in watermark.update((v4_active, v6_active), common::BLOCKLIST_CAPACITY as usize) {
                    log::warn!("[BlockTable] {}", message);
                    sntl_db.append(format!("BLOCKLIST_WATERMARK|{}", message));
                }
                snapshot.p2p_peers = peer_registry.peer_count().await;
                snapshot.p2p_expected = peer_registry.pinned_peers();
                snapshot.mesh_worker = mesh_worker_health.get();
                snapshot.kernel_worker = kernel_worker_health.get();
                snapshot.audit_queue_overflow = sntl_db.overflow_total();
                // R26-08: a CONFIG write that failed at a latch transition is retried here.
                if defense.pending() {
                    if let Err(e) = defense.reconcile() {
                        log::error!("[Defense] XDP config still not updated: {:?}", e);
                    }
                }
                snapshot.defense_strict = defense.strict();
                let audit = sntl_db.status();
                snapshot.audit_healthy = audit.healthy;
                snapshot.state_healthy = state_store.healthy(now_ms());
                snapshot.state_pending_secs = state_store.pending_for(now_ms()).as_secs_f64();
                snapshot.state_copy_secs = state_store.copy_secs();
                snapshot.state_write_secs = state_store.write_secs();
                snapshot.state_restore_ok = state_store.restore_status().ok();
                {
                    use std::sync::atomic::Ordering;
                    let stats = &peer_registry.stats;
                    snapshot.mesh_handshakes_refused = stats.handshakes_refused.load(Ordering::Relaxed);
                    snapshot.mesh_handshake_timeouts = stats.handshake_timeouts.load(Ordering::Relaxed);
                    snapshot.mesh_wrong_address = stats.wrong_address.load(Ordering::Relaxed);
                    snapshot.mesh_frames_delayed = stats.frames_delayed.load(Ordering::Relaxed);
                    snapshot.mesh_sync_requests_throttled =
                        sync_throttled.load(Ordering::Relaxed);
                    snapshot.mesh_digest_mismatches = stats.digest_mismatches.load(Ordering::Relaxed);
                    snapshot.mesh_digest_matches = stats.digest_matches.load(Ordering::Relaxed);
                    snapshot.mesh_snapshots_sent = stats.snapshots_sent.load(Ordering::Relaxed);
                    snapshot.audit_witnesses_recorded = witness_stats.recorded.load(Ordering::Relaxed);
                    if let Some(anchorer) = anchorer.as_ref() {
                        snapshot.audit_anchors_written = anchorer.stats.written.load(Ordering::Relaxed);
                        snapshot.audit_anchor_failures = anchorer.stats.failed.load(Ordering::Relaxed);
                    }
                    snapshot.audit_witnesses_refused = witness_stats.throttled.load(Ordering::Relaxed)
                        + witness_stats.malformed.load(Ordering::Relaxed);
                    snapshot.mesh_dropped_urgent = stats.dropped_urgent.load(Ordering::Relaxed);
                    for (out, counter) in snapshot.mesh_rejected.iter_mut().zip(&stats.rejected) {
                        *out = counter.load(Ordering::Relaxed);
                    }
                    snapshot.clock_steps = clock_watch.steps;
                    snapshot.clock_last_step_ms = clock_watch.last_step_ms;
                    snapshot.mesh_dropped_bulk = stats.dropped_bulk.load(Ordering::Relaxed);
                    snapshot.ipc_lines_delayed = ipc_delayed_metrics.load(Ordering::Relaxed);
                }
                // Time the tick took up to here (expiry, state hand-off, digest, heartbeat, stats).
                laps.to(metrics::TickPart::Rest, std::time::Instant::now());
                let tick_secs = tick_started.elapsed().as_secs_f64();
                if tick_secs > tick_max_secs {
                    (tick_max_secs, tick_max_parts) = (tick_secs, laps.parts);
                }
                snapshot.tick_secs = tick_secs;
                snapshot.xdp_native = matches!(xdp_mode, XdpMode::Native);
                snapshot.observe_only = args.enforce == Enforce::Observe;
                snapshot.outcomes = outcome_stats;
                snapshot.tick_max_secs = tick_max_secs;
                snapshot.tick_max_parts = tick_max_parts;
                snapshot.protected_refresh_ok =
                    host_read_ok.load(std::sync::atomic::Ordering::Relaxed);
                snapshot.audit_write_errors = audit.write_errors + audit.sync_errors;
                snapshot.audit_lost = audit.lost;
                snapshot.audit_sync_age_ms = audit.last_sync_age_ms;

                let reported_attacks = attack_reports
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .active(std::time::Instant::now());
                if telemetry_window_start.elapsed() >= TELEMETRY_INTERVAL {
                    let secs = telemetry_window_start.elapsed().as_secs_f64().max(1.0);
                    let rx_pps = (total_rx_packets.saturating_sub(window_rx) as f64 / secs) as u64;
                    let drops_per_sec = (total_dropped.saturating_sub(window_dropped) as f64 / secs) as u64;
                    let report = MeshCommand::Telemetry {
                        node_id: node_id_hb,
                        rx_pps,
                        drops_per_sec,
                        // An observing node drops nothing and claims no attack: peers' storm latch
                        // (strict parsing, fragment drops) must not engage on its account (ADR-0018).
                        // Drops storm mode itself adds do not count: they would keep the storm
                        // going on legitimate fragmented or unparsable traffic (ADR-6).
                        under_attack: args.enforce == Enforce::Drop
                            && (defense::under_attack(
                                &snapshot.drops_by_reason,
                                &window_drops_by_reason,
                                secs,
                                args.attack_drops_per_sec,
                                defense.base(),
                                defense.mode(),
                            ) || reported_attacks > 0),
                        blocks_active: (v4_active + v6_active) as u64,
                    };
                    if let Some(record) = report.telemetry_record() {
                        let _ = telemetry_tx.try_send(record);
                    }
                    if let Err(e) = peer_registry.broadcast(&report, node_id_hb, &node_crypto).await {
                        log::warn!("[Mesh] Telemetry broadcast failed: {:#}", e);
                    }
                    telemetry_window_start = std::time::Instant::now();
                    window_rx = total_rx_packets;
                    window_dropped = total_dropped;
                    window_drops_by_reason = snapshot.drops_by_reason;
                }
                snapshot.external_attacks = reported_attacks;
                let cluster = *cluster_summary.read().unwrap_or_else(|p| p.into_inner());
                snapshot.cluster_status = cluster.status_code;
                snapshot.cluster_nodes = cluster.nodes;
                snapshot.cluster_attacked = cluster.attacked;
                snapshot.cluster_storm_engaged = cluster.storm_engaged;

                if let Some(acting) = acting {
                    flowspec::update_wanted(&flowspec_tx, acting);
                }
                let shadow_state = load_shadow.observe_reading(common::load::TickReading {
                    tick_us: tick_started.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    pending_blocks: snapshot.blocks_pending as u64,
                    rss_kb: metrics::resident_kb(),
                    dropped_urgent_total: snapshot.mesh_dropped_urgent,
                });
                snapshot.shadow_load_enabled = shadow_state.enabled;
                snapshot.load_regime = shadow_state.regime.code();
                snapshot.shadow_telemetry_interval_ms = shadow_state.proposed_interval_ms;
                snapshot.shadow_load_transitions = shadow_state.transitions;
                snapshot.shadow_load_rollbacks = shadow_state.rollbacks;
                snapshot.shadow_load_peak_rss_kb = shadow_state.peak_rss_kb;
                snapshot.sampled_at = Some(std::time::Instant::now());
                *metrics_snapshot.write().unwrap_or_else(|p| p.into_inner()) = snapshot;

                let delta_packets = total_rx_packets.saturating_sub(prev_packets);
                let delta_bytes = total_rx_bytes.saturating_sub(prev_bytes);
                let delta_dropped = total_dropped.saturating_sub(prev_dropped);

                // Measured, not assumed: a delayed tick must not inflate the rates.
                let dt = last_tick.elapsed().as_secs_f64().max(0.001);
                last_tick = std::time::Instant::now();
                let rate_high = sokol_engine.rate_above(
                    total_rx_packets as f64,
                    prev_packets as f64,
                    dt,
                ).unwrap_or_default();

                let flow_rate = SokolEngine::compute_flow_rate(delta_packets, dt);

                prev_packets = total_rx_packets;
                prev_bytes = total_rx_bytes;
                prev_dropped = total_dropped;
                let first_tick = !have_baseline;
                have_baseline = true;

                // A rate threshold (N04): reported when crossed, not on every tick above it.
                match rate_alert.update(!first_tick && rate_high) {
                    Some(true) => {
                        log::warn!(
                            "[Traffic] RX rate {:.0} pkts/s is above --rx-rate-alert-pps {:.0}",
                            flow_rate.0, args.rx_rate_alert_pps
                        );
                        let telemetry = format!(
                            "DB_LOG:NODE={}|TIER=Tier3RateAnomaly|IP=0.0.0.0|VEC=RX rate {:.0} pkts/s above {:.0}\n",
                            node_id_hb, flow_rate.0, args.rx_rate_alert_pps
                        );
                        push_telemetry(&telemetry).await;
                    }
                    Some(false) => log::info!(
                        "[Traffic] RX rate {:.0} pkts/s is back below {:.0}",
                        flow_rate.0, args.rx_rate_alert_pps
                    ),
                    None => {}
                }
                if !first_tick && delta_dropped > 0 {
                    log::warn!(
                        "[Traffic] {} packets dropped in the last {:.1} s ({} total) | RX {:.0} pkts/s, {} bytes",
                        delta_dropped, dt, total_dropped, flow_rate.0, delta_bytes
                    );
                }

                let telemetry_stat = format!(
                    "STAT:NODE={}|RX_PKTS={}|RX_BYTES={}|DROPPED={}|FLOW={:.2}\n",
                    node_id_hb, total_rx_packets, total_rx_bytes, total_dropped, flow_rate.0
                );
                push_telemetry(&telemetry_stat).await;
            }
        }
    }

    log::info!("interdictd main loop terminated gracefully. Cleaning up resources...");
    // Stop decision/audit producers and accepted local handlers before taking the final
    // snapshot. No socket reader, trap, mesh consumer or host refresh can mutate it later.
    producers.quiesce().await;
    log::info!("[Shutdown] Decision and audit producers quiesced");
    if let Some(worker) = flowspec_worker {
        // Withdrawal may emit audit records too: a timeout must abort AND join the worker.
        if !shutdown::finish_within(worker, flowspec::SHUTDOWN_BUDGET + Duration::from_secs(2))
            .await
        {
            log::error!("[Flowspec] Worker did not finish withdrawing in time");
        }
    }
    // The last decisions since the previous tick (R26-04).
    if let Err(e) = persist_last(&state_store, &blocks, Duration::from_secs(5)).await {
        log::error!(
            "[State] Shutdown without a confirmed final state write: {}",
            e
        );
    }
    // ADR-0022: a statement write still in flight is recorded now or not at all, never after
    // NODE_SHUTDOWN (its worker cannot append to the audit itself).
    if let Some(anchorer) = anchorer.as_mut() {
        anchorer.finish(&sntl_db, Duration::from_secs(2)).await;
    }
    sntl_db.append("NODE_SHUTDOWN".to_string());
    // All audit producers have joined; the terminal record and sampled losses precede
    // this final fsync. A false flush remains a reported failure, never a completeness claim.
    if !sntl_db.flush(Duration::from_secs(2)) {
        log::error!("[Audit] Shutdown without a confirmed final fsync");
    }
    let _ = std::fs::remove_file(socket_path);
    let _ = std::fs::remove_file(&args.control_socket);

    Ok(())
}

#[cfg(test)]
mod tests {
    /// The operator's trap tier counters (OPERATOR-T1) count exact `TIER=` fields; only a trap
    /// hit may carry a trap tier. A Suricata or CrowdSec block is not a "TRAP TIER-1 (TARPIT)"
    /// scanner, and the trap hit that caused a block already reported itself.
    #[test]
    fn the_startup_warning_names_exactly_the_unbound_peers() {
        let key = |_: u64| NodeCrypto::generate().public_key.clone();
        let mut trust = TrustStore::default();
        assert_eq!(super::unbound_peers_warning(&trust), None);
        trust.insert(2, key(2));
        trust.insert(3, key(3));
        trust.bind_address(2, "10.99.0.2".parse().unwrap());
        let warning = super::unbound_peers_warning(&trust).expect("node 3 is unbound");
        assert!(warning.contains("Peers [3] have no"), "{warning}");
        trust.bind_address(3, "10.99.0.3".parse().unwrap());
        assert_eq!(super::unbound_peers_warning(&trust), None);
    }

    #[test]
    fn a_detector_block_is_not_reported_as_a_trap_tier() {
        let line = super::enforced_telemetry(7, "203.0.113.5", "suricata: sid:2001 ET SCAN");
        assert!(
            line.starts_with("DROP_IMMEDIATE:203.0.113.5\n"),
            "the ban sync is kept: {line}"
        );
        assert!(
            !line.contains("TIER=Tier1BotTarpit"),
            "a detector's block is counted as a tier-1 trap hit: {line}"
        );
    }

    use super::*;

    #[test]
    fn dropped_outcomes_are_recorded_and_none_is_no_record() {
        assert_eq!(outcomes_lost_record(0), None);
        assert_eq!(
            outcomes_lost_record(1).as_deref(),
            Some("OUTCOMES_LOST|Dropped:1")
        );
    }

    #[test]
    fn a_storm_threshold_outside_zero_to_one_is_refused_at_startup() {
        for bad in ["-0.1", "1.0", "50", "NaN", "inf"] {
            let arg = format!("--storm-threshold={}", bad);
            assert!(
                Args::try_parse_from(["sokol-core", arg.as_str()]).is_err(),
                "{} must be refused",
                arg
            );
        }
        for good in ["0.0", "0.5", "0.99"] {
            let arg = format!("--storm-threshold={}", good);
            let args = Args::try_parse_from(["sokol-core", arg.as_str()]).unwrap();
            assert_eq!(args.storm_threshold, good.parse::<f64>().unwrap());
        }
        assert_eq!(
            Args::try_parse_from(["sokol-core"])
                .unwrap()
                .storm_threshold,
            0.5
        );
    }

    #[test]
    fn the_compilers_table_needs_a_word_on_the_sources_it_does_not_list() {
        let file = "--source-modes-file=/run/modes.json";
        let refused = Args::try_parse_from(["sokol-core", file]).unwrap_err();
        assert!(refused.to_string().contains("--source-mode-default"));
        for (word, mode) in [
            ("observe", crate::block_table::SourceMode::Observe),
            ("drop", crate::block_table::SourceMode::Drop),
        ] {
            let default = format!("--source-mode-default={word}");
            let args = Args::try_parse_from(["sokol-core", file, default.as_str()]).unwrap();
            assert_eq!(args.source_mode_default.source_mode(), mode);
        }
        assert!(Args::try_parse_from(["sokol-core"]).is_ok());
    }

    #[test]
    fn a_retraction_capacity_refusal_is_not_an_ipc_success() {
        assert_eq!(
            super::detector_retraction_reply(&crate::block_table::DetectorRetraction::Refused),
            "OK refused retraction state capacity"
        );
    }

    fn temp_log(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("sokol-db-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("audit.log").to_string_lossy().into_owned()
    }

    // No kernel writes in this owner test; the actual table and decision helper run.
    struct AcceptLists;
    impl block_table::Blocklist for AcceptLists {
        fn add(&mut self, _: IpNet) -> Result<(), aya::maps::MapError> {
            Ok(())
        }
        fn delete(&mut self, _: IpNet) -> Result<(), aya::maps::MapError> {
            Ok(())
        }
        fn hits(&self, _: IpNet) -> Option<u64> {
            Some(0)
        }
    }

    /// The metrics' figures of the table, read in one pass under the tick's lock.
    #[test]
    fn the_metrics_read_the_table_they_are_given() {
        let policy = block_table::TtlPolicy {
            base: Duration::from_secs(60),
            max: Duration::from_secs(600),
        };
        let mut t = BlockTable::with_lists(AcceptLists, policy, 1);
        let now = block_table::local_ms();
        for at in ["198.51.100.1", "198.51.100.2", "2001:db8::1"] {
            t.add_local(
                parse_target(at).unwrap(),
                block_table::ClaimKind::Detector,
                "read once",
                now,
            )
            .unwrap();
        }
        let mut s = metrics::Snapshot::default();
        read_table(&t, &mut s);
        assert_eq!(
            (s.blocks_active_v4, s.blocks_active_v6, s.blocks_pending),
            (2, 1, 0)
        );
        assert_eq!(s.blocks_capacity, common::BLOCKLIST_CAPACITY as usize);
        assert_eq!(s.strikes_remembered, t.strike_memory().0);
        assert!(s.strikes_remembered > 0, "nothing to tell it from unread");
    }

    mod persistence {
        use super::*;
        use std::future::Future;
        use std::sync::{mpsc, Condvar, Mutex};
        use std::task::{Context, Poll, Wake, Waker};

        // Force a valid thread schedule at the table-unlock boundary. Tokio releases
        // its semaphore bookkeeping before invoking this waker. The other caller
        // completes its actual persist_now before the releasing caller resumes.
        struct RunPeerAtUnlock {
            run: mpsc::Sender<()>,
            done: Arc<(Mutex<bool>, Condvar)>,
        }
        impl Wake for RunPeerAtUnlock {
            fn wake(self: Arc<Self>) {
                self.run.send(()).unwrap();
                let (lock, cv) = &*self.done;
                let ready = lock.lock().unwrap();
                let (ready, timed) = cv
                    .wait_timeout_while(ready, Duration::from_secs(5), |done| !*done)
                    .unwrap();
                assert!(
                    *ready && !timed.timed_out(),
                    "peer did not finish at unlock"
                );
            }
        }

        struct Receipt {
            result: Result<(), String>,
            submitted: u64,
            durable: u64,
            on_disk: Option<block_table::Persisted>,
        }

        fn ordered_capture_scenario(mutate: bool) -> (Receipt, block_table::Persisted) {
            let path = temp_log(if mutate {
                "capture-newer"
            } else {
                "capture-clean"
            });
            let path = std::path::PathBuf::from(path).with_extension("json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // Disk cannot complete before the peer's first poll of persist_now.
            // This also falsifies a clean caller that skips the durable wait.
            let writable = Arc::new((Mutex::new(false), Condvar::new()));
            let gate = writable.clone();
            let write: Arc<state_store::WriteFn> = Arc::new(move |path, state| {
                let ready = gate.0.lock().unwrap();
                let (ready, _) = gate
                    .1
                    .wait_timeout_while(ready, Duration::from_secs(5), |open| !*open)
                    .unwrap();
                if !*ready {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "test disk gate",
                    ));
                }
                drop(ready);
                state_store::save_state(path, state)
            });
            let store = Arc::new(StateStore::with_writer(path.clone(), write));
            let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
                AcceptLists,
                TtlPolicy {
                    base: Duration::from_secs(60),
                    max: Duration::from_secs(600),
                },
                1,
            )));
            let old = parse_target("198.51.100.110").unwrap();
            let new = parse_target("198.51.100.111").unwrap();
            let mut held = blocks.blocking_lock();
            held.add_local(
                old,
                block_table::ClaimKind::Operator,
                "before capture",
                block_table::local_ms(),
            )
            .unwrap();
            let mut first = Box::pin(submit_state(&store, &blocks));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(first.as_mut().poll(&mut cx).is_pending());

            let done = Arc::new((Mutex::new(false), Condvar::new()));
            let (run_tx, run_rx) = mpsc::channel();
            let (queued_tx, queued_rx) = mpsc::channel();
            let (s, b, d) = (store.clone(), blocks.clone(), done.clone());
            let peer = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let mut work = Box::pin(async {
                    if mutate {
                        let mut table = b.lock().await;
                        table
                            .add_local(
                                new,
                                block_table::ClaimKind::Operator,
                                "newer operator",
                                block_table::local_ms(),
                            )
                            .unwrap();
                    }
                    let result = persist_now(&s, &b, Duration::from_secs(2)).await;
                    Receipt {
                        result,
                        submitted: s.submitted(),
                        durable: s.durable(),
                        on_disk: state_store::read_state(s.path()).unwrap(),
                    }
                });
                let wake = Waker::from(Arc::new(RunPeerAtUnlock {
                    run: run_tx,
                    done: d.clone(),
                }));
                {
                    let _entered = rt.enter();
                    assert!(work
                        .as_mut()
                        .poll(&mut Context::from_waker(&wake))
                        .is_pending());
                }
                queued_tx.send(()).unwrap();
                run_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let next = {
                    let _entered = rt.enter();
                    work.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                };
                *writable.0.lock().unwrap() = true;
                writable.1.notify_all();
                let receipt = match next {
                    Poll::Ready(receipt) => receipt,
                    Poll::Pending => rt.block_on(work),
                };
                *d.0.lock().unwrap() = true;
                d.1.notify_all();
                receipt
            });
            queued_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(held); // wakes the first caller; the peer is next in the actual mutex queue
            let generation = match first.as_mut().poll(&mut cx) {
                Poll::Ready(Some(g)) => g,
                _ => panic!("first handoff did not complete"),
            };
            assert!(generation > 0);
            drop(first);
            let receipt = peer.join().unwrap();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(store.wait_durable(store.submitted(), Duration::from_secs(2)))
                .unwrap();
            let final_state = state_store::read_state(&path).unwrap().unwrap();
            drop(store);
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
            (receipt, final_state)
        }

        #[test]
        fn a_newer_operator_snapshot_cannot_be_overwritten_by_an_older_capture() {
            let (receipt, final_state) = ordered_capture_scenario(true);
            assert!(receipt.result.is_ok());
            assert!(receipt.submitted > 0 && receipt.durable >= receipt.submitted);
            assert!(receipt
                .on_disk
                .unwrap()
                .claims
                .iter()
                .any(|c| c.target == "198.51.100.111"));
            assert!(final_state.claims.iter().any(|c| c.target == "198.51.100.111"),
                "older capture got a newer generation and erased a durably acknowledged operator ban");
        }

        #[test]
        fn a_clean_caller_cannot_acknowledge_an_unsubmitted_capture() {
            let (receipt, final_state) = ordered_capture_scenario(false);
            assert!(receipt.result.is_ok());
            assert!(
                receipt.submitted > 0 && receipt.durable >= receipt.submitted,
                "clean caller acknowledged before the captured state was handed to the writer"
            );
            assert!(receipt
                .on_disk
                .unwrap()
                .claims
                .iter()
                .any(|c| c.target == "198.51.100.110"));
            assert!(final_state
                .claims
                .iter()
                .any(|c| c.target == "198.51.100.110"));
        }
    }

    /// The last write of a stopping node is made also where nothing changed since the one before:
    /// the file says what each memory has left at the stop.
    #[test]
    fn a_stopping_node_writes_its_state_again_where_nothing_changed() {
        let path = std::path::PathBuf::from(temp_log("last-write")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = Arc::new(StateStore::new(path.clone()));
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let wait = Duration::from_secs(5);
            persist_last(&store, &blocks, wait).await.unwrap();
            assert_eq!(store.submitted(), 0, "nothing to remember");
            let day_ago = block_table::local_ms() - 23 * 3_600_000;
            assert!(blocks.lock().await.first_sighting("ids", "1", day_ago));
            persist_now(&store, &blocks, wait).await.unwrap();
            let first = state_store::read_state(&path).unwrap().unwrap();
            persist_now(&store, &blocks, wait).await.unwrap();
            assert_eq!(store.submitted(), 1, "nothing changed");
            tokio::time::sleep(Duration::from_millis(20)).await;
            persist_last(&store, &blocks, wait).await.unwrap();
            assert_eq!(store.submitted(), 2);
            let last = state_store::read_state(&path).unwrap().unwrap();
            assert_eq!(first.events, last.events);
            assert!(first.saved_ms < last.saved_ms);
        });
    }

    /// RC-2 (ROADMAP 0a): answers that wait for the disk share copies of the state. With the
    /// writer held in its first write, eight operator decisions are answered one after another,
    /// each after its own change. Each used to take its own copy under the table lock (nine
    /// generations, the newest replacing the one before unwritten; a node at its bounds ticked
    /// 0.88 s, docs/measurements/2026-11-06-tick-at-bounds). Now the first fills the free
    /// handoff slot and the rest wait for the writer to take it: one more copy covers them all.
    #[test]
    fn answers_waiting_for_the_disk_share_one_copy_per_write() {
        use std::sync::{Condvar, Mutex};
        let path = std::path::PathBuf::from(temp_log("share-copies")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let held = gate.clone();
        let write: Arc<state_store::WriteFn> = Arc::new(move |path, state| {
            let open = held.0.lock().unwrap();
            let (open, _) = held
                .1
                .wait_timeout_while(open, Duration::from_secs(10), |open| !*open)
                .unwrap();
            drop(open);
            state_store::save_state(path, state)
        });
        let store = Arc::new(StateStore::with_writer(path.clone(), write));
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        fn target(i: usize) -> String {
            format!("198.51.100.{}", 120 + i)
        }
        fn ban(table: &mut BlockTable<AcceptLists>, i: usize) {
            table
                .add_local(
                    parse_target(&target(i)).unwrap(),
                    block_table::ClaimKind::Operator,
                    "answered after its write",
                    block_table::local_ms(),
                )
                .unwrap();
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let answers = rt.block_on(async {
            ban(&mut *blocks.lock().await, 0);
            assert_eq!(submit_state(&store, &blocks).await, Some(1));
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while store.handoff_waiting() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                !store.handoff_waiting(),
                "the writer took the first snapshot"
            );
            let mut answers = Vec::new();
            for i in 1..=8 {
                let (s, b) = (store.clone(), blocks.clone());
                answers.push(tokio::spawn(async move {
                    ban(&mut *b.lock().await, i);
                    persist_now(&s, &b, Duration::from_secs(5)).await
                }));
                // Each change and its answer's submission happen before the next change.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            let mut out = Vec::new();
            for a in answers {
                out.push(a.await.unwrap());
            }
            out
        });
        assert!(answers.iter().all(|a| a.is_ok()), "{answers:?}");
        assert_eq!(
            store.submitted(),
            3,
            "the first decision fills the free slot; one copy after the writer takes it covers the other seven"
        );
        let on_disk = state_store::read_state(&path).unwrap().unwrap();
        for i in 0..=8 {
            assert!(
                on_disk.claims.iter().any(|c| c.target == target(i)),
                "decision {i} answered before it was on disk"
            );
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// RC-2: a generation handed over after an answer's call began covers its change, even when
    /// the table changed again since. Copying again there would replace that handoff unwritten,
    /// and with the slot full the answer would say the writer is behind.
    #[test]
    fn a_later_copy_covers_an_answer_although_the_table_changed_again() {
        use std::sync::{Condvar, Mutex};
        let path = std::path::PathBuf::from(temp_log("covered-later")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let held = gate.clone();
        let write: Arc<state_store::WriteFn> = Arc::new(move |path, state| {
            let open = held.0.lock().unwrap();
            let (open, _) = held
                .1
                .wait_timeout_while(open, Duration::from_secs(10), |open| !*open)
                .unwrap();
            drop(open);
            state_store::save_state(path, state)
        });
        let store = Arc::new(StateStore::with_writer(path.clone(), write));
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let ban = |table: &mut BlockTable<AcceptLists>, last: u8| {
            table
                .add_local(
                    parse_target(&format!("198.51.100.{last}")).unwrap(),
                    block_table::ClaimKind::Operator,
                    "covered",
                    block_table::local_ms(),
                )
                .unwrap();
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let answer = rt.block_on(async {
            let mut table = blocks.lock().await;
            ban(&mut table, 140);
            // The answer reads its generation and waits for the table lock held here.
            let (s, b) = (store.clone(), blocks.clone());
            let answer =
                tokio::spawn(async move { persist_now(&s, &b, Duration::from_secs(5)).await });
            tokio::time::sleep(Duration::from_millis(200)).await;
            // A copy taken after the answer's call began, then another change.
            store.submit(
                table.take_persisted_unsorted(block_table::local_ms()),
                now_ms(),
            );
            ban(&mut table, 141);
            assert!(table.dirty());
            drop(table);
            tokio::time::sleep(Duration::from_millis(100)).await;
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            answer.await.unwrap()
        });
        assert_eq!(answer, Ok(()));
        assert_eq!(
            store.submitted(),
            1,
            "the covered answer took no copy of its own"
        );
        let on_disk = state_store::read_state(&path).unwrap().unwrap();
        assert!(on_disk.claims.iter().any(|c| c.target == "198.51.100.140"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// RC-2: whichever runtime worker the tick or an answer runs on, one thread makes the state's
    /// copies. A copy made on the worker itself left its size in that worker's malloc arena, so
    /// a node at its claim bound held one per worker (3.2 GB; docs/measurements/
    /// 2026-12-15-rc2-candidate-579a392).
    #[test]
    fn one_thread_makes_every_state_copy() {
        let path = std::path::PathBuf::from(temp_log("one-copier")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = Arc::new(StateStore::new(path.clone()));
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let mut callers = Vec::new();
        let mut copiers = Vec::new();
        for i in 0..4u8 {
            let (s, b) = (store.clone(), blocks.clone());
            let caller = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    b.lock()
                        .await
                        .add_local(
                            parse_target(&format!("198.51.100.{}", 160 + i)).unwrap(),
                            block_table::ClaimKind::Operator,
                            "copied elsewhere",
                            block_table::local_ms(),
                        )
                        .unwrap();
                    // Both ways to a copy: an answer's and the tick's.
                    if i % 2 == 0 {
                        persist_now(&s, &b, Duration::from_secs(5)).await.unwrap();
                    } else {
                        let deadline = std::time::Instant::now() + Duration::from_secs(5);
                        while submit_state(&s, &b).await.is_none() {
                            assert!(std::time::Instant::now() < deadline, "no copy was made");
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                });
                std::thread::current().id()
            });
            callers.push(caller.join().unwrap());
            assert_eq!(store.submitted(), u64::from(i) + 1, "each change is copied");
            copiers.push(store.last_copier().unwrap());
        }
        assert!(copiers.iter().all(|c| *c == copiers[0]), "one copier");
        assert!(!callers.contains(&copiers[0]), "not a caller's thread");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// RC-2: copies for the writer are spaced by `COPY_SPACING` times the last one's length, so
    /// they hold the table lock at most a quarter of the time. After a copy that took 100 ms,
    /// the tick takes none for 400 ms (its changes stay dirty), and an answer waiting for the
    /// disk waits that long before it copies. A node at its claim bound under retractions
    /// ticked up to 0.63 s with unspaced copies (docs/measurements/2026-11-06-tick-at-bounds).
    #[test]
    fn copies_are_spaced_by_their_length() {
        let path = std::path::PathBuf::from(temp_log("spaced-copies")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = StateStore::new(path.clone());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let ban = |table: &mut BlockTable<AcceptLists>, last: u8| {
            table
                .add_local(
                    parse_target(&format!("198.51.100.{last}")).unwrap(),
                    block_table::ClaimKind::Operator,
                    "spaced",
                    block_table::local_ms(),
                )
                .unwrap();
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let long = Duration::from_millis(100);
            store.copied(std::time::Instant::now(), long);
            ban(&mut *blocks.lock().await, 150);
            assert_eq!(
                submit_state(&store, &blocks).await,
                None,
                "within the spacing"
            );
            assert!(
                blocks.lock().await.dirty(),
                "its change waits for the next copy"
            );
            let started = std::time::Instant::now();
            assert_eq!(
                persist_now(&store, &blocks, Duration::from_secs(2)).await,
                Ok(())
            );
            let waited = started.elapsed();
            assert!(
                waited >= long * (state_store::COPY_SPACING - 1),
                "the answer copied {waited:?} after a 100 ms copy"
            );
            assert_eq!(store.submitted(), 1);
        });
        let on_disk = state_store::read_state(&path).unwrap().unwrap();
        assert!(on_disk.claims.iter().any(|c| c.target == "198.51.100.150"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// RC-2: an answer whose wait ends before the next copy is due does not copy early. After a
    /// copy that took one second, the next may start four seconds after it began; an answer
    /// waiting two seconds says its outcome is unknown and leaves the change for that copy
    /// (Codex finding 273bcf5d on #83: it copied at 3.003 s).
    #[test]
    fn an_answer_that_cannot_wait_for_the_spacing_does_not_copy_early() {
        let path = std::path::PathBuf::from(temp_log("spacing-deadline")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = StateStore::new(path.clone());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            store.copied(std::time::Instant::now(), Duration::from_secs(1));
            blocks
                .lock()
                .await
                .add_local(
                    parse_target("198.51.100.160").unwrap(),
                    block_table::ClaimKind::Operator,
                    "deadline",
                    block_table::local_ms(),
                )
                .unwrap();
            let answer = persist_now(&store, &blocks, Duration::from_millis(500)).await;
            assert!(
                answer
                    .as_ref()
                    .is_err_and(|e| e.contains("not yet durable")),
                "{answer:?}"
            );
            assert_eq!(store.submitted(), 0, "no copy before the spacing");
            assert!(
                blocks.lock().await.dirty(),
                "the change waits for the next copy"
            );
            assert!(
                !store.healthy(now_ms() + stale_ms()),
                "the change it left uncopied is not counted as pending"
            );
        });
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Past `STALE_AFTER` plus one second, in ms: a change pending since now is stale then.
    fn stale_ms() -> u64 {
        u64::try_from(state_store::STALE_AFTER.as_millis()).unwrap() + 1000
    }

    /// RC-2, measurement 2026-12-16: while the writer frees the snapshot it wrote, the tick leaves
    /// the table uncopied, though the slot is free and the copy due: it would wait for the freeing
    /// with the table held.
    #[test]
    fn the_tick_makes_no_copy_while_the_writer_frees_the_last_one() {
        use std::sync::mpsc;
        let path = std::env::temp_dir()
            .join(format!("state-releasing-{}", std::process::id()))
            .join("state.json");
        let (go, gate) = mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let write: Arc<state_store::WriteFn> = Arc::new(move |_, _| {
            let _ = gate.lock().unwrap().recv();
            Ok(())
        });
        let store = Arc::new(StateStore::with_writer(path, write));
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let ban = |table: &mut BlockTable<AcceptLists>, last: u8| {
            table
                .add_local(
                    parse_target(&format!("198.51.100.{last}")).unwrap(),
                    block_table::ClaimKind::Operator,
                    "freed",
                    block_table::local_ms(),
                )
                .unwrap();
        };
        let due = || {
            store.copied(
                std::time::Instant::now() - Duration::from_secs(1),
                Duration::from_millis(1),
            );
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            ban(&mut *blocks.lock().await, 190);
            assert_eq!(submit_state(&store, &blocks).await, Some(1));
            store.wait_handoff(Duration::from_secs(5)).await;
            // A copy that does not end keeps the writer from freeing what it has written.
            let (began, begun) = mpsc::channel::<()>();
            let (end, ended) = mpsc::channel::<()>();
            let s2 = store.clone();
            let copy = std::thread::spawn(move || {
                s2.copy_for_writer(move || {
                    began.send(()).unwrap();
                    // A bound, so that a tick that does copy fails below and does not hang.
                    let _ = ended.recv_timeout(Duration::from_secs(5));
                });
            });
            begun.recv().unwrap();
            go.send(()).unwrap();
            store.wait_durable(1, Duration::from_secs(5)).await.unwrap();
            due();
            ban(&mut *blocks.lock().await, 191);
            assert!(store.releasing() && !store.handoff_waiting());
            assert_eq!(submit_state(&store, &blocks).await, None, "a copy now");
            assert!(blocks.lock().await.dirty());
            assert!(
                !store.healthy(now_ms() + stale_ms()),
                "the change left uncopied is not counted as pending"
            );
            let _ = end.send(());
            copy.join().unwrap();
            store.wait_handoff(Duration::from_secs(5)).await;
            due();
            assert_eq!(submit_state(&store, &blocks).await, Some(2));
            go.send(()).unwrap();
        });
    }

    /// RC-2: a change the spacing leaves in the table counts as pending, so a copy spaced past
    /// `STALE_AFTER` turns health bad instead of reporting zero pending (Codex finding cf6b0e5b
    /// on #83: unwritten at 5.2 s, healthy, 0 s pending). The copy that takes it clears it.
    #[test]
    fn a_change_the_spacing_leaves_uncopied_counts_as_pending() {
        let path = std::path::PathBuf::from(temp_log("spacing-pending")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = StateStore::new(path.clone());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(submit_state(&store, &blocks).await, None, "a clean table");
            assert!(
                store.healthy(now_ms() + stale_ms()),
                "nothing left uncopied"
            );
            store.copied(std::time::Instant::now(), Duration::from_secs(3));
            blocks
                .lock()
                .await
                .add_local(
                    parse_target("198.51.100.170").unwrap(),
                    block_table::ClaimKind::Operator,
                    "uncopied",
                    block_table::local_ms(),
                )
                .unwrap();
            assert_eq!(
                submit_state(&store, &blocks).await,
                None,
                "within the spacing"
            );
            assert!(
                !store.healthy(now_ms() + stale_ms()),
                "a change the spacing left uncopied is not counted as pending"
            );
            store.copied(
                std::time::Instant::now() - Duration::from_secs(1),
                Duration::from_millis(1),
            );
            let generation = submit_state(&store, &blocks).await.unwrap();
            store
                .wait_durable(generation, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(store.healthy(now_ms()), "written: nothing pending");
        });
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// RC-2: an answer that finds the writer behind leaves its change uncopied, and it stays
    /// pending after the writer catches up with the copies before it.
    #[test]
    fn an_answer_that_finds_the_writer_behind_leaves_its_change_pending() {
        use std::sync::{Condvar, Mutex};
        let path = std::path::PathBuf::from(temp_log("behind-pending")).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let held = gate.clone();
        let write: Arc<state_store::WriteFn> = Arc::new(move |path, state| {
            let open = held.0.lock().unwrap();
            let (open, _) = held
                .1
                .wait_timeout_while(open, Duration::from_secs(10), |open| !*open)
                .unwrap();
            drop(open);
            state_store::save_state(path, state)
        });
        let store = StateStore::with_writer(path.clone(), write);
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let ban = |table: &mut BlockTable<AcceptLists>, last: u8| {
            table
                .add_local(
                    parse_target(&format!("198.51.100.{last}")).unwrap(),
                    block_table::ClaimKind::Operator,
                    "behind",
                    block_table::local_ms(),
                )
                .unwrap();
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            ban(&mut *blocks.lock().await, 180);
            assert_eq!(submit_state(&store, &blocks).await, Some(1));
            store.wait_handoff(Duration::from_secs(2)).await;
            // The next copy is due now (`COPY_SPACING`).
            store.copied(
                std::time::Instant::now() - Duration::from_secs(1),
                Duration::from_millis(1),
            );
            ban(&mut *blocks.lock().await, 181);
            assert_eq!(
                submit_state(&store, &blocks).await,
                Some(2),
                "fills the slot"
            );
            ban(&mut *blocks.lock().await, 182);
            let answer = persist_now(&store, &blocks, Duration::from_millis(300)).await;
            assert!(
                answer.as_ref().is_err_and(|e| e.contains("behind")),
                "{answer:?}"
            );
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            store.wait_durable(2, Duration::from_secs(5)).await.unwrap();
            assert!(blocks.lock().await.dirty());
            assert!(
                !store.healthy(now_ms() + stale_ms()),
                "the change the answer left uncopied is not counted as pending"
            );
        });
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// ADR-0018: a node that does not share its own claims (observe mode) sends a peer nothing
    /// for its detections; a sharing node sends the new claim. `shares_own` could return either
    /// value unnoticed (mutation sweep 2026-10-07).
    /// Every decision is counted under its source and result (`interdict_detections_total`): a
    /// detector that misfires shows as a surge of its own, before the map fills.
    /// A local decision that read the policy before a protection change took the table lock
    /// is refused once the address is protected (the host refresh rechecks only what the
    /// table holds when it runs).
    #[tokio::test]
    async fn a_detection_racing_a_protection_change_is_refused() {
        let path = std::env::temp_dir()
            .join(format!("sokol-detect-race-{}", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_file(&path);
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let (registry, crypto) = (
            PeerRegistry::new(TrustStore::default()),
            Arc::new(NodeCrypto::generate()),
        );
        let handle = PolicyHandle::new(BlockPolicy::builtin());
        let target = parse_target("198.51.100.80").unwrap();
        let held = blocks.lock().await;
        let change = async {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            let mut policy = BlockPolicy::builtin();
            policy.protect(target, "test");
            handle.replace(policy);
            let current = handle.current();
            let mut table = held;
            table.recheck(|n| current.check_net(n).is_ok(), block_table::local_ms());
        };
        let (outcome, ()) = tokio::join!(
            enforce_block_local(
                target,
                "race test",
                &blocks,
                &db,
                &registry,
                1,
                &crypto,
                &handle,
                Detection::default(),
            ),
            change
        );
        assert!(
            !blocks.lock().await.is_blocked(target),
            "a protected address is blocked"
        );
        assert_eq!(outcome, Enforcement::Refused);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn each_decision_is_counted_under_its_source() {
        let path = temp_log("detections");
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let registry = PeerRegistry::new(TrustStore::default());
        let crypto = Arc::new(NodeCrypto::generate());
        let mut policy = BlockPolicy::builtin();
        policy.protect("198.51.100.99/32".parse().unwrap(), "test");
        let policy = PolicyHandle::new(policy);
        // The counters are process-wide: a name no other test uses.
        let source = "count-test-source";
        let decide = |target: &'static str, event: Option<(&'static str, &'static str)>| {
            let (blocks, db, registry, crypto, policy) = (
                blocks.clone(),
                db.clone(),
                &registry,
                crypto.clone(),
                &policy,
            );
            async move {
                enforce_block_local(
                    parse_target(target).unwrap(),
                    "count test",
                    &blocks,
                    &db,
                    registry,
                    1,
                    &crypto,
                    policy,
                    Detection {
                        source,
                        event,
                        requested: None,
                    },
                )
                .await
            }
        };
        decide("198.51.100.90", Some((source, "1"))).await;
        decide("198.51.100.91", None).await;
        decide("198.51.100.90", Some((source, "1"))).await; // the same event again
        decide("198.51.100.99", None).await; // protected
        let counts = detections::rows()
            .into_iter()
            .find(|(s, _)| s == source)
            .map(|(_, c)| c);
        assert_eq!(
            counts,
            Some([2, 0, 1, 1]),
            "enforced, pending, refused, duplicate"
        );
        drop(db);
        std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
    }

    /// A detection that waits for the table lock must not record a
    /// decision time earlier than a time the table was already advanced to while it waited
    /// (the node's tick reads its time under the lock). Otherwise replay, which ticks at the
    /// recorded `At:`, sees a table the node never had and reports a false MISMATCH.
    #[tokio::test]
    async fn a_waiting_detection_records_a_time_not_before_the_table_moved_on() {
        let path = temp_log("at-under-lock");
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let registry = PeerRegistry::new(TrustStore::default());
        let crypto = Arc::new(NodeCrypto::generate());
        let policy = PolicyHandle::new(BlockPolicy::builtin());
        let target = parse_target("198.51.100.79").unwrap();
        // The tick holds the lock while the detection is submitted.
        let held = blocks.clone().lock_owned().await;
        let (b, d) = (blocks.clone(), db.clone());
        let task = tokio::spawn(async move {
            enforce_block_local(
                target,
                "ids",
                &b,
                &d,
                &registry,
                1,
                &crypto,
                &policy,
                Detection::default(),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut held = held;
        let tick_at = block_table::local_ms();
        held.tick(tick_at);
        drop(held);
        task.await.unwrap();
        assert!(db.flush(Duration::from_secs(2)));
        let records = read_audit(&path);
        let at: u64 = records[0]
            .split('|')
            .find_map(|f| f.strip_prefix("At:"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            at >= tick_at,
            "decision recorded At:{at}, {} ms before the tick the table already applied",
            tick_at - at
        );
        drop(db);
        std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn own_detections_reach_peers_only_when_the_node_shares_them() {
        for share in [false, true] {
            let path = temp_log(&format!("share-{}", share));
            let db = Arc::new(SentinelDb::init(&path, None).unwrap());
            let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
                AcceptLists,
                TtlPolicy {
                    base: Duration::from_secs(60),
                    max: Duration::from_secs(600),
                },
                1,
            )));
            blocks.lock().await.set_share_own(share);
            let registry = PeerRegistry::new(TrustStore::default());
            let (tx, mut rx) = mpsc::channel(8);
            let link = p2p::PeerLink {
                urgent: tx.clone(),
                bulk: tx,
                features: Arc::from(Vec::new()),
            };
            registry
                .add_peer("127.0.0.1:1".parse().unwrap(), link, 2, 1)
                .await;
            let crypto = Arc::new(NodeCrypto::generate());
            let policy = PolicyHandle::new(BlockPolicy::builtin());
            let target = parse_target("198.51.100.78").unwrap();
            enforce_block_local(
                target,
                "share test",
                &blocks,
                &db,
                &registry,
                1,
                &crypto,
                &policy,
                Detection::default(),
            )
            .await;
            assert!(
                blocks.lock().await.is_blocked(target),
                "enforced either way"
            );
            let mut sent = 0;
            while rx.try_recv().is_ok() {
                sent += 1;
            }
            assert_eq!(sent, usize::from(share), "share_own = {}", share);
            drop(db);
            std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        }
    }

    /// ADR-0035: a claim an observing source holds is sent when a dropping source joins it, though
    /// it is not new, also where a peer's claim made the entry act all along.
    #[tokio::test]
    async fn a_withheld_claim_is_sent_when_a_dropping_source_joins_it() {
        for peer_blocks in [false, true] {
            let path = temp_log(&format!("withheld-{}", peer_blocks));
            let db = Arc::new(SentinelDb::init(&path, None).unwrap());
            let ttl = TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            };
            let target = parse_target("198.51.100.78").unwrap();
            let mut table = BlockTable::with_lists(AcceptLists, ttl, 1);
            table
                .set_source_modes(
                    &[("ids".into(), block_table::SourceMode::Observe)],
                    block_table::SourceMode::Drop,
                )
                .unwrap();
            if peer_blocks {
                let mut peer = BlockTable::with_lists(AcceptLists, ttl, 2);
                let now = block_table::local_ms();
                peer.add_local(target, ClaimKind::Detector, "peer", now)
                    .unwrap();
                table.adopt(peer.snapshot(now).0.remove(0), true, now);
            }
            let blocks = Arc::new(tokio::sync::Mutex::new(table));
            let registry = PeerRegistry::new(TrustStore::default());
            let (tx, mut rx) = mpsc::channel(8);
            let link = p2p::PeerLink {
                urgent: tx.clone(),
                bulk: tx,
                features: Arc::from(Vec::new()),
            };
            registry
                .add_peer("127.0.0.1:1".parse().unwrap(), link, 2, 1)
                .await;
            let crypto = Arc::new(NodeCrypto::generate());
            let policy = PolicyHandle::new(BlockPolicy::builtin());
            let mut sent = Vec::new();
            for source in ["ids", "crowdsec", "crowdsec"] {
                enforce_block_local(
                    target,
                    "withheld test",
                    &blocks,
                    &db,
                    &registry,
                    1,
                    &crypto,
                    &policy,
                    Detection {
                        source,
                        // The same end each time, so a repeat is no new claim.
                        requested: Some(Duration::from_secs(60)),
                        ..Detection::default()
                    },
                )
                .await;
                let mut n = 0;
                while rx.try_recv().is_ok() {
                    n += 1;
                }
                sent.push(n);
            }
            assert_eq!(sent, [0, 1, 0], "a peer blocks it too: {peer_blocks}");
            drop(db);
            std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn local_decision_is_audited_before_cancellable_mesh_publication() {
        let path = temp_log("shutdown-decision");
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let registry = PeerRegistry::new(TrustStore::default());
        // Hold the actual registry write lock, so its broadcast read lock suspends.
        let peers = registry.peers_for_test();
        let guard = peers.write().await;
        let crypto = Arc::new(NodeCrypto::generate());
        let policy = PolicyHandle::new(BlockPolicy::builtin());
        let target = parse_target("198.51.100.77").unwrap();
        let (b, d) = (blocks.clone(), db.clone());
        let mut producers = shutdown::Producers::new();
        producers.spawn(async move {
            enforce_block_local(
                target,
                "shutdown test",
                &b,
                &d,
                &registry,
                1,
                &crypto,
                &policy,
                Detection {
                    source: "cancel-test-source",
                    ..Detection::default()
                },
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !blocks.lock().await.is_blocked(target) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // The mutation has happened, while broadcast still cannot complete.
        assert!(db.flush(Duration::from_secs(2)));
        let records = read_audit(&path);
        assert_eq!(
            records.len(),
            1,
            "accepted decision has no audit before network await"
        );
        assert!(records[0].starts_with("DYNAMIC_BLOCK_V4|IP:198.51.100.77|"));
        producers.quiesce().await;
        // Counted with the decision, not after the publication shutdown cancelled.
        assert_eq!(
            detections::rows()
                .into_iter()
                .find(|(s, _)| s == "cancel-test-source")
                .map(|(_, c)| c),
            Some([1, 0, 0, 0])
        );
        drop(guard);
        assert!(blocks.lock().await.is_blocked(target));
        db.append("NODE_SHUTDOWN".into());
        assert!(db.flush(Duration::from_secs(2)));
        assert_eq!(read_audit(&path).last().unwrap(), "NODE_SHUTDOWN");
        drop(db);
        std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn producer_quiescence_keeps_shutdown_record_last() {
        let path = temp_log("shutdown-final");
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let mut producers = shutdown::Producers::new();
        let children = producers.spawner();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let producer_db = db.clone();
        producers.spawn(async move {
            children.spawn(async move {
                producer_db.append_client_log("accepted before shutdown");
                let _ = started.send(());
                let _ = blocked.await;
                producer_db.append_client_log("late after shutdown");
            });
            std::future::pending::<()>().await;
        });
        ready.await.unwrap();
        producers.quiesce().await;
        db.append("NODE_SHUTDOWN".into());
        assert!(db.flush(Duration::from_secs(2)));
        assert!(
            release.send(()).is_err(),
            "child receiver must be dropped before final fsync"
        );
        let records = read_audit(&path);
        assert_eq!(
            records,
            [
                "CLIENT_LOG|Message:accepted before shutdown",
                "NODE_SHUTDOWN"
            ]
        );
        assert_eq!(db.status().lost, 0);
        drop(db);
        std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
    }

    #[test]
    fn client_logs_cannot_supply_replay_authority() {
        let path = temp_log("client-origin");
        let db = SentinelDb::init(&path, None).unwrap();
        let start = crate::replay::StartContext {
            build: "client-test".into(),
            node: 1,
            ttl_base_secs: 60,
            ttl_max_secs: 600,
        }
        .record();
        let first = "DYNAMIC_BLOCK_V4|IP:198.51.100.7|TTL:60s|Reason:ids: scan|Enforced|Claim:new|At:1000000|Event:ids/1";
        // Entire valid-looking records, including an unkeyed start digest, sent by clients.
        db.append_client_log(&start);
        db.append_client_log(first);
        assert!(db.flush(Duration::from_secs(2)));
        let untrusted =
            crate::replay::replay_file(std::path::Path::new(&path), "client-test").unwrap();
        let untrusted_status =
            crate::replay::print_report(std::path::Path::new(&path), "client-test");
        assert_eq!(
            untrusted_status, 2,
            "client-only log is not a reproduced node run"
        );
        assert_eq!(untrusted.reproduced, 0);

        db.append(start);
        db.append(first.into());
        let decoys = [
            "STATE_RESTORED|Blocks:100|Refused:0",
            "AUDIT_LOST|Records:1",
            "AUDIT_QUEUE_OVERFLOW|Dropped:1",
            "SIGNAL_DUPLICATE|IP:198.51.100.7|At:1001000|Event:ids/2",
            "DETECTOR_RETRACT|Result:lifted|IP:198.51.100.7|At:1001000|Event:ids/1",
            "NODE_START|Build:unknown|Node:9|TtlBase:1|TtlMax:1|Digest:fake",
            "\n\0|Reason:скан|At:0\nAUDIT_LOST|Records:1",
        ];
        for text in decoys {
            db.append_client_log(text);
        }
        db.append("DYNAMIC_BLOCK_V4|IP:198.51.100.7|TTL:120s|Reason:ids: scan|Enforced|Claim:new|At:1002000|Event:ids/2".into());
        assert!(db.flush(Duration::from_secs(2)));
        let report =
            crate::replay::replay_file(std::path::Path::new(&path), "client-test").unwrap();
        assert_eq!(report.reproduced, 2);
        assert!(report.audit_gaps.is_empty());
        assert!(report.mismatched.is_empty());
        assert!(report.insufficient.is_empty());
        assert_eq!(
            crate::replay::print_report(std::path::Path::new(&path), "client-test"),
            0
        );
        // Real writer/reader, not a hand-written fixture: preserve the trimmed text in one
        // length-framed record even when it contains separators, newlines or NUL.
        let mut reader = common::audit_log::AuditReader::open(std::path::Path::new(&path)).unwrap();
        let mut payloads = Vec::new();
        while let Some(record) = reader.next_record().unwrap() {
            payloads.push(record.payload);
        }
        for text in decoys {
            assert!(payloads.contains(&format!("CLIENT_LOG|Message:{}", text.trim()).into_bytes()));
        }
    }

    fn read_audit(path: &str) -> Vec<String> {
        let mut reader = common::audit_log::AuditReader::open(std::path::Path::new(path)).unwrap();
        let mut lines = Vec::new();
        while let Some(record) = reader.next_record().unwrap() {
            lines.push(String::from_utf8(record.payload).unwrap());
        }
        lines
    }

    fn loss_test_prefix() -> Vec<String> {
        vec![crate::replay::StartContext {
            build: "loss-test".into(), node: 1, ttl_base_secs: 60, ttl_max_secs: 600,
        }.record(), "DYNAMIC_BLOCK_V4|IP:198.51.100.7|TTL:60s|Reason:ids: scan|Enforced|Claim:new|At:1000000|Event:ids/1".into()]
    }

    // A real bounded channel can be filled before its real writer starts, so no
    // scheduler race or production test hook is needed to force TrySendError::Full.
    fn paused_audit(
        name: &str,
        capacity: usize,
    ) -> (
        SentinelDb,
        AuditWriter,
        std::sync::mpsc::Receiver<AuditMsg>,
        String,
    ) {
        let path = temp_log(name);
        let mut log = AuditLog::open(std::path::Path::new(&path)).unwrap();
        for line in loss_test_prefix() {
            log.append(line.as_bytes()).unwrap();
        }
        log.sync().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(capacity);
        let health = Arc::new(AuditHealth::default());
        let db = SentinelDb {
            tx,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            overflow_total: std::sync::atomic::AtomicU64::new(0),
            health: health.clone(),
        };
        let writer = AuditWriter {
            log: Some(log),
            path: path.clone().into(),
            rotation: None,
            health,
            last_sync: std::time::Instant::now(),
            lost_pending: 0,
        };
        (db, writer, rx, path)
    }

    #[test]
    fn oversized_audit_records_are_counted_and_marked_before_following_data_or_flush() {
        let mut observations = Vec::new();
        for following in [false, true] {
            let path = temp_log(if following {
                "oversize-next"
            } else {
                "oversize-tail"
            });
            let db = SentinelDb::init(&path, None).unwrap();
            let mut expected = loss_test_prefix();
            for line in &expected {
                db.append(line.clone());
            }
            db.append("x".repeat(common::audit_log::MAX_PAYLOAD + 1));
            if following {
                db.append("AFTER_LOSS".into());
            }
            let flushed = db.flush(Duration::from_secs(2));
            expected.push("AUDIT_LOST|Records:1".into());
            if following {
                expected.push("AFTER_LOSS".into());
            }
            let status = db.status();
            let lines = read_audit(&path);
            let replay = crate::replay::print_report(std::path::Path::new(&path), "loss-test");
            observations.push((flushed, status, lines, expected, replay));
        }
        for (flushed, status, lines, expected, replay) in observations {
            assert!(flushed, "the loss notice and surviving records should sync");
            assert_eq!(status.lost, 1);
            assert!(
                status.healthy,
                "oversize rejection does not poison a writable log"
            );
            assert_eq!(lines, expected);
            assert_eq!(replay, 2, "a synced gap is not complete evidence");
        }
    }

    #[test]
    fn a_flush_records_real_queue_overflow_without_a_following_record() {
        let (db, writer, rx, path) = paused_audit("overflow-flush", 1);
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        db.tx.try_send(AuditMsg::Flush(ack_tx)).unwrap();
        db.append("DROPPED".into()); // The queued barrier fills the real bounded channel.
        assert_eq!(db.overflow_total(), 1);
        let dropped = db.dropped.clone();
        let thread = std::thread::spawn(move || writer.run(rx, dropped));
        let flushed = ack_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let lines = read_audit(&path);
        let pending = db.dropped.load(std::sync::atomic::Ordering::Relaxed);
        drop(db);
        thread.join().unwrap();
        assert!(flushed);
        assert_eq!(pending, 0, "the barrier must drain the loss counter");
        let mut expected = loss_test_prefix();
        expected.push("AUDIT_QUEUE_OVERFLOW|Dropped:1".into());
        assert_eq!(lines, expected);
        assert_eq!(
            crate::replay::print_report(std::path::Path::new(&path), "loss-test"),
            2
        );
    }

    #[test]
    fn idle_sync_records_real_queue_overflow_without_a_following_record() {
        let (db, writer, rx, path) = paused_audit("overflow-idle", 0);
        db.append("DROPPED".into()); // No receiver is waiting on this rendezvous channel.
        assert_eq!(db.overflow_total(), 1);
        let dropped = db.dropped.clone();
        let thread = std::thread::spawn(move || writer.run(rx, dropped));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while db
            .health
            .last_sync_ok_ms
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Capture evidence BEFORE dropping the sender: disconnected final-sync cannot
        // make an idle-sync regression pass after the fact.
        let synced = db
            .health
            .last_sync_ok_ms
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0;
        let pending = db.dropped.load(std::sync::atomic::Ordering::Relaxed);
        let lines = read_audit(&path);
        drop(db);
        thread.join().unwrap();
        assert!(synced);
        assert_eq!(pending, 0);
        let mut expected = loss_test_prefix();
        expected.push("AUDIT_QUEUE_OVERFLOW|Dropped:1".into());
        assert_eq!(lines, expected);
    }

    #[test]
    fn disconnected_final_sync_records_real_queue_overflow() {
        let (db, writer, rx, path) = paused_audit("overflow-disconnect", 0);
        db.append("DROPPED".into());
        assert_eq!(db.overflow_total(), 1);
        let dropped = db.dropped.clone();
        let observed_dropped = dropped.clone();
        let health = db.health.clone();
        drop(db);
        let thread = std::thread::spawn(move || writer.run(rx, dropped));
        thread.join().unwrap();
        let mut expected = loss_test_prefix();
        expected.push("AUDIT_QUEUE_OVERFLOW|Dropped:1".into());
        assert_eq!(read_audit(&path), expected);
        assert_eq!(
            observed_dropped.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(
            health
                .last_sync_ok_ms
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0,
            "appending the notice without a successful final sync is not enough"
        );
    }

    #[test]
    fn a_failed_loss_notice_retains_its_count_until_recovery() {
        use std::sync::atomic::Ordering;
        let (db, mut writer, _rx, path) = paused_audit("notice-recovery", 1);
        writer.log = None; // Release the real log's exclusive writer lock.
        let saved_path = writer.path.clone();
        let unavailable = saved_path.parent().unwrap().join("unavailable");
        std::fs::create_dir(&unavailable).unwrap();
        writer.path = unavailable.clone(); // Opening a directory as a log fails.
                                           // Both the failing directory and its .lock sibling stay inside this test's directory.
        db.dropped.store(5, Ordering::Relaxed);
        writer.record("LOST_WHILE_UNAVAILABLE".into(), &db.dropped);
        assert_eq!(db.dropped.load(Ordering::Relaxed), 5);
        assert_eq!(db.status().lost, 1);
        assert!(!writer.sync(&db.dropped));
        assert_eq!(
            db.dropped.load(Ordering::Relaxed),
            5,
            "failed sync must not erase notices"
        );
        writer.path = saved_path;
        std::fs::remove_file(unavailable.with_extension("lock")).unwrap();
        std::fs::remove_dir(unavailable).unwrap();
        db.dropped.fetch_add(2, Ordering::Relaxed); // New drops join the retained count.
        writer.record("AFTER_RECOVERY".into(), &db.dropped);
        assert!(writer.sync(&db.dropped));
        assert_eq!(db.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(
            db.status().lost,
            1,
            "a failed notice isn't another lost user record"
        );
        let mut expected = loss_test_prefix();
        expected.extend([
            "AUDIT_LOST|Records:1".into(),
            "AUDIT_QUEUE_OVERFLOW|Dropped:7".into(),
            "AFTER_RECOVERY".into(),
        ]);
        assert_eq!(read_audit(&path), expected);
        assert_eq!(
            crate::replay::print_report(std::path::Path::new(&path), "loss-test"),
            2
        );
    }

    /// F07: with an event every 30 ms the old writer's 100 ms receive timeout never fired and
    /// nothing was fsynced until 64 records had piled up (about 2 s here).
    #[test]
    fn a_steady_stream_is_fsynced_within_the_interval() {
        // A writer that stopped syncing would show the whole stream's age (1.8 s and more);
        // half of it leaves room for a slow fsync on a loaded host, where a 250 ms bound
        // failed (301 ms, CI mutants job, 2026-10-08) without anything being wrong.
        let db = SentinelDb::init(&temp_log("steady"), None).unwrap();
        for i in 0..60 {
            db.append(format!("EVENT|{}", i));
            std::thread::sleep(Duration::from_millis(30));
        }
        let status = db.status();
        assert!(status.healthy);
        assert!(
            status.last_sync_age_ms < 900,
            "last fsync {} ms ago under a 1.8 s stream of events every 30 ms",
            status.last_sync_age_ms
        );
        assert!(db.flush(Duration::from_secs(2)));
    }

    #[test]
    fn a_second_node_cannot_open_the_same_audit_log() {
        let path = temp_log("twice");
        let _first = SentinelDb::init(&path, None).unwrap();
        let second = SentinelDb::init(&path, None);
        assert!(
            second.is_err(),
            "two writers would interleave sequence numbers"
        );
    }

    /// RC-2 finding 4: a whole table sent to a peer is counted once, when every frame is
    /// queued; a snapshot to a peer that is not connected is not.
    #[tokio::test]
    async fn rc2_snapshot_count_counts_a_whole_table_once_and_not_an_unsent_one() {
        use std::sync::atomic::Ordering;
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            TtlPolicy {
                base: Duration::from_secs(60),
                max: Duration::from_secs(600),
            },
            1,
        )));
        let registry = PeerRegistry::new(TrustStore::default());
        let (tx, mut rx) = mpsc::channel(64);
        let link = p2p::PeerLink {
            urgent: tx.clone(),
            bulk: tx,
            features: Arc::from(Vec::new()),
        };
        let peer: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        registry.add_peer(peer, link, 2, 1).await;
        let crypto = Arc::new(NodeCrypto::generate());
        send_snapshot(peer, &blocks, &registry, 1, &crypto).await;
        assert!(
            rx.try_recv().is_ok(),
            "the snapshot reached the peer's queue"
        );
        assert_eq!(registry.stats.snapshots_sent.load(Ordering::Relaxed), 1);
        send_snapshot(
            "127.0.0.9:1".parse().unwrap(),
            &blocks,
            &registry,
            1,
            &crypto,
        )
        .await;
        assert_eq!(
            registry.stats.snapshots_sent.load(Ordering::Relaxed),
            1,
            "a snapshot to a peer that is not connected was counted"
        );
    }

    /// A mesh is upgraded node by node: a peer that announced `settled-digest` gets that digest
    /// and no other, one that did not gets the digest it knows, and each agrees with its sender.
    #[tokio::test]
    async fn each_peer_gets_the_one_digest_it_understands() {
        let ttl = TtlPolicy {
            base: Duration::from_secs(300),
            max: Duration::from_secs(600),
        };
        let mut table = BlockTable::with_lists(AcceptLists, ttl, 1);
        let target = parse_target("198.51.100.79").unwrap();
        let now = block_table::local_ms();
        let claim = table
            .add_local(target, block_table::ClaimKind::Detector, "x", now)
            .unwrap()
            .claim;
        let blocks = Arc::new(tokio::sync::Mutex::new(table));
        let registry = PeerRegistry::new(TrustStore::default());
        let crypto = NodeCrypto::generate();
        let mut queues = Vec::new();
        for (node, features) in [
            (2, vec![p2p::FEATURE_SETTLED_DIGEST.to_string()]),
            (3, vec![]),
        ] {
            let (urgent, rx) = tokio::sync::mpsc::channel(8);
            let (bulk, _) = tokio::sync::mpsc::channel(8);
            let link = p2p::PeerLink {
                urgent,
                bulk,
                features: features.into(),
            };
            let addr = format!("127.0.0.1:{node}").parse().unwrap();
            registry.add_peer(addr, link, node, node).await;
            queues.push(rx);
        }
        assert!(queue_own_digest(&blocks, &registry, 1, &crypto).await);
        let mut peer = BlockTable::with_lists(AcceptLists, ttl, 2);
        peer.adopt(claim, true, now);
        let mut got = Vec::new();
        for rx in &mut queues {
            while let Ok(envelope) = rx.try_recv() {
                got.push(match serde_json::from_slice(&envelope.payload).unwrap() {
                    p2p::NetworkMessage::Command(MeshCommand::SettledDigest {
                        issuer,
                        at_ms,
                        digest,
                    }) => (
                        "settled",
                        block_table::digest_from(peer.settled_ids_of(issuer, at_ms, now)) == digest,
                    ),
                    p2p::NetworkMessage::Command(MeshCommand::Digest { issuer, digest }) => {
                        ("plain", peer.digest_of(issuer, now) == digest)
                    }
                    other => panic!("unexpected queued message {:?}", other),
                });
            }
            got.push(("-", true));
        }
        assert_eq!(
            got,
            [("settled", true), ("-", true), ("plain", true), ("-", true)]
        );
        assert!(matches!(
            p2p::NetworkMessage::handshake(1),
            p2p::NetworkMessage::Handshake { features, .. } if features.iter().any(|f| f == p2p::FEATURE_SETTLED_DIGEST)
        ));
    }

    /// Review of #99 (F1): a digest hashes this node's own claims, so a peer must read it after
    /// every own claim it names. Here the decision has changed the table and waits for the
    /// registry (its actual write lock held) when a tick comes; once the lock is free the tick
    /// may take the registry first. A lossless peer that reads the queue in order must hold what
    /// the digest names, or it asks for a whole table it does not need.
    #[tokio::test]
    async fn rc2_a_digest_never_overtakes_an_own_claim_in_flight() {
        let path = temp_log("digest-claim-in-flight");
        let db = Arc::new(SentinelDb::init(&path, None).unwrap());
        let ttl = TtlPolicy {
            base: Duration::from_secs(60),
            max: Duration::from_secs(600),
        };
        let blocks = Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
            AcceptLists,
            ttl,
            1,
        )));
        let registry = PeerRegistry::new(TrustStore::default());
        let crypto = Arc::new(NodeCrypto::generate());
        let policy = PolicyHandle::new(BlockPolicy::builtin());
        let (urgent, mut rx) = tokio::sync::mpsc::channel(8);
        let (bulk, _bulk_rx) = tokio::sync::mpsc::channel(8);
        registry
            .add_peer(
                "127.0.0.1:9".parse().unwrap(),
                p2p::PeerLink {
                    urgent,
                    bulk,
                    features: Arc::from(vec![]),
                },
                2,
                1,
            )
            .await;
        let peers = registry.peers_for_test();
        let guard = peers.write().await;
        let target = parse_target("198.51.100.78").unwrap();
        // The pinned futures borrow the table and the log; they end with this block.
        let queued = {
            let decision = enforce_block_local(
                target,
                "digest order",
                &blocks,
                &db,
                &registry,
                1,
                &crypto,
                &policy,
                Detection::default(),
            );
            tokio::pin!(decision);
            assert!(futures_util::poll!(&mut decision).is_pending());
            let tick = queue_own_digest(&blocks, &registry, 1, &crypto);
            tokio::pin!(tick);
            let early = futures_util::poll!(&mut tick);
            drop(guard);
            let (queued, _) = tokio::join!(
                biased;
                async {
                    match early {
                        std::task::Poll::Ready(queued) => queued,
                        std::task::Poll::Pending => (&mut tick).await,
                    }
                },
                decision
            );
            queued
        };
        if !queued {
            assert!(
                queue_own_digest(&blocks, &registry, 1, &crypto).await,
                "no digest once nothing was in flight"
            );
        }
        let mut peer = BlockTable::with_lists(AcceptLists, ttl, 2);
        let (mut claims, mut digests, mut mismatches) = (0, 0, 0);
        while let Ok(envelope) = rx.try_recv() {
            match serde_json::from_slice(&envelope.payload).unwrap() {
                p2p::NetworkMessage::Command(MeshCommand::Claim { claim }) => {
                    peer.adopt(claim, true, block_table::local_ms());
                    claims += 1;
                }
                p2p::NetworkMessage::Command(MeshCommand::Digest { issuer, digest }) => {
                    mismatches +=
                        usize::from(peer.digest_of(issuer, block_table::local_ms()) != digest);
                    digests += 1;
                }
                other => panic!("unexpected queued message {:?}", other),
            }
        }
        assert_eq!((claims, digests), (1, 1));
        assert_eq!(
            mismatches, 0,
            "a digest reached the peer before an own claim it names"
        );
        drop(db);
        std::fs::remove_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
    }
}

/// ADR-0035: the `--source-mode` flag and the audit records of the modes.
#[cfg(test)]
mod source_mode_flag_tests {
    use super::*;

    #[test]
    fn a_source_mode_names_a_source_and_observe_or_drop() {
        assert_eq!(
            parse_source_mode("suricata=observe"),
            Ok(("suricata".to_string(), Enforce::Observe))
        );
        assert_eq!(
            parse_source_mode("crowd.sec_1-x=drop"),
            Ok(("crowd.sec_1-x".to_string(), Enforce::Drop))
        );
        for bad in [
            "suricata",
            "=drop",
            "other=drop",
            "a b=drop",
            "suricata=block",
            &format!("{}=drop", "x".repeat(65)),
        ] {
            assert!(parse_source_mode(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn an_outcome_on_a_node_in_observe_says_observe_whatever_its_entry_did() {
        let dropped = block_table::EntryModes::default().with(false);
        assert!(observes_everything(Enforce::Observe));
        assert!(!observes_everything(Enforce::Drop));
        assert_eq!(outcome_mode(true, dropped), "observe");
        assert_eq!(outcome_mode(false, dropped), "drop");
        assert_eq!(outcome_mode(false, dropped.with(true)), "mixed");
    }

    #[test]
    fn each_configured_source_mode_is_recorded_then_the_default() {
        assert_eq!(
            source_mode_records(&[("ids".into(), Enforce::Observe)], Enforce::Drop),
            vec![
                "SOURCE_MODE|Source:ids|Mode:observe".to_string(),
                "SOURCE_MODE|Source:*|Mode:drop".to_string(),
            ]
        );
    }
}
