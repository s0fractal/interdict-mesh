use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

use crate::block_table::{Claim, ClaimId};
use crate::cluster_state::{BirdEyeView, StormLatch, StormTransition};
use crate::SentinelDb;
use common::NodeTelemetry;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum AlertLevel {
    Info,
    Warning,
    Critical,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum MeshCommand {
    /// The sender's block decision; `claim.issuer` must be the authenticated sender.
    Claim {
        claim: Claim,
    },
    /// The sender takes back its own claims (by id).
    Retract {
        issuer: u64,
        claims: Vec<ClaimId>,
    },
    Alert {
        level: AlertLevel,
        message: String,
    },
    /// The sender's own live detector claims and own retractions (every claim's issuer must be
    /// the sender). Sent when a peer (re)connects and when it asks (SyncRequest), so a node that
    /// missed messages converges. `issuer` is the sender.
    BlockSync {
        issuer: u64,
        claims: Vec<Claim>,
        retracted: Vec<ClaimId>,
    },
    /// Digest of the sender's own claims; a peer whose view of them differs sends SyncRequest
    /// (anti-entropy).
    Digest {
        issuer: u64,
        digest: String,
    },
    /// Digest of those of the sender's own claims that end more than DIGEST_MARGIN_MS after
    /// `at_ms`, the sender's clock when it was taken. The peer counts the same claims by their
    /// signed ends against `at_ms`, so neither a delay nor the difference of the two clocks makes
    /// equal views differ. Sent in place of `Digest` to peers that announced `settled-digest`.
    SettledDigest {
        issuer: u64,
        at_ms: u64,
        digest: String,
    },
    /// The sender asks for the receiver's own claims (a BlockSync).
    SyncRequest {
        issuer: u64,
    },
    /// The sender's audit chain head after `records` durable records (ADR-0021), as 64 hex
    /// digits. A receiver keeps it in its own audit log, so a later rewrite of the sender's log
    /// (even with the chain recomputed) contradicts a record the sender cannot change. Sent
    /// only to peers that announced the `audit-head` feature.
    AuditHead {
        issuer: u64,
        records: u64,
        head: String,
    },
    /// Periodic load report of `node_id` (must be the authenticated sender).
    Telemetry {
        node_id: u64,
        rx_pps: u64,
        drops_per_sec: u64,
        under_attack: bool,
        blocks_active: u64,
    },
}

/// Decisions of this node's own telemetry processor. Not serializable: they cannot be sent to
/// or received from a peer, so the transport needs no list of local-only mesh commands
/// (review 2026-10-05 W3.2; they were `MeshCommand` variants refused by `p2p.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalCommand {
    /// A detection made on this node by the orchestrator itself.
    Detection {
        ip: String,
        reason: String,
    },
    /// The cluster storm latch engaged: switch this node's XDP to strict mode.
    EngageDefense,
    DisengageDefense,
}

/// JSON bytes one BlockSync may take: the transport's frame limit is 128 KiB, and the signature,
/// envelope fields and framing need the rest (R26-02).
pub const SNAPSHOT_PAYLOAD_BUDGET: usize = 112 * 1024;

/// Splits a node's own claims and retractions into BlockSync messages whose JSON stays within
/// SNAPSHOT_PAYLOAD_BUDGET, counting claims and retracted ids alike (a large tombstone list is
/// split too). Always at least one message, so a peer learns about retractions with no claims.
pub fn pack_snapshot(issuer: u64, claims: Vec<Claim>, retracted: Vec<ClaimId>) -> Vec<MeshCommand> {
    let empty = MeshCommand::BlockSync {
        issuer,
        claims: Vec::new(),
        retracted: Vec::new(),
    };
    // Envelope wrapper ({"Command":...}) and slack for separators.
    let base = serde_json::to_vec(&empty).map_or(128, |v| v.len()) + 64;
    let mut out = Vec::new();
    let (mut cur_claims, mut cur_ids, mut size) = (Vec::new(), Vec::new(), base);
    let flush = |out: &mut Vec<MeshCommand>, c: &mut Vec<Claim>, r: &mut Vec<ClaimId>| {
        out.push(MeshCommand::BlockSync {
            issuer,
            claims: std::mem::take(c),
            retracted: std::mem::take(r),
        });
    };
    for claim in claims {
        let n = serde_json::to_vec(&claim).map_or(1024, |v| v.len()) + 1;
        if size + n > SNAPSHOT_PAYLOAD_BUDGET && !(cur_claims.is_empty() && cur_ids.is_empty()) {
            flush(&mut out, &mut cur_claims, &mut cur_ids);
            size = base;
        }
        size += n;
        cur_claims.push(claim);
    }
    for id in retracted {
        let n = id.len() + 3;
        if size + n > SNAPSHOT_PAYLOAD_BUDGET && !(cur_claims.is_empty() && cur_ids.is_empty()) {
            flush(&mut out, &mut cur_claims, &mut cur_ids);
            size = base;
        }
        size += n;
        cur_ids.push(id);
    }
    if !cur_claims.is_empty() || !cur_ids.is_empty() || out.is_empty() {
        flush(&mut out, &mut cur_claims, &mut cur_ids);
    }
    out
}

/// Splits a retraction of this node's own claims into Retract messages whose JSON stays within
/// SNAPSHOT_PAYLOAD_BUDGET, like `pack_snapshot`: a flush can retract thousands of claims, and a
/// frame over the transport limit makes every receiver drop the connection unread. None for no ids.
pub fn pack_retraction(issuer: u64, ids: Vec<ClaimId>) -> Vec<MeshCommand> {
    let empty = MeshCommand::Retract {
        issuer,
        claims: Vec::new(),
    };
    let base = serde_json::to_vec(&empty).map_or(128, |v| v.len()) + 64;
    let mut out = Vec::new();
    let (mut cur, mut size) = (Vec::new(), base);
    for id in ids {
        let n = id.len() + 3;
        if size + n > SNAPSHOT_PAYLOAD_BUDGET && !cur.is_empty() {
            out.push(MeshCommand::Retract {
                issuer,
                claims: std::mem::take(&mut cur),
            });
            size = base;
        }
        size += n;
        cur.push(id);
    }
    if !cur.is_empty() {
        out.push(MeshCommand::Retract {
            issuer,
            claims: cur,
        });
    }
    out
}

/// How often each node sends its digest to its peers.
pub const DIGEST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
/// A settled digest leaves out the claims that end this soon after it was taken. A peer reads it
/// with its clock up to MAX_CLOCK_SKEW_MS from the sender's (transit included, or the envelope is
/// refused), and it may wait as long again for its turn: up to that sum later the peer still
/// holds every claim the digest names. A held claim ends on this node's own clock, which no step
/// moves (ADR-0017), so this is for clocks that keep within one span of MAX_CLOCK_SKEW_MS while
/// the claim is held. Past that a peer may have ended it early, and one snapshot gives it back.
pub const DIGEST_MARGIN_MS: u64 = 2 * common::replay::MAX_CLOCK_SKEW_MS;

/// Whether a claim with the signed end `expires_ms` counts in a digest taken at `at_ms` (both on
/// the issuer's clock).
pub fn settled(expires_ms: Option<u64>, at_ms: u64) -> bool {
    expires_ms.is_none_or(|end| end > at_ms.saturating_add(DIGEST_MARGIN_MS))
}
/// A tick that has taken this long leaves a due digest to the next one: hashing the ids of a full
/// table takes up to 0.13 s under its lock, and with the end of every block in the kernel and a
/// copy of the state on the same tick the sum passed S7 (measurement 2026-12-15-mass-end-paced).
pub const DIGEST_PUT_OFF: std::time::Duration = std::time::Duration::from_millis(250);

/// Whether a tick that has run for `tick` sends the digest, `since` after the last one, when
/// `put_off` ticks in a row have already left it to the next. At most DIGEST_INTERVAL's worth of
/// one-second ticks do. Ticks are counted, not time: a node that was stopped for longer than that
/// has put nothing off, and its first tick is the long one.
pub fn digest_due(since: std::time::Duration, tick: std::time::Duration, put_off: u64) -> bool {
    since >= DIGEST_INTERVAL && (tick < DIGEST_PUT_OFF || put_off >= DIGEST_INTERVAL.as_secs())
}
/// How often this node offers its audit head to peers, when it changed (ADR-0021).
pub const AUDIT_HEAD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// At most one witness record per peer this often: what a peer can add to this node's audit
/// log is bounded by the trust store, not by the peer's sending rate.
pub const WITNESS_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// At most one expensive answer (a snapshot) per peer per `every`; a refused request is
/// repeated by the peer's next digest mismatch, so nothing is lost.
pub struct Cooldown {
    every: std::time::Duration,
    last: std::collections::HashMap<u64, std::time::Instant>,
}

impl Cooldown {
    pub fn new(every: std::time::Duration) -> Self {
        Self {
            every,
            last: std::collections::HashMap::new(),
        }
    }

    pub fn allow(&mut self, peer: u64, now: std::time::Instant) -> bool {
        if self
            .last
            .get(&peer)
            .is_some_and(|at| now.saturating_duration_since(*at) < self.every)
        {
            return false;
        }
        self.last.insert(peer, now);
        true
    }
}

impl MeshCommand {
    /// The node a command claims to come from, if it names one; the transport requires it to be
    /// the authenticated sender.
    /// Block decisions, their digests and requests for repair go before reports: when a peer's
    /// queue is full, telemetry and alerts are dropped first (ADR-0013, amendment 2026-12-04).
    /// - A digest names the sender's claims as of its place among its live claims and
    ///   retractions, so it travels with them: in another queue a claim sent after it could
    ///   reach the peer first, and the peer's view would differ from it.
    /// - A whole-table resend (BlockSync) waits behind them in the background queue. At the
    ///   bounds it is tens of MiB, paced over seconds; in the urgent queue it made every live
    ///   claim and retraction sent meanwhile be dropped. Its sender waits for room (`send_to`),
    ///   so it is delayed, never dropped, and claims and retraction records do not depend on
    ///   the order they arrive in.
    pub fn urgent(&self) -> bool {
        matches!(
            self,
            MeshCommand::Claim { .. }
                | MeshCommand::Retract { .. }
                | MeshCommand::Digest { .. }
                | MeshCommand::SettledDigest { .. }
                | MeshCommand::SyncRequest { .. }
        )
    }

    /// Every variant is listed, with no default arm: a new command does not compile until it
    /// is decided whether it names its sender (review 2026-10-05 F5).
    pub fn claimed_sender(&self) -> Option<u64> {
        match self {
            MeshCommand::Claim { claim } => Some(claim.issuer),
            MeshCommand::Retract { issuer, .. }
            | MeshCommand::BlockSync { issuer, .. }
            | MeshCommand::Digest { issuer, .. }
            | MeshCommand::SettledDigest { issuer, .. }
            | MeshCommand::SyncRequest { issuer }
            | MeshCommand::AuditHead { issuer, .. } => Some(*issuer),
            MeshCommand::Telemetry { node_id, .. } => Some(*node_id),
            MeshCommand::Alert { .. } => None,
        }
    }

    /// The handshake feature a peer must have announced to be sent this command; peers
    /// without it would refuse the frame and drop the connection. Exhaustive on purpose.
    pub fn feature(&self) -> Option<&'static str> {
        match self {
            MeshCommand::AuditHead { .. } => Some(crate::p2p::FEATURE_AUDIT_HEAD),
            MeshCommand::SettledDigest { .. } => Some(crate::p2p::FEATURE_SETTLED_DIGEST),
            MeshCommand::Claim { .. }
            | MeshCommand::Retract { .. }
            | MeshCommand::Alert { .. }
            | MeshCommand::BlockSync { .. }
            | MeshCommand::Digest { .. }
            | MeshCommand::SyncRequest { .. }
            | MeshCommand::Telemetry { .. } => None,
        }
    }

    /// The feature whose peers are sent another command in this one's place, so not this one.
    pub fn replaced_for(&self) -> Option<&'static str> {
        matches!(self, MeshCommand::Digest { .. }).then_some(crate::p2p::FEATURE_SETTLED_DIGEST)
    }
}

impl MeshCommand {
    pub fn telemetry_record(&self) -> Option<NodeTelemetry> {
        match *self {
            MeshCommand::Telemetry {
                node_id,
                rx_pps,
                drops_per_sec,
                under_attack,
                ..
            } => Some(NodeTelemetry {
                node_id,
                rx_packets: rx_pps,
                dropped_packets: drops_per_sec,
                anomaly_score: 0.0,
                under_attack: under_attack as u8,
                has_attacker_ip: 0,
                attacker_ip: [0; 16],
                _pad: [0; 6],
            }),
            _ => None,
        }
    }
}

/// What the telemetry processor last concluded, for metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClusterSummary {
    pub status_code: u8,
    pub nodes: usize,
    pub attacked: usize,
    pub storm_engaged: bool,
}

pub struct MeshOrchestrator {
    bird_eye: BirdEyeView,
    telemetry_rx: mpsc::Receiver<NodeTelemetry>,
    cmd_tx: mpsc::Sender<LocalCommand>,
    sntl_db: Arc<SentinelDb>,
    shutdown_rx: watch::Receiver<bool>,
    latch: StormLatch,
    summary_out: Arc<std::sync::RwLock<ClusterSummary>>,
}

impl MeshOrchestrator {
    pub fn new(
        bird_eye: BirdEyeView,
        telemetry_rx: mpsc::Receiver<NodeTelemetry>,
        cmd_tx: mpsc::Sender<LocalCommand>,
        sntl_db: Arc<SentinelDb>,
        shutdown_rx: watch::Receiver<bool>,
        storm_hold: std::time::Duration,
        summary_out: Arc<std::sync::RwLock<ClusterSummary>>,
    ) -> Self {
        Self {
            bird_eye,
            telemetry_rx,
            cmd_tx,
            sntl_db,
            shutdown_rx,
            latch: StormLatch::new(storm_hold),
            summary_out,
        }
    }

    pub async fn run_telemetry_processor(&mut self) -> anyhow::Result<()> {
        info!("[MeshOrchestrator] Telemetry processor started.");

        let mut shutdown_rx = self.shutdown_rx.clone();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("[MeshOrchestrator] Shutdown signal received.");
                        break;
                    }
                }

                Some(telemetry) = self.telemetry_rx.recv() => {
                    self.bird_eye.ingest(telemetry).await;

                    if telemetry.has_attacker_ip != 0 {
                        let attacker_ipv6 = Ipv6Addr::from(telemetry.attacker_ip);
                        let ip_str = attacker_ipv6.to_string();

                        warn!(
                            "[MeshOrchestrator] Targeted threat detected: {} (Score: {:.2})",
                            ip_str, telemetry.anomaly_score
                        );

                        self.sntl_db.append(format!("AUTO_BLOCK_IP: {}", ip_str));

                        let block_cmd = LocalCommand::Detection {
                            ip: ip_str,
                            reason: format!("eBPF XDP probe drop (score: {:.2})", telemetry.anomaly_score),
                        };

                        let _ = self.cmd_tx.send(block_cmd).await;
                    }

                    let (status, nodes, attacked) = self.bird_eye.summary().await;
                    let transition = self.latch.update(status, std::time::Instant::now());
                    *self.summary_out.write().unwrap_or_else(|p| p.into_inner()) = ClusterSummary {
                        status_code: status.code(),
                        nodes,
                        attacked,
                        storm_engaged: self.latch.engaged(),
                    };

                    match transition {
                        Some(StormTransition::Engage) => {
                            warn!(
                                "[MeshOrchestrator] Distributed storm: {}/{} nodes under attack; defense engaged",
                                attacked, nodes
                            );
                            self.sntl_db.append(format!("CLUSTER_STORM_ENGAGED|Nodes:{}|Attacked:{}", nodes, attacked));
                            let _ = self.cmd_tx.send(LocalCommand::EngageDefense).await;
                        }
                        Some(StormTransition::Disengage) => {
                            info!(
                                "[MeshOrchestrator] Storm over: {}/{} nodes under attack; defense disengaged",
                                attacked, nodes
                            );
                            self.sntl_db.append(format!("CLUSTER_STORM_CLEARED|Nodes:{}|Attacked:{}", nodes, attacked));
                            let _ = self.cmd_tx.send(LocalCommand::DisengageDefense).await;
                        }
                        None => {}
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A long tick leaves the digest to the next one, and a node whose every tick is long still
    /// sends one every second interval.
    #[test]
    fn a_long_tick_puts_the_digest_off_for_at_most_fifteen_ticks() {
        let ms = std::time::Duration::from_millis;
        assert!(!digest_due(ms(14_999), ms(0), 0), "not before the interval");
        assert!(digest_due(ms(15_000), ms(249), 0), "a short tick sends it");
        assert!(!digest_due(ms(15_000), ms(250), 0), "a long one does not");
        assert!(!digest_due(ms(29_999), ms(900), 14));
        assert!(
            digest_due(ms(30_000), ms(900), 15),
            "but no more than 15 in a row"
        );
        // Run r11 of 2026-12-15-mass-end-paced: stopped for 28 s, the first tick is the long one.
        assert!(!digest_due(ms(43_000), ms(360), 0));
    }

    /// pack_retraction keeps every frame within SNAPSHOT_PAYLOAD_BUDGET, packs them full, and
    /// loses or reorders no id: ids of one length are chosen so that a frame fills the budget
    /// to the byte, which also fixes where a frame must end.
    #[test]
    fn a_retraction_is_packed_into_full_frames_within_the_budget() {
        let empty = MeshCommand::Retract {
            issuer: 2,
            claims: Vec::new(),
        };
        let base = serde_json::to_vec(&empty).unwrap().len() + 64;
        let len = (20..80)
            .find(|l| (SNAPSHOT_PAYLOAD_BUDGET - base).is_multiple_of(l + 3))
            .expect("an id length that fills a frame exactly");
        let per_frame = (SNAPSHOT_PAYLOAD_BUDGET - base) / (len + 3);
        let ids: Vec<ClaimId> = (0..per_frame * 2 + 7)
            .map(|i| format!("{i:0width$}", width = len))
            .collect();
        let frames = pack_retraction(2, ids.clone());
        let mut seen = Vec::new();
        for (i, frame) in frames.iter().enumerate() {
            let MeshCommand::Retract { issuer, claims } = frame else {
                panic!("not a Retract: {frame:?}");
            };
            assert_eq!(*issuer, 2);
            let bytes = serde_json::to_vec(frame).unwrap().len() + 64;
            assert!(
                bytes <= SNAPSHOT_PAYLOAD_BUDGET,
                "frame {i} is {bytes} bytes"
            );
            if i + 1 < frames.len() {
                assert_eq!(claims.len(), per_frame, "frame {i} is not full");
            }
            seen.extend(claims.iter().cloned());
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(seen, ids, "ids lost or reordered");
        assert!(pack_retraction(2, Vec::new()).is_empty());
    }

    #[test]
    fn a_peer_gets_one_snapshot_per_cooldown() {
        let t0 = std::time::Instant::now();
        let mut c = Cooldown::new(std::time::Duration::from_secs(5));
        assert!(c.allow(2, t0));
        assert!(!c.allow(2, t0 + std::time::Duration::from_secs(4)));
        assert!(c.allow(3, t0), "another peer is not affected");
        assert!(c.allow(2, t0 + std::time::Duration::from_secs(5)));
    }

    /// From load reports to the node's own defence: one attacked node of two is no storm, both are,
    /// and the defence is lifted only once the calm has lasted the hold.
    #[tokio::test]
    async fn a_storm_in_the_reports_engages_the_defence_and_calm_past_the_hold_lifts_it() {
        use std::time::Duration;
        use LocalCommand::{DisengageDefense, EngageDefense};
        let report = |node_id, under_attack, has_attacker_ip| NodeTelemetry {
            node_id,
            rx_packets: 0,
            dropped_packets: 0,
            anomaly_score: 0.5,
            under_attack,
            has_attacker_ip,
            attacker_ip: "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets(),
            _pad: [0; 6],
        };
        let detection = LocalCommand::Detection {
            ip: "2001:db8::7".into(),
            reason: "eBPF XDP probe drop (score: 0.50)".into(),
        };
        let engaged = "CLUSTER_STORM_ENGAGED|Nodes:2|Attacked:2";
        let cleared = "CLUSTER_STORM_CLEARED|Nodes:2|Attacked:1";
        for (name, hold, commands, records) in [
            (
                "lifted",
                Duration::ZERO,
                vec![EngageDefense, DisengageDefense, detection.clone()],
                vec![engaged, cleared, "AUTO_BLOCK_IP: 2001:db8::7"],
            ),
            (
                "held",
                Duration::from_secs(3600),
                vec![EngageDefense, detection.clone()],
                vec![engaged, "AUTO_BLOCK_IP: 2001:db8::7"],
            ),
        ] {
            let path =
                std::env::temp_dir().join(format!("interdict-storm-{}-{name}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let db = Arc::new(SentinelDb::init(path.to_str().unwrap(), None).unwrap());
            let (reports, reports_rx) = mpsc::channel(8);
            let (commands_tx, mut commands_rx) = mpsc::channel(8);
            let (stop, stop_rx) = watch::channel(false);
            let summary = Arc::default();
            let mut orchestrator = MeshOrchestrator::new(
                BirdEyeView::new(0.5, Duration::from_secs(3600)),
                reports_rx,
                commands_tx,
                db.clone(),
                stop_rx,
                hold,
                Arc::clone(&summary),
            );
            let running = tokio::spawn(async move { orchestrator.run_telemetry_processor().await });
            // The detection comes last: by then every report before it has been counted.
            for r in [
                report(1, 0, 0),
                report(2, 1, 0),
                report(1, 1, 0),
                report(1, 0, 0),
                report(2, 0, 0),
                report(2, 0, 1),
            ] {
                reports.send(r).await.unwrap();
            }
            let mut seen = Vec::new();
            while seen.last() != Some(&detection) {
                let next = tokio::time::timeout(Duration::from_secs(10), commands_rx.recv());
                seen.push(next.await.expect("a command").expect("still running"));
            }
            assert_eq!(seen, commands, "{name}");
            stop.send(true).unwrap();
            running.await.unwrap().unwrap();
            let last: ClusterSummary = *summary.read().unwrap();
            assert_eq!((last.nodes, last.attacked), (2, 0), "{name}");
            assert_eq!(last.storm_engaged, name == "held");
            assert!(db.flush(Duration::from_secs(2)));
            let mut reader = common::audit_log::AuditReader::open(&path).unwrap();
            let mut lines = Vec::new();
            while let Some(record) = reader.next_record().unwrap() {
                lines.push(String::from_utf8(record.payload).unwrap());
            }
            assert_eq!(lines, records, "{name}");
            std::fs::remove_file(&path).unwrap();
        }
    }
}
