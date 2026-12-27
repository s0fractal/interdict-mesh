//! Commands that reach this node's decisions: from peers (authenticated and sender-bound by
//! `p2p.rs`) and from this node's own telemetry processor (`LocalCommand`, never on the wire).
//! Moved out of `main()` by the 2026-10-05 review (F7), unchanged in behaviour, so the most
//! security-relevant input after the transport has unit tests instead of only smoke coverage.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::text::shown;
use common::NodeTelemetry;
use tokio::sync::mpsc;

use crate::block_policy::PolicyHandle;
use crate::block_table::{self, parse_target, show, Adoption, Blocklist};
use crate::defense::{self, ConfigMap, Defense};
use crate::log_gate::LogGate;
use crate::mesh_sync::{self, LocalCommand, MeshCommand};
use crate::p2p::{now_ms, NodeCrypto, PeerRegistry};
use crate::{
    enforce_block_local, ip_tag, push_telemetry, send_snapshot, ttl_label, Detection, SentinelDb,
    SharedBlockTable,
};

/// Everything a command may touch. One task owns it, so commands apply in arrival order.
pub struct MeshDispatch<B: Blocklist, M: ConfigMap> {
    pub blocks: SharedBlockTable<B>,
    pub policy: PolicyHandle,
    pub db: Arc<SentinelDb>,
    pub registry: PeerRegistry,
    pub crypto: Arc<NodeCrypto>,
    pub node_id: u64,
    pub defense: Arc<Defense<M>>,
    /// When each peer last got a snapshot (bounded by the pinned peers: a SyncRequest names
    /// its authenticated sender).
    pub snapshots: mesh_sync::Cooldown,
    pub sync_throttled: Arc<AtomicU64>,
    pub telemetry_tx: mpsc::Sender<NodeTelemetry>,
    /// At most one witness per peer per WITNESS_MIN_INTERVAL (ADR-0021).
    pub witnesses: mesh_sync::Cooldown,
    pub witness_stats: Arc<WitnessStats>,
}

/// Peers' audit heads recorded in this node's log, and those not recorded (ADR-0021).
#[derive(Default)]
pub struct WitnessStats {
    pub recorded: AtomicU64,
    pub throttled: AtomicU64,
    pub malformed: AtomicU64,
}

/// The operator telemetry line for a peer block this node enforced: the peer's reason is the
/// terminal VEC (OPERATOR-T1). The reason is a peer's free text (only its length is bounded),
/// and the telemetry socket is line-framed: control characters are left out, so a reason
/// cannot end this line and start forged HEARTBEAT, DB_LOG or DROP_IMMEDIATE lines.
fn mesh_block_telemetry(node_id: u64, shown: &str, reason: &str) -> String {
    let reason = said(reason);
    format!(
        "DB_LOG:NODE={}|TIER=MeshBlock|IP={}|VEC={}\n",
        node_id, shown, reason
    )
}

/// A peer's words as this node's log, audit and telemetry repeat them: visible characters only,
/// as many as a reason may have bytes. Raw, a reason, a target the table refuses or an alert
/// could write a whole line of this node's log.
fn said(text: &str) -> String {
    shown(text, block_table::MAX_REASON_BYTES)
}

/// A chain head as the mesh carries it: 64 lowercase hex digits.
fn valid_head(head: &str) -> bool {
    head.len() == 64
        && head
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl<B: Blocklist + Send + 'static, M: ConfigMap + 'static> MeshDispatch<B, M> {
    /// Serves both channels until both are closed.
    pub async fn run(
        mut self,
        mut peer_rx: mpsc::Receiver<MeshCommand>,
        mut local_rx: mpsc::Receiver<LocalCommand>,
    ) {
        loop {
            tokio::select! {
                Some(cmd) = peer_rx.recv() => self.peer(cmd).await,
                Some(cmd) = local_rx.recv() => self.local(cmd).await,
                else => return,
            }
        }
    }

    /// A command from an authenticated peer. Every variant is handled; none is local-only.
    pub async fn peer(&mut self, cmd: MeshCommand) {
        match cmd {
            MeshCommand::Claim { claim } => {
                let shown = said(&claim.target);
                let reason = said(&claim.reason);
                let issuer = claim.issuer;
                let expires = claim.expires_ms;
                // Time is read once the table is held: a wait for it must not shorten the lease.
                // The policy too: the host refresh changes it under this lock (ADR-0012).
                let (result, wall, refusal) = {
                    let mut table = self.blocks.lock().await;
                    let refusal = claim
                        .net()
                        .and_then(|n| self.policy.current().check_net(n).err());
                    let (now, wall) = (block_table::local_ms(), now_ms());
                    (table.adopt(claim, refusal.is_none(), now), wall, refusal)
                };
                crate::detections::record_peer(issuer, &result);
                match (result, refusal) {
                    (Adoption::Enforced, _) => {
                        let left = expires.map(|e| Duration::from_millis(e.saturating_sub(wall)));
                        log::warn!(
                            "[Mesh] Synchronized block for {} from node {} ({}): {}",
                            shown,
                            issuer,
                            ttl_label(left),
                            reason
                        );
                        let tag = parse_target(&shown).map(ip_tag).unwrap_or("V4");
                        self.db.append(format!(
                            "MESH_BLOCK_{}|IP:{}|TTL:{}|Reason:{}",
                            tag,
                            shown,
                            ttl_label(left),
                            reason
                        ));
                        push_telemetry(&mesh_block_telemetry(self.node_id, &shown, &reason)).await;
                    }
                    (Adoption::Held(held @ ("quorum" | "quota" | "envelope")), _) => {
                        log::warn!(
                            "[Mesh] Holding block for {} from node {} ({}): {}",
                            shown,
                            issuer,
                            held,
                            reason
                        );
                        self.db.append(format!(
                            "MESH_BLOCK_HELD|IP:{}|Issuer:{}|Why:{}|Reason:{}",
                            shown, issuer, held, reason
                        ));
                    }
                    (Adoption::Held(_), Some(why)) => {
                        log::error!(
                            "[Mesh] Refusing mesh block for protected {} ({}): {}",
                            shown,
                            why,
                            reason
                        );
                        self.db.append(format!(
                            "MESH_BLOCK_REFUSED|IP:{}|Protected:{}|Reason:{}",
                            shown, why, reason
                        ));
                    }
                    (Adoption::Refused(why), _) => {
                        static REFUSED: LogGate = LogGate::new(10_000);
                        if let Some(held) = REFUSED.pass_refusal(why, block_table::local_ms()) {
                            log::warn!(
                                "[Mesh] Ignoring claim for {} from node {}: {} ({} more like it since the last line)",
                                shown,
                                issuer,
                                why,
                                held
                            );
                        }
                    }
                    _ => {}
                }
            }
            MeshCommand::Retract { issuer, claims } => {
                let lifted =
                    self.blocks
                        .lock()
                        .await
                        .retract(issuer, &claims, block_table::local_ms());
                for net in lifted {
                    log::info!(
                        "[Mesh] Unblocked {}: node {} took back its block",
                        show(&net),
                        issuer
                    );
                    self.db
                        .append(format!("MESH_UNBLOCK|IP:{}|Issuer:{}", show(&net), issuer));
                }
            }
            MeshCommand::BlockSync {
                issuer,
                claims,
                retracted,
            } => {
                let mut adopted = 0;
                for claim in claims {
                    let wall = now_ms();
                    let (shown, secs) = (
                        claim.target.clone(),
                        claim.expires_ms.map(|e| e.saturating_sub(wall) / 1000),
                    );
                    let tag = parse_target(&shown).map(ip_tag).unwrap_or("V4");
                    let adoption = {
                        let mut table = self.blocks.lock().await;
                        // Under the lock the host refresh changes the policy in (ADR-0012).
                        let refusal = claim
                            .net()
                            .and_then(|n| self.policy.current().check_net(n).err());
                        table.adopt(claim, refusal.is_none(), block_table::local_ms())
                    };
                    crate::detections::record_peer(issuer, &adoption);
                    if adoption == Adoption::Enforced {
                        adopted += 1;
                        self.db.append(format!(
                            "MESH_BLOCK_{}|IP:{}|TTL:{}|Reason:sync from node {}",
                            tag,
                            shown,
                            secs.map_or("permanent".into(), |s| format!("{}s", s)),
                            issuer
                        ));
                    }
                }
                let lifted =
                    self.blocks
                        .lock()
                        .await
                        .retract(issuer, &retracted, block_table::local_ms());
                for net in &lifted {
                    self.db
                        .append(format!("MESH_UNBLOCK|IP:{}|Issuer:{}", show(net), issuer));
                }
                if adopted > 0 || !lifted.is_empty() {
                    log::warn!(
                    "[Mesh] Sync from node {}: adopted {} blocks missed while disconnected, {} taken back",
                    issuer,
                    adopted,
                    lifted.len()
                );
                }
            }
            MeshCommand::SettledDigest {
                issuer,
                at_ms,
                digest,
            } => {
                let ids =
                    self.blocks
                        .lock()
                        .await
                        .settled_ids_of(issuer, at_ms, block_table::local_ms());
                self.compare_digest(issuer, ids, &digest).await;
            }
            MeshCommand::Digest { issuer, digest } => {
                // Our view of the sender's own claims differs: ask the sender for them. Only
                // the ids are taken under the table lock; they are sorted and hashed after it
                // (RC-2: at every bound that is 0.1 s the tick would otherwise wait behind).
                let ids = self
                    .blocks
                    .lock()
                    .await
                    .digest_ids_of(issuer, block_table::local_ms());
                self.compare_digest(issuer, ids, &digest).await;
            }
            MeshCommand::SyncRequest { issuer } => {
                // A snapshot is the most expensive answer (the whole table, signed frames):
                // at most one per peer per SYNC_COOLDOWN. A request dropped here is repeated
                // by the peer's next digest mismatch.
                if !self.snapshots.allow(issuer, std::time::Instant::now()) {
                    self.sync_throttled.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if let Some(addr) = self.registry.addr_of(issuer).await {
                    send_snapshot(
                        addr,
                        &self.blocks,
                        &self.registry,
                        self.node_id,
                        &self.crypto,
                    )
                    .await;
                }
            }
            MeshCommand::AuditHead {
                issuer,
                records,
                head,
            } => {
                // The transport bound `issuer` to the authenticated sender. The record is this node's
                // statement of what that peer said; it is kept under this node's own chain.
                if !valid_head(&head) {
                    self.witness_stats.malformed.fetch_add(1, Ordering::Relaxed);
                    log::warn!(
                        "[Audit] Node {} sent a malformed audit head; not recorded",
                        issuer
                    );
                    return;
                }
                if !self.witnesses.allow(issuer, std::time::Instant::now()) {
                    self.witness_stats.throttled.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.db.append(format!(
                    "AUDIT_WITNESS|Issuer:{}|Records:{}|Head:{}",
                    issuer, records, head
                ));
                self.witness_stats.recorded.fetch_add(1, Ordering::Relaxed);
            }
            MeshCommand::Alert { level, message } => {
                log::info!("[MESH ALERT {:?}] {}", level, said(&message));
            }
            telemetry @ MeshCommand::Telemetry { .. } => {
                if let Some(record) = telemetry.telemetry_record() {
                    let _ = self.telemetry_tx.try_send(record);
                }
            }
        }
    }

    /// Counts whether `ids`, this node's view of `issuer`'s claims, hash to the digest it sent,
    /// and asks it for its claims when they do not. Called after the table lock is released.
    async fn compare_digest(&self, issuer: u64, ids: Vec<block_table::ClaimId>, digest: &str) {
        let stats = &self.registry.stats;
        if block_table::digest_from(ids) == digest {
            stats.digest_matches.fetch_add(1, Ordering::Relaxed);
            return;
        }
        stats.digest_mismatches.fetch_add(1, Ordering::Relaxed);
        if let Some(addr) = self.registry.addr_of(issuer).await {
            log::info!(
                "[Mesh] Node {}'s claims differ from our view; asking it",
                issuer
            );
            let cmd = MeshCommand::SyncRequest {
                issuer: self.node_id,
            };
            let _ = self
                .registry
                .send_to(addr, &cmd, self.node_id, &self.crypto)
                .await;
        }
    }

    /// A decision of this node's own telemetry processor.
    pub async fn local(&mut self, cmd: LocalCommand) {
        match cmd {
            LocalCommand::Detection { ip, reason } => {
                // The telemetry processor's own detections: enforced here and shared like
                // any other local decision.
                if let Some(net) = parse_target(&ip) {
                    enforce_block_local(
                        net,
                        &reason,
                        &self.blocks,
                        &self.db,
                        &self.registry,
                        self.node_id,
                        &self.crypto,
                        &self.policy,
                        Detection {
                            source: crate::detections::TELEMETRY,
                            ..Detection::default()
                        },
                    )
                    .await;
                }
            }
            c @ (LocalCommand::EngageDefense | LocalCommand::DisengageDefense) => {
                let engaged = matches!(c, LocalCommand::EngageDefense);
                match self.defense.set(engaged) {
                    Ok(flags) if self.defense.mode() == defense::StormMode::Strict => {
                        let label = if engaged { "Strict" } else { "Normal" };
                        log::warn!(
                            "[Defense] Distributed storm {}: XDP mode {} (flags {:#x})",
                            if engaged { "engaged" } else { "over" },
                            label,
                            flags
                        );
                        self.db
                            .append(format!("DEFENSE_MODE|{}|Flags:{:#x}", label, flags));
                    }
                    Ok(_) => log::warn!(
                        "[Defense] Distributed storm {} (--storm-mode observe: XDP unchanged)",
                        if engaged { "engaged" } else { "over" }
                    ),
                    Err(e) => log::error!("[Defense] Cannot update the XDP config: {:?}", e),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_policy::BlockPolicy;
    use crate::block_table::{BlockTable, Claim, ClaimKind, TtlPolicy};
    use crate::p2p::TrustStore;
    use ipnet::IpNet;
    use std::sync::Mutex;

    /// Records what the table asked the kernel map to hold.
    #[derive(Clone, Default)]
    struct Lists(Arc<Mutex<std::collections::HashSet<IpNet>>>);
    impl Blocklist for Lists {
        fn add(&mut self, net: IpNet) -> Result<(), aya::maps::MapError> {
            self.0.lock().unwrap().insert(net);
            Ok(())
        }
        fn delete(&mut self, net: IpNet) -> Result<(), aya::maps::MapError> {
            self.0.lock().unwrap().remove(&net);
            Ok(())
        }
        fn hits(&self, _: IpNet) -> Option<u64> {
            Some(0)
        }
    }

    /// The XDP CONFIG map's last written flags.
    #[derive(Clone, Default)]
    struct Config(Arc<Mutex<Option<u32>>>);
    impl ConfigMap for Config {
        fn write(&mut self, flags: u32) -> Result<(), aya::maps::MapError> {
            *self.0.lock().unwrap() = Some(flags);
            Ok(())
        }
    }

    struct Node {
        dispatch: MeshDispatch<Lists, Config>,
        kernel: Lists,
        config: Config,
        audit: String,
    }

    const NODE: u64 = 1;
    const PEER: u64 = 2;

    fn node(name: &str, protect: Option<&str>) -> Node {
        let dir =
            std::env::temp_dir().join(format!("sokol-dispatch-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let audit = dir.join("audit.log").to_string_lossy().into_owned();
        let kernel = Lists::default();
        let config = Config::default();
        let mut policy = BlockPolicy::builtin();
        if let Some(net) = protect {
            policy.protect(net.parse().unwrap(), "test");
        }
        let (telemetry_tx, _) = mpsc::channel(4);
        let dispatch = MeshDispatch {
            blocks: Arc::new(tokio::sync::Mutex::new(BlockTable::with_lists(
                kernel.clone(),
                TtlPolicy {
                    base: Duration::from_secs(60),
                    max: Duration::from_secs(600),
                },
                NODE,
            ))),
            policy: PolicyHandle::new(policy),
            db: Arc::new(SentinelDb::init(&audit, None).unwrap()),
            registry: PeerRegistry::new(TrustStore::default()),
            crypto: Arc::new(NodeCrypto::generate()),
            node_id: NODE,
            defense: Arc::new(Defense::new(config.clone(), 0, defense::StormMode::Strict)),
            snapshots: mesh_sync::Cooldown::new(Duration::from_secs(10)),
            sync_throttled: Arc::default(),
            telemetry_tx,
            witnesses: mesh_sync::Cooldown::new(mesh_sync::WITNESS_MIN_INTERVAL),
            witness_stats: Arc::default(),
        };
        Node {
            dispatch,
            kernel,
            config,
            audit,
        }
    }

    impl Node {
        fn audit(&self) -> Vec<String> {
            assert!(self.dispatch.db.flush(Duration::from_secs(2)));
            let mut reader =
                common::audit_log::AuditReader::open(std::path::Path::new(&self.audit)).unwrap();
            let mut lines = Vec::new();
            while let Some(record) = reader.next_record().unwrap() {
                lines.push(String::from_utf8(record.payload).unwrap());
            }
            lines
        }
        fn in_kernel(&self, target: &str) -> bool {
            self.kernel
                .0
                .lock()
                .unwrap()
                .contains(&parse_target(target).unwrap())
        }
    }

    fn peer_claim(target: &str) -> Claim {
        let now = now_ms();
        Claim {
            issuer: PEER,
            kind: ClaimKind::Detector,
            target: target.into(),
            issued_ms: now,
            expires_ms: Some(now + 60_000),
            reason: "peer detector".into(),
        }
    }

    /// What this node logged while the tests of this process ran.
    struct Log(Mutex<Vec<String>>);
    impl log::Log for Log {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, record: &log::Record) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
        fn flush(&self) {}
    }

    /// A peer's words (a reason, a target the table refuses, an alert) end no line of this node's
    /// log, audit or outcome and hide none, whatever became of the claim.
    #[tokio::test]
    async fn a_peers_words_stay_on_the_line_they_are_given() {
        static LOG: Log = Log(Mutex::new(Vec::new()));
        log::set_logger(&LOG).unwrap();
        log::set_max_level(log::LevelFilter::Info);
        const WILD: &str = "wild\n[Local Security] forged\r\u{1b}[2K\u{202e}\u{2028}end";
        let mut n = node("peer-words", Some("198.51.100.80/32"));
        let claim = |target: &str| Claim {
            reason: WILD.into(),
            ..peer_claim(target)
        };
        for target in ["198.51.100.81", "198.51.100.80", WILD] {
            let claim = claim(target);
            n.dispatch.peer(MeshCommand::Claim { claim }).await;
        }
        n.dispatch
            .peer(MeshCommand::Alert {
                level: crate::mesh_sync::AlertLevel::Info,
                message: WILD.repeat(100),
            })
            .await;
        let logged: Vec<String> = LOG.0.lock().unwrap().clone();
        let ours: Vec<&String> = logged.iter().filter(|l| l.contains("wild")).collect();
        let audit = n.audit();
        let kept: Vec<&String> = audit.iter().filter(|l| l.contains("wild")).collect();
        assert_eq!((ours.len(), kept.len()), (4, 2), "{:?} {:?}", ours, kept);
        for line in ours.iter().chain(&kept) {
            assert!(line.chars().all(common::text::visible), "{:?}", line);
            assert!(line.contains("wild[Local Security] forged[2Kend"));
            assert!(line.len() < 700, "{}", line.len());
        }
    }

    /// The telemetry processor decides as the source `telemetry`: held by that source's mode
    /// (ADR-0035), whose name is also its row of `interdict_detections_total`.
    #[tokio::test]
    async fn telemetry_decides_as_the_source_telemetry() {
        use crate::block_table::SourceMode;
        let mut n = node("telemetry-source", None);
        n.dispatch
            .blocks
            .lock()
            .await
            .set_source_modes(
                &[(crate::detections::TELEMETRY.into(), SourceMode::Observe)],
                SourceMode::Drop,
            )
            .unwrap();
        n.dispatch
            .local(LocalCommand::Detection {
                ip: "198.51.100.67".into(),
                reason: "probe".into(),
            })
            .await;
        let target = parse_target("198.51.100.67").unwrap();
        let t = n.dispatch.blocks.lock().await;
        assert!(
            t.observes_target(target, block_table::local_ms()),
            "`telemetry` is set to observe, and its entry drops"
        );
        assert!(t.withholds(target), "and its block is offered to peers");
    }

    /// A peer's claim, alone or in a sync, that was checked against the policy before a
    /// protection change took the table lock is not enforced once the address is protected.
    #[tokio::test]
    async fn a_peer_claim_racing_a_protection_change_is_not_enforced() {
        for (name, target, sync) in [
            ("race-claim", "198.51.100.78", false),
            ("race-sync", "198.51.100.79", true),
        ] {
            let mut n = node(name, None);
            let claim = peer_claim(target);
            let cmd = if sync {
                MeshCommand::BlockSync {
                    issuer: PEER,
                    claims: vec![claim],
                    retracted: Vec::new(),
                }
            } else {
                MeshCommand::Claim { claim }
            };
            let (blocks, handle) = (n.dispatch.blocks.clone(), n.dispatch.policy.clone());
            let held = blocks.lock().await;
            let change = async move {
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                let mut policy = BlockPolicy::builtin();
                policy.protect(parse_target(target).unwrap(), "test");
                handle.replace(policy);
                let current = handle.current();
                let mut table = held;
                table.recheck(|n| current.check_net(n).is_ok(), block_table::local_ms());
            };
            tokio::join!(n.dispatch.peer(cmd), change);
            assert!(
                !n.in_kernel(target),
                "{name}: a protected address is enforced"
            );
        }
    }

    #[tokio::test]
    async fn a_peer_claim_is_enforced_audited_and_taken_back_only_by_its_issuer() {
        let mut n = node("claim", None);
        let claim = peer_claim("198.51.100.20");
        let id = claim.id();
        n.dispatch.peer(MeshCommand::Claim { claim }).await;
        assert!(n.in_kernel("198.51.100.20"));
        // Retractions are bound to their issuer: another node naming this claim changes nothing.
        n.dispatch
            .peer(MeshCommand::Retract {
                issuer: 3,
                claims: vec![id.clone()],
            })
            .await;
        assert!(n.in_kernel("198.51.100.20"));
        n.dispatch
            .peer(MeshCommand::Retract {
                issuer: PEER,
                claims: vec![id],
            })
            .await;
        assert!(!n.in_kernel("198.51.100.20"));
        let audit = n.audit();
        assert!(
            audit
                .iter()
                .any(|r| r.starts_with("MESH_BLOCK_V4|IP:198.51.100.20|")),
            "{:?}",
            audit
        );
        assert!(
            audit
                .iter()
                .any(|r| r == "MESH_UNBLOCK|IP:198.51.100.20|Issuer:2"),
            "{:?}",
            audit
        );
    }

    /// A peer claim's lease starts when the table takes it, not when the dispatcher began to
    /// wait for the table (ROADMAP item 10): a wait behind a busy table no longer shortens it.
    #[tokio::test]
    async fn a_wait_for_the_table_does_not_shorten_a_peer_claims_lease() {
        let n = node("lease-wait", None);
        let blocks = n.dispatch.blocks.clone();
        let mut claim = peer_claim("198.51.100.30");
        claim.expires_ms = None; // the local cap (600 s) is the whole lease
        let busy = blocks.lock().await;
        let mut dispatch = n.dispatch;
        let adopting = tokio::spawn(async move {
            dispatch.peer(MeshCommand::Claim { claim }).await;
            dispatch
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let taken = block_table::local_ms();
        drop(busy);
        let _dispatch = adopting.await.unwrap();
        let net = parse_target("198.51.100.30").unwrap();
        let mut table = blocks.lock().await;
        assert!(table.is_blocked(net), "setup: the claim is enforced");
        let lifted = table.tick(taken + 600_000 - 500);
        assert!(
            lifted.is_empty() && table.is_blocked(net),
            "the lease ended before 600 s from when the table took the claim"
        );
        assert!(
            !table.tick(taken + 600_000 + 5_000).is_empty(),
            "the cap still ends it"
        );
    }

    #[tokio::test]
    async fn a_peer_claim_on_a_protected_address_is_refused_and_audited() {
        let mut n = node("protected", Some("198.51.100.21/32"));
        n.dispatch
            .peer(MeshCommand::Claim {
                claim: peer_claim("198.51.100.21"),
            })
            .await;
        assert!(!n.in_kernel("198.51.100.21"));
        let audit = n.audit();
        assert!(
            audit
                .iter()
                .any(|r| r.starts_with("MESH_BLOCK_REFUSED|IP:198.51.100.21|")),
            "{:?}",
            audit
        );
    }

    #[tokio::test]
    async fn a_snapshot_adopts_the_senders_claims() {
        let mut n = node("sync", None);
        n.dispatch
            .peer(MeshCommand::BlockSync {
                issuer: PEER,
                claims: vec![peer_claim("198.51.100.22"), peer_claim("198.51.100.23")],
                retracted: vec![],
            })
            .await;
        assert!(n.in_kernel("198.51.100.22") && n.in_kernel("198.51.100.23"));
    }

    /// A snapshot audits the claims it enforced and only those: one on a protected address is
    /// held, not recorded as a block.
    #[tokio::test]
    async fn a_snapshot_audits_only_the_claims_it_enforced() {
        let mut n = node("sync-audit", Some("198.51.100.25/32"));
        n.dispatch
            .peer(MeshCommand::BlockSync {
                issuer: PEER,
                claims: vec![peer_claim("198.51.100.24"), peer_claim("198.51.100.25")],
                retracted: vec![],
            })
            .await;
        let blocks: Vec<String> = n
            .audit()
            .into_iter()
            .filter(|r| r.starts_with("MESH_BLOCK_V4|"))
            .collect();
        assert_eq!(blocks.len(), 1, "{:?}", blocks);
        assert!(
            blocks[0].starts_with("MESH_BLOCK_V4|IP:198.51.100.24|")
                && blocks[0].ends_with("|Reason:sync from node 2"),
            "{:?}",
            blocks
        );
    }

    /// Every peer claim is counted under its issuer and what this node did with it, by both
    /// ways a claim arrives (`interdict_mesh_claims_total`, `InterdictPeerClaimSurge`).
    #[tokio::test]
    async fn peer_claims_are_counted_under_their_issuer() {
        // The counters are process-wide: an issuer no other test uses.
        const ISSUER: u64 = 7_177;
        let row = || {
            crate::detections::peer_rows()
                .into_iter()
                .find(|(i, _)| *i == ISSUER.to_string())
                .map(|(_, row)| row)
        };
        let mut n = node("peer-count", Some("198.51.100.43/32"));
        let claim = |target: &str| Claim {
            issuer: ISSUER,
            ..peer_claim(target)
        };
        let first = claim("198.51.100.41");
        n.dispatch
            .peer(MeshCommand::Claim {
                claim: first.clone(),
            })
            .await;
        n.dispatch.peer(MeshCommand::Claim { claim: first }).await;
        n.dispatch
            .peer(MeshCommand::BlockSync {
                issuer: ISSUER,
                claims: vec![claim("198.51.100.42"), claim("198.51.100.43")],
                retracted: vec![],
            })
            .await;
        assert_eq!(
            row(),
            Some([2, 1, 0, 1]),
            "enforced (one by Claim, one by BlockSync), held (protected), refused, known (the resend)"
        );
    }

    #[tokio::test]
    async fn a_local_detection_becomes_this_nodes_own_claim() {
        let mut n = node("local", None);
        n.dispatch
            .local(LocalCommand::Detection {
                ip: "198.51.100.24".into(),
                reason: "probe".into(),
            })
            .await;
        assert!(n.in_kernel("198.51.100.24"));
        let (claims, _) = n
            .dispatch
            .blocks
            .lock()
            .await
            .snapshot(block_table::local_ms());
        assert!(claims
            .iter()
            .any(|c| c.issuer == NODE && c.target == "198.51.100.24"));
    }

    /// ADR-0021: a peer's audit head is kept in this node's log, at most once per peer per
    /// WITNESS_MIN_INTERVAL, and a malformed one is not kept at all.
    #[tokio::test]
    async fn a_peers_audit_head_is_witnessed_once_per_interval() {
        let mut n = node("witness", None);
        let head = |c: char| c.to_string().repeat(64);
        for (issuer, h) in [
            (PEER, head('a')),
            (PEER, head('b')),
            (3, head('c')),
            (4, "XYZ".into()),
        ] {
            n.dispatch
                .peer(MeshCommand::AuditHead {
                    issuer,
                    records: 42,
                    head: h,
                })
                .await;
        }
        let witnessed: Vec<String> = n
            .audit()
            .into_iter()
            .filter(|r| r.starts_with("AUDIT_WITNESS|"))
            .collect();
        assert_eq!(
            witnessed,
            vec![
                format!("AUDIT_WITNESS|Issuer:2|Records:42|Head:{}", head('a')),
                format!("AUDIT_WITNESS|Issuer:3|Records:42|Head:{}", head('c')),
            ]
        );
        let s = &n.dispatch.witness_stats;
        assert_eq!(
            (
                s.recorded.load(Ordering::Relaxed),
                s.throttled.load(Ordering::Relaxed),
                s.malformed.load(Ordering::Relaxed)
            ),
            (2, 1, 1)
        );
    }

    #[tokio::test]
    async fn the_storm_latch_switches_xdp_flags_only_through_local_commands() {
        let mut n = node("storm", None);
        n.dispatch.local(LocalCommand::EngageDefense).await;
        assert_eq!(
            *n.config.0.lock().unwrap(),
            Some(defense::flags(0, defense::StormMode::Strict, true))
        );
        n.dispatch.local(LocalCommand::DisengageDefense).await;
        assert_eq!(*n.config.0.lock().unwrap(), Some(0));
        // Each switch of the XDP mode is in the audit (mutation sweep 2026-10-07: untested).
        let modes: Vec<String> = n
            .audit()
            .into_iter()
            .filter(|r| r.starts_with("DEFENSE_MODE|"))
            .collect();
        assert_eq!(modes.len(), 2, "{:?}", modes);
        assert!(modes[0].starts_with("DEFENSE_MODE|Strict|"));
        assert!(modes[1].starts_with("DEFENSE_MODE|Normal|"));
    }

    #[tokio::test]
    async fn an_observed_storm_leaves_xdp_and_the_audit_unchanged() {
        let mut n = node("storm-observe", None);
        n.dispatch.defense = Arc::new(Defense::new(
            n.config.clone(),
            0,
            defense::StormMode::Observe,
        ));
        n.dispatch.local(LocalCommand::EngageDefense).await;
        assert!(!n.audit().iter().any(|r| r.starts_with("DEFENSE_MODE|")));
        assert_ne!(
            *n.config.0.lock().unwrap(),
            Some(defense::flags(0, defense::StormMode::Strict, true))
        );
    }

    /// OPERATOR-T1: the VEC remainder of a DB_LOG line is opaque diagnostic text. A peer's
    /// claim reason is that text for a mesh block, so it must not be able to end the telemetry
    /// line and start forged HEARTBEAT / DB_LOG / DROP_IMMEDIATE lines for the operator.
    #[tokio::test]
    async fn a_peer_reason_cannot_frame_extra_operator_telemetry_lines() {
        let mut n = node("reason-frame", None);
        let mut claim = peer_claim("198.51.100.21");
        claim.reason = "scan\nHEARTBEAT:ID=1|CTL=/run/sokol.sock\n\
                        DB_LOG:NODE=1|TIER=Tier3InteractiveJail|IP=203.0.113.66|VEC=x\n\
                        DROP_IMMEDIATE:203.0.113.66"
            .into();
        let reason = claim.reason.clone();
        n.dispatch.peer(MeshCommand::Claim { claim }).await;
        assert!(n.in_kernel("198.51.100.21"), "the claim was enforced");
        let line = mesh_block_telemetry(NODE, "198.51.100.21", &reason);
        assert_eq!(
            line.matches('\n').count(),
            1,
            "one mesh block became several operator telemetry lines: {line:?}"
        );
        assert!(line.ends_with('\n'));
    }

    /// A settled digest is read as of the time it carries, not of this node's clock: a claim that
    /// ends within the margin of that time is not missed, one that ends later is.
    #[tokio::test]
    async fn a_settled_digest_is_compared_as_of_the_time_it_carries() {
        use std::sync::atomic::Ordering;
        let mut n = node("settled-digest", None);
        let end = now_ms() + 100_000;
        let mut claim = peer_claim("203.0.113.77");
        claim.expires_ms = Some(end);
        n.dispatch.peer(MeshCommand::Claim { claim }).await;
        let empty = block_table::digest_from(Vec::new());
        for (at_ms, matches, mismatches) in [
            (end - mesh_sync::DIGEST_MARGIN_MS, 1, 0),
            (end - mesh_sync::DIGEST_MARGIN_MS - 1, 1, 1),
        ] {
            let digest = empty.clone();
            let issuer = PEER;
            n.dispatch
                .peer(MeshCommand::SettledDigest {
                    issuer,
                    at_ms,
                    digest,
                })
                .await;
            let stats = &n.dispatch.registry.stats;
            assert_eq!(
                (
                    stats.digest_matches.load(Ordering::Relaxed),
                    stats.digest_mismatches.load(Ordering::Relaxed)
                ),
                (matches, mismatches)
            );
        }
    }

    /// RC-2 finding 4: a peer's digest that differs from this node's view of its claims is
    /// counted (it asks the peer for its whole table); one that matches is not.
    #[tokio::test]
    async fn rc2_digest_count_counts_a_differing_digest_and_not_a_matching_one() {
        use std::sync::atomic::Ordering;
        let mut n = node("digest-count", None);
        let matching = block_table::digest_from(Vec::new());
        n.dispatch
            .peer(MeshCommand::Digest {
                issuer: PEER,
                digest: matching.clone(),
            })
            .await;
        let stats = n.dispatch.registry.stats.clone();
        assert_eq!(stats.digest_mismatches.load(Ordering::Relaxed), 0);
        assert_eq!(stats.digest_matches.load(Ordering::Relaxed), 1);
        n.dispatch
            .peer(MeshCommand::Claim {
                claim: peer_claim("198.51.100.90"),
            })
            .await;
        n.dispatch
            .peer(MeshCommand::Digest {
                issuer: PEER,
                digest: matching,
            })
            .await;
        assert_eq!(
            stats.digest_mismatches.load(Ordering::Relaxed),
            1,
            "a digest that leaves out a claim this node holds was not counted"
        );
        assert_eq!(stats.digest_matches.load(Ordering::Relaxed), 1);
        let held = n
            .dispatch
            .blocks
            .lock()
            .await
            .digest_ids_of(PEER, block_table::local_ms());
        n.dispatch
            .peer(MeshCommand::Digest {
                issuer: PEER,
                digest: block_table::digest_from(held),
            })
            .await;
        assert_eq!(stats.digest_mismatches.load(Ordering::Relaxed), 1);
        assert_eq!(stats.digest_matches.load(Ordering::Relaxed), 2);
    }
}
